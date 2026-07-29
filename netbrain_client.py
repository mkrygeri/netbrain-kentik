"""
NetBrain REST API client.

Authentication flow (R12+):
  1. POST /V1/Session                      — obtain session token
  2. GET  /V1/CMDB/Tenants                 — list accessible tenants
  3. GET  /V1/CMDB/Domains?tenantId=X      — list accessible domains
  4. PUT  /V1/Session/CurrentDomain        — activate a working domain
  5. Use token header for all CMDB calls

Credentials are loaded from environment variables:
  NB_URL       — NetBrain server base URL  (e.g. https://netbrain.example.com)
  NB_USERNAME  — NetBrain username
  NB_PASSWORD  — NetBrain password
"""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

import requests
import urllib3

NB_STATUS_OK = 790200
DEFAULT_PAGE_SIZE = 100  # NetBrain enforces limit 10–100

# Transient-failure retry tuning for CMDB GETs. NetBrain occasionally resets
# long-lived connections or expires the session token mid-run; retrying with a
# short backoff (and re-authenticating) recovers gracefully.
_GET_MAX_ATTEMPTS = 4
_GET_BACKOFF_SECONDS = 2.0


class NetBrainError(Exception):
    """Base exception for NetBrain API errors."""


class NetBrainAuthError(NetBrainError):
    """Authentication or authorisation failure."""


class NetBrainClient:
    """Client for the NetBrain REST API (R12+).

    Usage::

        with NetBrainClient() as nb:
            devices = nb.get_devices()

    Or manually::

        nb = NetBrainClient()
        tenant, domain = nb.authenticate()
        devices = nb.get_devices()
        nb.logout()
    """

    def __init__(
        self,
        tenant_name: str | None = None,
        domain_name: str | None = None,
        verify_ssl: bool = True,
    ) -> None:
        """
        Credentials are read from environment variables:
          NB_URL, NB_USERNAME, NB_PASSWORD

        Args:
            tenant_name:  NetBrain tenant to use (None = first accessible,
                          overrides NB_TENANT env var).
            domain_name:  NetBrain domain to use  (None = first accessible,
                          overrides NB_DOMAIN env var).
            verify_ssl:   Verify TLS certificates.  Set False only for
                          self-signed/lab environments — never in production.
        """
        nb_url      = os.environ.get("NB_URL", "").rstrip("/")
        nb_username = os.environ.get("NB_USERNAME", "")
        nb_password = os.environ.get("NB_PASSWORD", "")

        if not all([nb_url, nb_username, nb_password]):
            missing = [v for v, val in [
                ("NB_URL", nb_url), ("NB_USERNAME", nb_username), ("NB_PASSWORD", nb_password)
            ] if not val]
            raise NetBrainAuthError(
                f"Missing required env vars: {', '.join(missing)}"
            )

        self._base = f"{nb_url}/ServicesAPI/API"
        self._username: str = nb_username
        self._password: str = nb_password
        self._verify_ssl = verify_ssl
        self._tenant_name = tenant_name
        self._domain_name = domain_name

        self._token: str = ""
        self._tenant_id: str = ""
        self._domain_id: str = ""

        if not verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        self._session = requests.Session()

    # ── Internal helpers ───────────────────────────────────────────────────

    def _auth_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "token": self._token,
        }

    def _check(self, data: dict, context: str = "") -> None:
        """Raise NetBrainError if the API returned a non-OK status code."""
        code = data.get("statusCode")
        if code != NB_STATUS_OK:
            desc = data.get("statusDescription", "unknown error")
            label = f" ({context})" if context else ""
            raise NetBrainError(f"NetBrain API error{label}: [{code}] {desc}")

    def _get(self, path: str, params: dict | None = None) -> dict:
        url = f"{self._base}{path}"
        last_exc: Exception | None = None
        for attempt in range(1, _GET_MAX_ATTEMPTS + 1):
            try:
                resp = self._session.get(
                    url, headers=self._auth_headers(), params=params,
                    verify=self._verify_ssl, timeout=60,
                )
                # Session token expired/invalid — re-login and retry.
                if resp.status_code == 401 and attempt < _GET_MAX_ATTEMPTS:
                    self._reauthenticate()
                    time.sleep(_GET_BACKOFF_SECONDS)
                    continue
                resp.raise_for_status()
                data: dict = resp.json()
                self._check(data, context=path)
                return data
            except (requests.ConnectionError, requests.Timeout) as exc:
                # Transient network failure (e.g. connection reset by peer).
                last_exc = exc
                if attempt < _GET_MAX_ATTEMPTS:
                    time.sleep(_GET_BACKOFF_SECONDS * attempt)
                    continue
                raise
        # Should be unreachable, but keeps type checkers happy.
        if last_exc is not None:
            raise last_exc
        raise NetBrainError(f"GET {path} failed after {_GET_MAX_ATTEMPTS} attempts")

    def _reauthenticate(self) -> None:
        """Re-establish the session and re-activate the working domain.

        Called when a request fails with 401 (expired token) during a long run.
        Runs the full login → tenant → domain activation sequence again.
        """
        try:
            self.authenticate()
        except Exception:
            # If re-auth fails the subsequent request will surface the error.
            pass

    # ── Authentication ─────────────────────────────────────────────────────

    def login(self) -> None:
        """Obtain a session token from NetBrain."""
        url = f"{self._base}/V1/Session"
        resp = self._session.post(
            url,
            json={"username": self._username, "password": self._password},
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            verify=self._verify_ssl,
            timeout=30,
        )
        resp.raise_for_status()
        data: dict = resp.json()
        if data.get("statusCode") != NB_STATUS_OK:
            raise NetBrainAuthError(
                f"Login failed: [{data.get('statusCode')}] {data.get('statusDescription')}"
            )
        self._token = data["token"]

    def _pick_tenant(self) -> dict:
        data = self._get("/V1/CMDB/Tenants")
        tenants: list[dict] = data.get("tenants", [])
        if not tenants:
            raise NetBrainAuthError("No accessible tenants found")
        if self._tenant_name:
            match = next((t for t in tenants if t["tenantName"] == self._tenant_name), None)
            if not match:
                avail = [t["tenantName"] for t in tenants]
                raise NetBrainAuthError(
                    f"Tenant '{self._tenant_name}' not found. Available: {avail}"
                )
            return match
        return tenants[0]

    def _pick_domain(self, tenant_id: str) -> dict:
        data = self._get("/V1/CMDB/Domains", params={"tenantId": tenant_id})
        domains: list[dict] = data.get("domains", [])
        if not domains:
            raise NetBrainAuthError(f"No accessible domains in tenant '{tenant_id}'")
        if self._domain_name:
            match = next((d for d in domains if d["domainName"] == self._domain_name), None)
            if not match:
                avail = [d["domainName"] for d in domains]
                raise NetBrainAuthError(
                    f"Domain '{self._domain_name}' not found. Available: {avail}"
                )
            return match
        return domains[0]

    def authenticate(self) -> tuple[str, str]:
        """
        Full auth sequence: login → pick tenant → pick domain → activate.

        Returns:
            (tenant_name, domain_name) of the activated session.
        """
        self.login()

        tenant = self._pick_tenant()
        self._tenant_id = tenant["tenantId"]
        tenant_name = tenant["tenantName"]

        domain = self._pick_domain(self._tenant_id)
        self._domain_id = domain["domainId"]
        domain_name = domain["domainName"]

        resp = self._session.put(
            f"{self._base}/V1/Session/CurrentDomain",
            headers=self._auth_headers(),
            json={"tenantId": self._tenant_id, "domainId": self._domain_id},
            verify=self._verify_ssl,
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("statusCode") != NB_STATUS_OK:
            raise NetBrainAuthError(
                f"Set domain failed: [{data.get('statusCode')}] {data.get('statusDescription')}"
            )

        return tenant_name, domain_name

    def logout(self) -> None:
        """Invalidate the current session token."""
        try:
            self._session.delete(
                f"{self._base}/V1/Session",
                headers=self._auth_headers(),
                verify=self._verify_ssl,
                timeout=10,
            )
        except Exception:
            pass
        finally:
            self._token = ""

    # ── CMDB data access ───────────────────────────────────────────────────

    def get_devices(self, page_size: int = DEFAULT_PAGE_SIZE) -> list[dict]:
        """
        Fetch all devices with full attributes (paginated).

        With fullattr=1 & version=1 the response returns a flat attribute
        dict per device containing at minimum:
          id, name, mgmtIP, mgmtIntf, subTypeName, vendor, model, ver,
          sn, site, oid, driverName, fDiscoveryTime, lDiscoveryTime

        Returns:
            List of device attribute dicts.
        """
        all_devices: list[dict] = []
        skip = 0
        while True:
            data = self._get(
                "/V1/CMDB/Devices",
                params={
                    "fullattr": 1,
                    "version": 1,
                    "skip": skip,
                    "limit": page_size,
                },
            )
            batch: list[dict] = data.get("devices", [])
            if not batch:
                break
            for item in batch:
                # R12 may nest attributes under an "attributes" key
                nested = item.get("attributes")
                attrs: dict = nested if isinstance(nested, dict) else item
                all_devices.append(attrs)
            if len(batch) < page_size:
                break  # last page
            skip += page_size
        return all_devices

    def get_device_attributes(self, hostname: str) -> dict:
        """
        Fetch all attributes for a single device by hostname.

        Returns the flat attributes dict, or {} if not found.
        """
        data = self._get(
            "/V1/CMDB/Devices/Attributes",
            params={"hostname": hostname},
        )
        return data.get("attributes", {})

    def get_site_info(
        self,
        site_path: str | None = None,
        site_id: str | None = None,
    ) -> dict:
        """
        Look up site metadata by path (e.g. 'My Network\\US\\Boston') or ID.

        Returns the siteInfo dict, or {} if not found.
        """
        params: dict[str, str] = {}
        if site_path:
            params["sitePath"] = site_path
        if site_id:
            params["siteId"] = site_id
        data = self._get("/V1/CMDB/Sites/SiteInfo", params=params)
        info: list[dict] = data.get("siteInfo", [])
        return info[0] if info else {}

    def list_tenants(self) -> list[dict]:
        """Return all accessible tenants (diagnostic / multi-domain use)."""
        return self._get("/V1/CMDB/Tenants").get("tenants", [])

    def list_domains(self, tenant_id: str) -> list[dict]:
        """Return all accessible domains for a tenant."""
        return self._get("/V1/CMDB/Domains", params={"tenantId": tenant_id}).get("domains", [])

    def get_interface_attributes(self, hostname: str) -> dict[str, dict]:
        """
        Get all physical interface attributes for a device by hostname.

        Returns a dict of interface_name → attribute dict.  Key attributes:
          name        — interface name  (e.g. "GigabitEthernet0/1")
          ips         — list of {ip, ipLoc, maskLen}
          mibIndex    — SNMP ifIndex integer
          bandwidth   — interface bandwidth (vendor-specific units)
          intfStatus  — "admin_state/protocol_state"  e.g. "up/up", "up/down"
          descr       — interface description
          macAddr     — MAC address
          speed       — speed string  (e.g. "auto", "1000")

        Returns {} if the device has no interfaces or the call fails.
        """
        try:
            data = self._get(
                "/V1/CMDB/Interfaces/Attributes",
                params={"hostname": hostname},
            )
            return data.get("attributes", {})
        except NetBrainError:
            return {}

    def get_interface_names(self, hostname: str) -> list[str]:
        """
        Get the list of interface names for a device (lighter-weight than full attributes).
        Falls back to empty list on error.
        """
        try:
            data = self._get("/V1/CMDB/Interfaces", params={"hostname": hostname})
            return data.get("interfaces", [])
        except NetBrainError:
            return []

    def get_lldp_neighbors(self, hostname: str) -> list[dict]:
        """
        Fetch the LLDP neighbor table for a device from its current baseline.

        Uses the DeviceTableData API with tableName="lldpNbrTable".
        Returns a list of dicts keyed by column name, or [] if unavailable.

        Typical column names (vendor-dependent):
          "Local Port"              — local interface name where neighbour was seen
          "Remote Chassis ID Type"  — chassis ID subtype (int or string)
          "Remote Chassis ID"       — remote chassis identifier
          "Remote Port ID Type"     — port ID subtype
          "Remote Port ID"          — remote port identifier
          "Port Description"        — remote port description
          "System Name"             — remote system name
          "System Description"      — remote system description
        """
        try:
            data = self._get(
                "/V1/CMDB/Devices/DeviceTableData",
                params={
                    "hostname":  hostname,
                    "tableName": "lldpNbrTable",
                    "pageIndex": 0,
                    "pageSize":  0,
                },
            )
            columns: list[str] = data.get("columns", [])
            rows: list[list]   = data.get("rows", [])
            if not columns or not rows:
                return []
            return [dict(zip(columns, row)) for row in rows]
        except NetBrainError:
            return []

    def get_bgp_neighbors(self, hostname: str) -> list[dict]:
        """
        Fetch the BGP neighbour table for a device from its current baseline.

        Uses the DeviceTableData API (newer, paginated replacement for DeviceRawData).
        Returns a list of dicts keyed by column name.  Returns [] if the device
        has no BGP config, the table is empty, or the call fails.

        BGP table column names vary by vendor/platform.  Common patterns:
          Cisco IOS: ["Neighbor", "V", "AS", "MsgRcvd", ..., "Up/Down", "State/PfxRcd"]
          Junos:     ["Peer", "AS", "Type", "State", ...]
        Use the helper functions in sync_status.py to normalise column names.
        """
        try:
            data = self._get(
                "/V1/CMDB/Devices/DeviceTableData",
                params={
                    "hostname":   hostname,
                    "tableName":  "bgpNbrTable",
                    "pageIndex":  0,
                    "pageSize":   0,   # 0 = return all rows
                },
            )
            columns: list[str] = data.get("columns", [])
            rows: list[list]   = data.get("rows", [])
            if not columns or not rows:
                return []
            return [dict(zip(columns, row)) for row in rows]
        except NetBrainError:
            return []

    def get_one_ip_table(self, page_size: int = 10000) -> list[dict]:
        """
        Fetch the full One-IP table for the active domain.

        The One-IP table records every discovered IP address together with the
        LAN segment (subnet) it belongs to, the device/interface it is on, and
        how it was learned.  It is populated during Layer-2 topology discovery.

        Uses cursor-mode pagination (recommended for large tables): the first
        request omits ``afterId``; each subsequent request passes the previous
        page's ``paging.nextAfterId`` until ``paging.hasMore`` is false.

        Returns a list of record dicts.  Key fields (see NetBrain docs):
          lanSegment    — IP subnet in CIDR notation (e.g. "10.1.2.0/24")
          ip            — IP address
          devName       — device the IP is configured on
          interfaceName — interface the IP is on
          sourceDevice  — device this record was discovered from
          source        — how the record was learned (e.g. "Device Interface")
          userFlag      — numeric learn-source flag (9 = device interface)

        Returns [] if the table is empty or the call fails.
        """
        records: list[dict] = []
        after_id: str | None = None
        # Hard cap on iterations to avoid an unbounded loop if the server
        # never reports hasMore=false.
        for _ in range(1000):
            params: dict[str, object] = {"count": page_size}
            if after_id:
                params["afterId"] = after_id
            try:
                data = self._get("/V1/CMDB/Topology/OneIPTable", params=params)
            except NetBrainError:
                break
            batch: list[dict] = data.get("OneIPList", [])
            records.extend(batch)
            paging: dict = data.get("paging", {}) or {}
            if not paging.get("hasMore"):
                break
            next_after = paging.get("nextAfterId")
            if not next_after:
                break
            after_id = next_after
        return records

    # ── Context manager ────────────────────────────────────────────────────

    def __enter__(self) -> "NetBrainClient":
        self.authenticate()
        return self

    def __exit__(self, *_: Any) -> None:
        self.logout()
