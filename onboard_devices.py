#!/usr/bin/env python3
"""
NetBrain → Kentik device onboarding script.

Uses NetBrain as the source of truth for network device inventory.
Ensures all discovered devices and their sites are registered in Kentik
as NMS-monitored devices.  Tracks onboarded state in CSV files so that
only new or changed resources are written to Kentik on subsequent runs.

NetBrain credentials:  loaded from environment variables (NB_URL, NB_USERNAME, NB_PASSWORD)
Kentik credentials:    loaded from environment variables

Required environment variables:
    KENTIK_EMAIL        — Kentik account email
    KENTIK_API_TOKEN    — Kentik API token
    KENTIK_PLAN_ID      — Kentik plan ID used when creating new devices

Optional environment variables:
    KENTIK_API_URL      — Kentik API base URL (default: https://grpc.api.kentik.com)
    NB_TENANT           — NetBrain tenant name  (default: first accessible)
    NB_DOMAIN           — NetBrain domain name  (default: first accessible)
    NB_DATA_DIR         — Directory for CSV state files (default: ./data)
    NB_VERIFY_SSL       — Verify TLS certs (default: true; set false for lab/self-signed)

Usage:
    python3 onboard_devices.py [--dry-run] [--tenant NAME] [--domain NAME]
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import math
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from netbrain_client import NetBrainClient, NetBrainError

# ── IPv4 preference ──────────────────────────────────────────────────────────
# Some networks have broken IPv6 routing to the Kentik API: connections to the
# AAAA record hang in SYN_SENT and the socket connect timeout is not honoured
# reliably (observed on macOS), stalling the whole sync. Force IPv4 for all
# outbound connections (covers both urllib for Kentik and requests for
# NetBrain). Set NB_FORCE_IPV4=false to disable.
if os.environ.get("NB_FORCE_IPV4", "true").lower() == "true":
    _orig_getaddrinfo = socket.getaddrinfo

    def _ipv4_only_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):  # noqa: A002
        return _orig_getaddrinfo(host, port, socket.AF_INET, type, proto, flags)

    socket.getaddrinfo = _ipv4_only_getaddrinfo  # type: ignore[assignment]

# ── Configuration ──────────────────────────────────────────────────────────

KENTIK_EMAIL     = os.environ.get("KENTIK_EMAIL", "")
KENTIK_API_TOKEN = os.environ.get("KENTIK_API_TOKEN", "")
KENTIK_API_URL   = os.environ.get("KENTIK_API_URL", "https://grpc.api.kentik.com").rstrip("/")
KENTIK_PLAN_ID   = os.environ.get("KENTIK_PLAN_ID", "")

NB_TENANT    = os.environ.get("NB_TENANT", "")
NB_DOMAIN    = os.environ.get("NB_DOMAIN", "")
VERIFY_SSL   = os.environ.get("NB_VERIFY_SSL", "true").lower() == "true"
DATA_DIR     = Path(os.environ.get("NB_DATA_DIR", "./data"))

# Comma-separated subtype keywords that OVERRIDE the skip list (whitelist).
# Use to allow servers/appliances that should still appear in Kentik.
# Defaults: infoblox, nios.  Extend via env var.
NB_DEVICE_WHITELIST = os.environ.get("NB_DEVICE_WHITELIST", "infoblox,nios")
# Extra skip keywords appended to the built-in list (comma-separated).
NB_SKIP_EXTRA       = os.environ.get("NB_SKIP_EXTRA", "")

# ── Device-filter config ───────────────────────────────────────────────────
# Comma-separated subtype keywords that OVERRIDE the skip list.
# Use to whitelist servers/appliances that should be in Kentik (e.g. Infoblox).
# Defaults: infoblox, nios.  Extend via env var.
NB_DEVICE_WHITELIST = os.environ.get("NB_DEVICE_WHITELIST", "infoblox,nios")
# Additional skip keywords beyond the built-in list (comma-separated).
NB_SKIP_EXTRA       = os.environ.get("NB_SKIP_EXTRA", "")

SITES_CSV      = DATA_DIR / "kentik_sites.csv"
DEVICES_CSV    = DATA_DIR / "kentik_devices.csv"
INTERFACES_CSV = DATA_DIR / "kentik_interfaces.csv"
MARKETS_CSV    = DATA_DIR / "kentik_site_markets.csv"
CREATED_JSON   = DATA_DIR / "created_resources.json"

SITES_FIELDNAMES = [
    "nb_site_path", "leaf_title", "market_name", "kentik_site_id",
    "lan_segment_count", "last_updated",
]
MARKETS_FIELDNAMES = [
    "market_name", "kentik_market_id", "last_updated",
]
DEVICES_FIELDNAMES = [
    "nb_device_id", "hostname", "mgmt_ip",
    "kentik_device_name", "kentik_device_id", "kentik_site_id",
    "vendor", "model", "version", "subtype_name",
    "onboarded_at", "last_seen",
]
INTERFACES_FIELDNAMES = [
    "composite_key",                              # "{nb_device_id}|{if_name}"
    "nb_device_id", "hostname", "if_name",
    "snmp_id",                                    # mibIndex from NetBrain
    "kentik_device_id", "kentik_interface_id",
    "interface_ip", "speed_raw", "description",
    "onboarded_at", "last_seen",
]

# ── Device-subtype mapping ─────────────────────────────────────────────────
#
# NetBrain subTypeName (e.g. "Cisco IOS Router") → Kentik deviceSubtype.
# Keyword matching is case-insensitive; first match wins.
# Only Kentik-valid flow device subtypes are used; unknown/L2/wireless devices
# fall back to the generic "router" (NetFlow-enabled router) subtype.
# Fallback: "router".

_SUBTYPE_KEYWORDS: list[tuple[str, str]] = [
    ("asa",         "cisco_asa"),
    ("palo alto",   "paloalto"),
    ("paloalto",    "paloalto"),
    ("fortinet",    "fortinet_fortigate"),
    ("fortigate",   "fortinet_fortigate"),
    ("meraki",      "meraki"),
    ("silver peak", "silverpeak"),
    ("silverpeak",  "silverpeak"),
    ("velocloud",   "vmware_velocloud"),
    ("viptela",     "viptela"),
    ("versa",       "versa"),
    ("vsphere",     "vmware_vsphere"),
    ("vcenter",     "vmware_vsphere"),
    # Everything else (routers, switches, wireless, firewalls, load balancers,
    # hosts) maps to the generic NetFlow router subtype.
    ("router",      "router"),
]


def _map_subtype(subtype_name: str) -> str:
    """Map a NetBrain subTypeName string to a Kentik device subtype."""
    lower = subtype_name.lower()
    for keyword, kentik_type in _SUBTYPE_KEYWORDS:
        if keyword in lower:
            return kentik_type
    return "router"  # safe default for unknown network devices


# ── Device filtering ────────────────────────────────────────────────────────
#
# Vendors that unconditionally indicate network infrastructure.
# Devices from these vendors are onboarded regardless of subTypeName.
_NETWORK_VENDORS: frozenset[str] = frozenset({
    "cisco", "juniper", "arista", "palo alto", "fortinet", "fortigate",
    "f5", "a10", "radware", "citrix",
    "check point", "sonicwall", "barracuda", "watchguard",
    "brocade", "extreme", "foundry", "allied",
    "nokia", "ericsson", "huawei",
    "netscout", "riverbed", "silver peak", "velocloud", "viptela",
    "meraki", "ubiquiti",
})

# Subtype/vendor keywords that indicate compute, cloud, or container resources.
# These take precedence over the network-vendor rule (but not the whitelist),
# so access points / phones / servers are skipped even from network vendors.
_SKIP_SUBTYPE_KEYWORDS: frozenset[str] = frozenset({
    "virtual machine",
    "container",
    "docker",
    "kubernetes",
    "ec2",
    "cloud",
    "endpoint",
    "end system",
    "server",
    "workstation",
    "desktop",
    "phone",
    "vdi",
    "vm host",
    "wap",
    "lwap",
    "access point",
})


def _build_whitelist() -> frozenset[str]:
    """
    Build the device whitelist from NB_DEVICE_WHITELIST.

    Whitelist entries override the skip list; useful for Infoblox appliances,
    Linux monitoring hosts, and other non-network devices that should still
    appear in Kentik.  Defaults: infoblox, nios.
    """
    defaults = {"infoblox", "nios"}
    extra    = {k.strip().lower() for k in NB_DEVICE_WHITELIST.split(",") if k.strip()}
    return frozenset(defaults | extra)


def _should_skip_device(
    subtype_name: str,
    vendor: str,
    whitelist: frozenset[str],
) -> tuple[bool, str]:
    """
    Return (skip, reason).  skip=True means do not onboard this device.

    Priority order:
      1. subtype/vendor matches user whitelist → keep (explicit override)
      2. subtype/vendor matches skip keywords → skip (returns reason string)
         Skip keywords win over the network-vendor rule so that access points
         (WAP/LWAP), phones, servers, etc. are excluded even when they come
         from a network vendor such as Cisco.
      3. Vendor matches a known network-infrastructure vendor → keep
      4. Default → keep
    """
    lower_sub = (subtype_name or "").lower()
    lower_vnd = (vendor       or "").lower()
    combined  = f"{lower_sub} {lower_vnd}"

    for kw in whitelist:
        if kw in combined:
            return False, ""

    user_skip = frozenset(k.strip().lower() for k in NB_SKIP_EXTRA.split(",") if k.strip())
    for kw in _SKIP_SUBTYPE_KEYWORDS | user_skip:
        if kw in combined:
            return True, f"'{subtype_name or '(none)'}' matches skip filter '{kw}'"

    for nv in _NETWORK_VENDORS:
        if nv in lower_vnd or nv in lower_sub:
            return False, ""

    return False, ""


def _build_ha_map(
    nb_devices: list[dict],
) -> tuple[dict[str, str], set[str]]:
    """
    Detect devices sharing a management IP (HA / floating-VIP pairs).

    The device whose hostname sorts first alphabetically becomes the primary.
    All others for that IP are marked as secondaries and will be skipped to
    avoid duplicate-IP conflicts in Kentik.

    Returns:
        ha_annotations — primary nb_device_id → peer-hostname annotation string
        ha_skip_ids    — set of nb_device_ids to skip (non-primary HA members)
    """
    ip_buckets: dict[str, list[dict]] = {}
    for dev in nb_devices:
        ip = dev.get("mgmtIP", "").strip()
        hn = (dev.get("name") or dev.get("hostname", "")).strip()
        if ip and hn:
            ip_buckets.setdefault(ip, []).append(dev)

    ha_annotations: dict[str, str] = {}
    ha_skip_ids: set[str] = set()

    for ip, devs in ip_buckets.items():
        if len(devs) < 2:
            continue
        sorted_devs = sorted(
            devs, key=lambda d: (d.get("name") or d.get("hostname", "")).lower()
        )
        primary     = sorted_devs[0]
        secondaries = sorted_devs[1:]
        primary_id  = primary.get("id", "")
        peer_names  = [d.get("name") or d.get("hostname", "") for d in secondaries]
        ha_annotations[primary_id] = ", ".join(peer_names)
        for sec in secondaries:
            sec_id = sec.get("id", "")
            if sec_id:
                ha_skip_ids.add(sec_id)

    return ha_annotations, ha_skip_ids


def _sanitize_device_name(raw: str) -> str:
    """
    Produce a Kentik-valid device name: alphanumeric + underscores, 4–60 chars.
    Falls back to 'nb_<sanitized>' if the result is too short.
    """
    name = re.sub(r"[^a-zA-Z0-9_]", "_", raw).strip("_")
    if len(name) < 4:
        name = "nb_" + name
    return name[:60]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

# ── Created-resources tracking ───────────────────────────────────────────────────

_EMPTY_CREATED: dict = {
    "schema_version": 1,
    "last_run": "",
    "sites":        {},  # kentik_id → {title, nb_path, created_at}
    "site_markets": {},  # kentik_id → {name, was_created, added_site_ids, created_at}
    "devices":      {},  # kentik_id → {name, nb_id, created_at}
    "interfaces":   {},  # kentik_id → {name, device_id, created_at}
}


def load_created_resources() -> dict:
    """Load created_resources.json, or return an empty structure."""
    if not CREATED_JSON.exists():
        return {k: (dict(v) if isinstance(v, dict) else v)
                for k, v in _EMPTY_CREATED.items()}
    try:
        return json.loads(CREATED_JSON.read_text())
    except (json.JSONDecodeError, OSError):
        return {k: (dict(v) if isinstance(v, dict) else v)
                for k, v in _EMPTY_CREATED.items()}


def save_created_resources(created: dict) -> None:
    """Persist created_resources.json so teardown.py can clean up."""
    CREATED_JSON.parent.mkdir(parents=True, exist_ok=True)
    created["last_run"] = _now_iso()
    CREATED_JSON.write_text(json.dumps(created, indent=2))

# ── CSV state helpers ──────────────────────────────────────────────────────

def load_csv(path: Path, key_field: str) -> dict[str, dict]:
    """Load a CSV state file into a dict keyed by key_field."""
    if not path.exists():
        return {}
    result: dict[str, dict] = {}
    with path.open(newline="") as fh:
        for row in csv.DictReader(fh):
            k = row.get(key_field, "").strip()
            if k:
                result[k] = row
    return result


def save_csv(path: Path, fieldnames: list[str], rows: dict[str, dict]) -> None:
    """Persist a dict of rows to a CSV file, creating parent dirs as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows.values():
            writer.writerow(row)


# ── Kentik REST client ─────────────────────────────────────────────────────

class KentikClient:
    """Minimal Kentik REST client using only stdlib (no extra dependencies)."""

    def __init__(self) -> None:
        if not all([KENTIK_EMAIL, KENTIK_API_TOKEN]):
            raise RuntimeError("KENTIK_EMAIL and KENTIK_API_TOKEN must be set")
        self._headers = {
            "X-CH-Auth-Email":     KENTIK_EMAIL,
            "X-CH-Auth-API-Token": KENTIK_API_TOKEN,
            "Content-Type":        "application/json",
            "Accept":              "application/json",
        }
        # Rate-limit state parsed from x-ratelimit-* response headers, used to
        # pace requests proactively and avoid hitting 429s in the first place.
        self._rl_remaining: int | None = None   # requests left in current window
        self._rl_reset_at:  float      = 0.0    # monotonic time the window resets

    _MAX_RETRIES = 5
    # When the remaining budget drops to/below this, start pacing requests by
    # spreading the remainder across the reset window.
    _RL_LOW_WATER = 5

    def _throttle(self) -> None:
        """Sleep, if needed, to stay within the server's rate-limit budget.

        Uses the most recent x-ratelimit-remaining / x-ratelimit-reset values to
        pace requests so we rarely (ideally never) receive a 429.
        """
        if self._rl_remaining is None:
            return
        reset_in = max(0.0, self._rl_reset_at - time.monotonic())
        if self._rl_remaining <= 0:
            # Budget exhausted — wait for the window to reset.
            wait = reset_in + 0.5
        elif self._rl_remaining <= self._RL_LOW_WATER:
            # Spread the remaining requests evenly across the rest of the window.
            wait = reset_in / (self._rl_remaining + 1)
        else:
            wait = 0.0
        if wait > 0:
            time.sleep(wait)

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        url  = KENTIK_API_URL + path
        data = json.dumps(body).encode() if body else None

        for attempt in range(self._MAX_RETRIES + 1):
            # Pace ourselves before sending to avoid tripping the rate limit.
            self._throttle()
            req = urllib.request.Request(url, data=data, method=method)
            for k, v in self._headers.items():
                req.add_header(k, v)
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    self._check_rate_limit_headers(resp, path)
                    raw = resp.read().decode()
                    return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as exc:
                # Even on error responses, update our budget from the headers.
                self._check_rate_limit_headers(exc, path)
                if exc.code == 429 and attempt < self._MAX_RETRIES:
                    wait = self._retry_wait(exc, attempt)
                    print(
                        f"[warn] Kentik rate-limited (429) on {method} {path}; "
                        f"retrying in {wait:.1f}s "
                        f"(attempt {attempt + 1}/{self._MAX_RETRIES})",
                        file=sys.stderr,
                    )
                    time.sleep(wait)
                    continue
                body_text = exc.read().decode(errors="replace")
                raise RuntimeError(
                    f"Kentik {method} {path} HTTP {exc.code}: {body_text[:400]}"
                ) from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                # Transient network failure (connection reset/refused, timeout).
                # Retry with backoff before giving up.
                if attempt < self._MAX_RETRIES:
                    wait = 2.0 * (attempt + 1)
                    print(
                        f"[warn] Kentik network error on {method} {path}: {exc}; "
                        f"retrying in {wait:.1f}s "
                        f"(attempt {attempt + 1}/{self._MAX_RETRIES})",
                        file=sys.stderr,
                    )
                    time.sleep(wait)
                    continue
                raise RuntimeError(
                    f"Kentik {method} {path}: network error after "
                    f"{self._MAX_RETRIES} retries: {exc}"
                ) from exc

        raise RuntimeError(
            f"Kentik {method} {path}: exceeded {self._MAX_RETRIES} rate-limit retries"
        )

    @staticmethod
    def _first_int(value: str | None) -> int | None:
        """Parse the leading integer from a header like '60, 60;w=60' or '59'."""
        if not value:
            return None
        m = re.match(r"\s*(\d+)", value)
        return int(m.group(1)) if m else None

    def _check_rate_limit_headers(self, resp: object, path: str) -> None:
        """Record the current rate-limit budget from the response headers.

        Parses the standard headers returned by the Kentik gateway:
          x-ratelimit-remaining e.g. '59'  (requests left this window)
          x-ratelimit-reset     e.g. '31'  (seconds until window reset)
        The values feed _throttle() so we can pace requests proactively and
        avoid tripping the limit.
        """
        try:
            headers = getattr(resp, "headers", None)
            if headers is None:
                return
            remaining = self._first_int(headers.get("X-RateLimit-Remaining"))
            reset     = self._first_int(headers.get("X-RateLimit-Reset"))

            if remaining is not None:
                self._rl_remaining = remaining
            if reset is not None:
                self._rl_reset_at = time.monotonic() + reset
        except (ValueError, TypeError, AttributeError):
            pass

    @staticmethod
    def _retry_wait(exc: urllib.error.HTTPError, attempt: int) -> float:
        """
        Compute wait time (seconds) after a 429.

        Priority:
          1. ``Retry-After`` header (seconds to wait — RFC 7231)
          2. ``X-RateLimit-Reset`` header (seconds until the window resets)
          3. Exponential back-off: 2^(attempt+1) s, capped at 60 s
        """
        retry_after = exc.headers.get("Retry-After", "")
        if retry_after:
            try:
                return max(1.0, float(retry_after))
            except ValueError:
                pass
        reset = exc.headers.get("X-RateLimit-Reset", "")
        if reset:
            try:
                # Kentik returns seconds remaining until the window resets (a
                # small relative value like '31'), not a Unix timestamp.
                return max(1.0, float(reset) + 0.5)
            except ValueError:
                pass
        return min(60.0, 2.0 ** (attempt + 1))

    # Sites (v202509) ──────────────────────────────────────────────────────

    def list_sites(self) -> list[dict]:
        return self._request("GET", "/site/v202509/sites").get("sites", [])

    def create_site(
        self,
        title: str,
        site_type: str = "SITE_TYPE_OTHER",
        address_classification: dict | None = None,
    ) -> dict:
        site: dict = {"title": title, "type": site_type}
        if address_classification:
            site["addressClassification"] = address_classification
        return self._request("POST", "/site/v202509/sites", {"site": site}).get("site", {})

    def update_site(
        self,
        site_id: str,
        title: str,
        site_type: str = "SITE_TYPE_OTHER",
        address_classification: dict | None = None,
    ) -> dict:
        site: dict = {"id": site_id, "title": title, "type": site_type}
        if address_classification is not None:
            site["addressClassification"] = address_classification
        return self._request(
            "PUT", f"/site/v202509/sites/{site_id}", {"site": site}
        ).get("site", {})

    def delete_site(self, site_id: str) -> None:
        self._request("DELETE", f"/site/v202509/sites/{site_id}")

    # Site markets (v202509) ───────────────────────────────────────────────

    def list_site_markets(self) -> list[dict]:
        return self._request("GET", "/site/v202509/site_markets").get("siteMarkets", [])

    def create_site_market(self, name: str, site_ids: list[str]) -> dict:
        body = {"siteMarket": {"name": name, "siteIds": site_ids}}
        return self._request("POST", "/site/v202509/site_markets", body).get("siteMarket", {})

    def update_site_market(self, market_id: str, name: str, site_ids: list[str]) -> dict:
        body = {"siteMarket": {"id": market_id, "name": name, "siteIds": site_ids}}
        return self._request("PUT", f"/site/v202509/site_markets/{market_id}", body).get("siteMarket", {})

    def delete_site_market(self, market_id: str) -> None:
        self._request("DELETE", f"/site/v202509/site_markets/{market_id}")

    # Devices (v202504beta2) ───────────────────────────────────────────────

    def list_devices(self) -> list[dict]:
        return self._request("GET", "/device/v202504beta2/device").get("devices", [])

    def create_device(self, payload: dict) -> dict:
        return self._request(
            "POST", "/device/v202504beta2/device", {"device": payload}
        ).get("device", {})

    def update_device(self, device_id: str, payload: dict) -> dict:
        payload = dict(payload)  # avoid mutating caller's dict
        payload["id"] = device_id
        return self._request(
            "PUT", f"/device/v202504beta2/device/{device_id}", {"device": payload}
        ).get("device", {})

    def delete_device(self, device_id: str) -> None:
        """Delete a device — Kentik requires two calls (archive then permanent remove)."""
        self._request("DELETE", f"/device/v202504beta2/device/{device_id}")
        self._request("DELETE", f"/device/v202504beta2/device/{device_id}")

    # Interfaces (v202108alpha1) ───────────────────────────────────────────

    def list_interfaces(self) -> list[dict]:
        return self._request("GET", "/interface/v202108alpha1/interfaces").get("interfaces", [])

    def create_interface(self, payload: dict) -> dict:
        return self._request(
            "POST", "/interface/v202108alpha1/interfaces", {"interface": payload}
        ).get("interface", {})

    def update_interface(self, interface_id: str, payload: dict) -> dict:
        payload = dict(payload)
        payload["id"] = interface_id
        return self._request(
            "PUT", f"/interface/v202108alpha1/interfaces/{interface_id}", {"interface": payload}
        ).get("interface", {})

    def delete_interface(self, interface_id: str) -> None:
        self._request("DELETE", f"/interface/v202108alpha1/interfaces/{interface_id}")


# ── Site name helpers ───────────────────────────────────────────────────────────

def _nb_site_to_leaf_and_market(nb_site_path: str) -> tuple[str, str | None]:
    """
    Parse a NetBrain site path into (leaf_site_title, market_name).

    NetBrain uses backslash separators and a "My Network" root prefix.
    The "Auto Site" prefix used for cloud-discovered sites is also stripped.

    Examples:
      "My Network\\NALA\\Boston"                 → ("Boston",    "NALA")
      "My Network\\Auto Site\\AWS\\us-east-1"   → ("us-east-1", "AWS")
      "My Network\\EMEA\\London"                 → ("London",    "EMEA")
      "My Network\\Unassigned"                   → ("Unassigned", None)
    """
    path = nb_site_path.replace("\\\\", "/").replace("\\", "/")
    if path.startswith("My Network/"):
        path = path[len("My Network/"):]
    if path.startswith("Auto Site/"):
        path = path[len("Auto Site/"):]
    parts = [p.strip() for p in path.split("/") if p.strip()]
    if not parts:
        return nb_site_path, None
    leaf   = parts[-1]
    market = parts[-2] if len(parts) >= 2 else None
    return leaf, market


def _build_site_name_map(nb_paths: set[str]) -> dict[str, tuple[str, str | None]]:
    """
    Map each unique NetBrain site path to (site_title, market_name).

    The site title is the leaf segment.  If two different paths yield the
    same leaf name, the market name is appended in parentheses to disambiguate
    (e.g. "Boston (NALA)" vs "Boston (EMEA)").
    """
    raw: dict[str, tuple[str, str | None]] = {}
    leaf_count: dict[str, int] = {}
    for path in nb_paths:
        leaf, market = _nb_site_to_leaf_and_market(path)
        raw[path] = (leaf, market)
        leaf_count[leaf] = leaf_count.get(leaf, 0) + 1

    result: dict[str, tuple[str, str | None]] = {}
    for path, (leaf, market) in raw.items():
        title = f"{leaf} ({market})" if leaf_count[leaf] > 1 and market else leaf
        result[path] = (title, market)
    return result


# ── LAN segment helpers ──────────────────────────────────────────────────────

# One-IP userFlag value indicating the record came from a device's own
# interface configuration (a routed/switched subnet, i.e. infrastructure).
_ONE_IP_USERFLAG_DEVICE_INTERFACE = 9


def _normalize_cidr(value: str) -> str | None:
    """
    Validate and normalise a CIDR string (e.g. "10.1.2.5/24" → "10.1.2.0/24").

    Returns the canonical network prefix, or None if the value is not a valid
    IPv4/IPv6 CIDR.
    """
    value = (value or "").strip()
    if not value or "/" not in value:
        return None
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return None


def _consolidate_cidrs(cidrs: set[str] | list[str]) -> list[str]:
    """
    Drop prefixes that are already covered by a broader prefix in the set.

    For example, if ``10.1.1.0/24`` is present, the redundant host routes
    ``10.1.1.5/32`` and ``10.1.1.9/32`` are removed. Only strict containment
    is removed — no new supernets are synthesised (i.e. two adjacent /25s are
    NOT collapsed into a /24 that was never actually configured).

    Returns a sorted list of the surviving prefixes.
    """
    nets = []
    for c in set(cidrs):
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue

    kept = []
    for net in nets:
        covered = any(
            other != net
            and other.version == net.version
            and net.subnet_of(other)  # type: ignore[arg-type]
            for other in nets
        )
        if not covered:
            kept.append(net)

    return sorted({str(n) for n in kept})


def _build_lan_by_site(
    one_ip_records: list[dict],
    dev_name_to_path: dict[str, str],
) -> dict[str, dict[str, list[str]]]:
    """
    Group One-IP LAN segments by NetBrain site path.

    Each One-IP record's ``devName`` is matched to a known device's site path.
    Records whose device is not part of the onboarded inventory are skipped
    (they cannot be attributed to a site).

    Segments learned from a device's own interface (userFlag 9 / source
    "Device Interface") are classified as *infrastructure* networks; all other
    site-attributable segments are classified as *other* networks.

    Redundant prefixes are consolidated per bucket: a more-specific prefix
    (e.g. a /32 host route) is dropped when a broader prefix that contains it
    is already present.

    Returns: nb_site_path → {"infrastructure": [cidr, ...], "other": [cidr, ...]}
    with each list sorted and de-duplicated.
    """
    infra: dict[str, set[str]] = {}
    other: dict[str, set[str]] = {}
    for rec in one_ip_records:
        dev_name = (rec.get("devName") or "").strip()
        path = dev_name_to_path.get(dev_name)
        if not path:
            continue
        cidr = _normalize_cidr(rec.get("lanSegment", ""))
        if not cidr:
            continue
        is_infra = (
            rec.get("userFlag") == _ONE_IP_USERFLAG_DEVICE_INTERFACE
            or (rec.get("source") or "").strip().lower() == "device interface"
        )
        bucket = infra if is_infra else other
        bucket.setdefault(path, set()).add(cidr)

    result: dict[str, dict[str, list[str]]] = {}
    for path in set(infra) | set(other):
        result[path] = {
            "infrastructure": _consolidate_cidrs(infra.get(path, set())),
            "other":          _consolidate_cidrs(other.get(path, set())),
        }
    return result


def _merge_classification(
    existing: dict | None,
    infra: list[str],
    other: list[str],
) -> tuple[dict, bool]:
    """
    Merge discovered LAN segments into an existing site addressClassification.

    Returns (classification_dict, changed) where ``changed`` indicates whether
    the merged result differs from ``existing`` (so callers can skip no-op
    updates).  Manually-added prefixes already present are preserved.
    """
    existing = existing or {}
    cur_infra = list(existing.get("infrastructureNetworks", []) or [])
    cur_user  = list(existing.get("userAccessNetworks", []) or [])
    cur_other = list(existing.get("otherNetworks", []) or [])

    new_infra = _consolidate_cidrs(set(cur_infra) | set(infra))
    new_other = _consolidate_cidrs(set(cur_other) | set(other))

    classification = {
        "infrastructureNetworks": new_infra,
        "userAccessNetworks":     sorted(set(cur_user)),
        "otherNetworks":          new_other,
    }
    changed = (
        set(new_infra) != set(cur_infra)
        or set(new_other) != set(cur_other)
    )
    return classification, changed


# ── Sync logic ─────────────────────────────────────────────────────────────

def sync_sites(
    nb: NetBrainClient,
    nb_devices: list[dict],
    kentik: KentikClient,
    dry_run: bool,
    created: dict,
    report: dict | None = None,
) -> dict[str, dict]:
    """
    Collect unique NetBrain site paths, create leaf Kentik sites, and return
    a mapping of nb_site_path → site state row.

    The Kentik site title is the *leaf* segment of the path (e.g. "Boston"
    from "NALA/Boston").  Collisions between same-named leaves from different
    parents are disambiguated with the parent in parentheses.
    Site markets are handled separately by sync_site_markets().

    LAN segments (subnets) for each site are pulled from the NetBrain One-IP
    table and written to the Kentik site's IP address classification. Segments
    learned from a device's own interface become *infrastructure* networks;
    other site-attributable segments become *other* networks. Existing sites
    are updated (segments merged) so re-runs keep classifications current.
    """
    site_state = load_csv(SITES_CSV, "nb_site_path")

    unique_nb_paths: set[str] = set()
    for dev in nb_devices:
        path = dev.get("site", "").strip()
        if path:
            unique_nb_paths.add(path)

    # Compute leaf titles and market names for every path in one pass
    name_map = _build_site_name_map(unique_nb_paths)

    # Build device-name → site-path map, then pull the One-IP table and group
    # LAN segments by site. Failures here are non-fatal: sites still onboard,
    # just without classification.
    dev_name_to_path: dict[str, str] = {}
    for dev in nb_devices:
        name = (dev.get("name") or "").strip()
        path = (dev.get("site") or "").strip()
        if name and path:
            dev_name_to_path[name] = path

    lan_by_site: dict[str, dict[str, list[str]]] = {}
    if unique_nb_paths:
        try:
            one_ip = nb.get_one_ip_table()
            lan_by_site = _build_lan_by_site(one_ip, dev_name_to_path)
            total_segs = sum(
                len(v["infrastructure"]) + len(v["other"]) for v in lan_by_site.values()
            )
            print(f"  One-IP table: {len(one_ip)} records → "
                  f"{total_segs} LAN segments across {len(lan_by_site)} sites")
        except Exception as exc:
            print(f"[warn] Could not fetch One-IP table: {exc}", file=sys.stderr)

    # Index existing Kentik sites by title (full object, so we can preserve
    # type / merge existing address classification on update)
    existing_by_title: dict[str, dict] = {}  # title → site dict
    try:
        for s in kentik.list_sites():
            existing_by_title[s.get("title", "")] = s
    except Exception as exc:
        print(f"[warn] Could not list Kentik sites: {exc}", file=sys.stderr)

    for nb_path in sorted(unique_nb_paths):
        title, market_name = name_map[nb_path]
        lans  = lan_by_site.get(nb_path, {"infrastructure": [], "other": []})
        infra = lans["infrastructure"]
        other = lans["other"]
        seg_count = len(infra) + len(other)

        mkt_str = f" [market: {market_name}]" if market_name else ""
        lan_str = f" ({seg_count} LAN segments)" if seg_count else ""

        existing_row = site_state.get(nb_path)
        already_onboarded = bool(
            existing_row and existing_row.get("kentik_site_id") not in ("", "DRY_RUN", None)
        )

        if dry_run:
            verb = "update" if already_onboarded or title in existing_by_title else "create"
            print(f"  [dry-run] Would {verb} Kentik site: '{title}'{mkt_str}{lan_str}")
            site_state[nb_path] = {
                "nb_site_path":      nb_path,
                "leaf_title":        title,
                "market_name":       market_name or "",
                "kentik_site_id":    existing_row.get("kentik_site_id", "DRY_RUN") if existing_row else "DRY_RUN",
                "lan_segment_count": str(seg_count),
                "last_updated":      _now_iso(),
            }
            if report is not None:
                report["sites"].append({
                    "nb_path":       nb_path,
                    "leaf_title":    title,
                    "market":        market_name or "",
                    "lan_segments":  seg_count,
                })
            continue

        # Resolve the Kentik site: reuse tracked id, adopt by title, or create.
        kentik_id = ""
        site_type = "SITE_TYPE_OTHER"
        existing_obj: dict | None = None
        if already_onboarded and existing_row is not None:
            kentik_id = existing_row["kentik_site_id"]
            existing_obj = existing_by_title.get(title)
            if existing_obj:
                site_type = existing_obj.get("type", site_type)
        elif title in existing_by_title:
            existing_obj = existing_by_title[title]
            kentik_id    = existing_obj.get("id", "")
            site_type    = existing_obj.get("type", site_type)
            print(f"  Site '{title}' already in Kentik (id={kentik_id}) — adopting")
        else:
            classification = None
            if seg_count:
                classification, _ = _merge_classification(None, infra, other)
            try:
                new_site  = kentik.create_site(title, address_classification=classification)
                kentik_id = new_site.get("id", "")
                print(f"  Created Kentik site '{title}'{mkt_str}{lan_str} (id={kentik_id})")
                created["sites"][kentik_id] = {
                    "title":      title,
                    "nb_path":    nb_path,
                    "created_at": _now_iso(),
                }
            except Exception as exc:
                print(f"  [error] Could not create site '{title}': {exc}", file=sys.stderr)
                continue

        # For adopted / already-onboarded sites, merge LAN segments and update
        # only if the classification actually changed.
        if kentik_id and existing_obj is not None and seg_count:
            classification, changed = _merge_classification(
                existing_obj.get("addressClassification"), infra, other,
            )
            if changed:
                try:
                    kentik.update_site(
                        kentik_id, title,
                        site_type=site_type,
                        address_classification=classification,
                    )
                    print(f"  Updated Kentik site '{title}' with {seg_count} LAN segments "
                          f"(id={kentik_id})")
                except Exception as exc:
                    print(f"  [error] Could not update site '{title}': {exc}", file=sys.stderr)

        site_state[nb_path] = {
            "nb_site_path":      nb_path,
            "leaf_title":        title,
            "market_name":       market_name or "",
            "kentik_site_id":    kentik_id,
            "lan_segment_count": str(seg_count),
            "last_updated":      _now_iso(),
        }

    if not dry_run:
        save_csv(SITES_CSV, SITES_FIELDNAMES, site_state)

    return site_state


def sync_site_markets(
    site_state: dict[str, dict],
    kentik: KentikClient,
    dry_run: bool,
    created: dict,
    report: dict | None = None,
) -> None:
    """
    Group synced Kentik sites by their market name and create/update
    Kentik site markets.

    A site market corresponds to the parent segment of the NetBrain path
    (e.g. "NALA" groups Boston, Dallas, NewYork, San Francisco, Toronto).
    For existing markets we add our site IDs to the current member list;
    teardown.py removes only those IDs rather than deleting the whole market.
    """
    market_state = load_csv(MARKETS_CSV, "market_name")

    # Aggregate market_name → [kentik_site_ids] from site_state
    # In dry-run, site_ids will all be "DRY_RUN"; we still collect market names
    # to show what would be created.
    market_to_sites: dict[str, list[str]] = {}
    market_dry_counts: dict[str, int] = {}
    for row in site_state.values():
        market  = row.get("market_name", "").strip()
        site_id = row.get("kentik_site_id", "").strip()
        if not market:
            continue
        if site_id == "DRY_RUN":
            market_dry_counts[market] = market_dry_counts.get(market, 0) + 1
        elif site_id:
            market_to_sites.setdefault(market, []).append(site_id)

    if dry_run:
        if market_dry_counts:
            for mname, cnt in sorted(market_dry_counts.items()):
                print(f"  [dry-run] Would create site market '{mname}' ({cnt} sites)")
                if report is not None:
                    report["site_markets"].append({"name": mname, "site_count": cnt})
        return

    # Index existing Kentik site markets by name
    existing_markets: dict[str, dict] = {}
    try:
        for m in kentik.list_site_markets():
            existing_markets[m.get("name", "")] = m
    except Exception as exc:
        print(f"[warn] Could not list Kentik site markets: {exc}", file=sys.stderr)

    for market_name, site_ids in sorted(market_to_sites.items()):
        existing_row = market_state.get(market_name)
        if existing_row and existing_row.get("kentik_market_id") not in ("", "DRY_RUN", None):
            continue  # already tracked

        if dry_run:
            print(f"  [dry-run] Would create site market '{market_name}' ({len(site_ids)} sites)")
            market_state[market_name] = {
                "market_name":      market_name,
                "kentik_market_id": "DRY_RUN",
                "last_updated":     _now_iso(),
            }
            continue

        market_id: str
        if market_name in existing_markets:
            em        = existing_markets[market_name]
            market_id = em.get("id", "")
            merged    = list(set(em.get("siteIds", [])) | set(site_ids))
            try:
                kentik.update_site_market(market_id, market_name, merged)
                print(f"  Updated site market '{market_name}' "
                      f"(added {len(site_ids)} sites, id={market_id})")
                created["site_markets"][market_id] = {
                    "name":           market_name,
                    "was_created":    False,
                    "added_site_ids": site_ids,
                    "created_at":     _now_iso(),
                }
            except Exception as exc:
                print(f"  [error] Update market '{market_name}': {exc}", file=sys.stderr)
                continue
        else:
            try:
                new_mkt   = kentik.create_site_market(market_name, site_ids)
                market_id = new_mkt.get("id", "")
                print(f"  Created site market '{market_name}' "
                      f"({len(site_ids)} sites, id={market_id})")
                created["site_markets"][market_id] = {
                    "name":           market_name,
                    "was_created":    True,
                    "added_site_ids": site_ids,
                    "created_at":     _now_iso(),
                }
            except Exception as exc:
                print(f"  [error] Create market '{market_name}': {exc}", file=sys.stderr)
                continue

        market_state[market_name] = {
            "market_name":      market_name,
            "kentik_market_id": market_id,
            "last_updated":     _now_iso(),
        }

    if not dry_run:
        save_csv(MARKETS_CSV, MARKETS_FIELDNAMES, market_state)


def sync_devices(
    nb_devices: list[dict],
    site_state: dict[str, dict],
    kentik: KentikClient,
    dry_run: bool,
    created: dict,
    report: dict | None = None,
) -> dict:
    """
    Sync NetBrain devices into Kentik.

    - New devices (not in CSV) are created in Kentik.
    - Existing devices with changed attributes are updated.
    - Devices already in Kentik but not in the CSV are adopted (not re-created).
    """
    if not KENTIK_PLAN_ID:
        raise RuntimeError(
            "KENTIK_PLAN_ID must be set. "
            "Find your plan ID in the Kentik portal under Settings → Plans."
        )

    device_state = load_csv(DEVICES_CSV, "nb_device_id")

    # Pre-compute once for the whole sync
    whitelist = _build_whitelist()
    ha_annotations, ha_skip_ids = _build_ha_map(nb_devices)

    if ha_annotations:
        print(f"  Detected {len(ha_annotations)} HA/VIP pair(s) — "
              f"{len(ha_skip_ids)} secondary device(s) will be skipped")

    # Index existing Kentik devices by name to avoid duplicates on re-runs
    existing_kentik: dict[str, dict] = {}  # device_name → device dict
    try:
        for d in kentik.list_devices():
            existing_kentik[d.get("device_name", "")] = d
    except Exception as exc:
        print(f"[warn] Could not list Kentik devices: {exc}", file=sys.stderr)

    created_count  = 0
    updated_count  = 0
    skipped_no_ip  = 0   # no mgmt IP or hostname
    skipped_filter = 0   # filtered out as non-network device
    skipped_ha     = 0   # HA secondary

    for dev in nb_devices:
        nb_id        = dev.get("id", "").strip()
        hostname     = (dev.get("name") or dev.get("hostname", "")).strip()
        mgmt_ip      = dev.get("mgmtIP", "").strip()
        subtype_name = dev.get("subTypeName", "")
        vendor       = dev.get("vendor", "")
        model        = dev.get("model", "")
        version      = dev.get("ver", "")
        nb_site      = dev.get("site", "").strip()

        # ── 1. Skip: missing IP / hostname ──────────────────────────────
        if not mgmt_ip or not hostname:
            skipped_no_ip += 1
            continue

        # ── 2. Skip: HA secondary (shares IP with a higher-priority device)
        if nb_id and nb_id in ha_skip_ids:
            skipped_ha += 1
            # Identify which primary claimed this IP
            primary_name = next(
                (d.get("name") or d.get("hostname", "") for d in nb_devices
                 if d.get("mgmtIP", "") == mgmt_ip and d.get("id", "") not in ha_skip_ids),
                "unknown",
            )
            print(f"  [ha-skip] {hostname} ({mgmt_ip}) — HA secondary; primary: {primary_name}")
            if report is not None:
                report["devices_ha_secondary"].append({
                    "hostname": hostname,
                    "mgmt_ip":  mgmt_ip,
                    "primary":  primary_name,
                })
            continue

        # ── 3. Skip: non-network device filter ──────────────────────────
        skip, reason = _should_skip_device(subtype_name, vendor, whitelist)
        if skip:
            skipped_filter += 1
            print(f"  [filter]  {hostname} ({mgmt_ip}) — {reason}")
            if report is not None:
                report["devices_filtered"].append({
                    "hostname": hostname,
                    "mgmt_ip":  mgmt_ip,
                    "vendor":   vendor,
                    "subtype":  subtype_name,
                    "reason":   reason,
                })
            continue

        device_name    = _sanitize_device_name(hostname)
        kentik_subtype = _map_subtype(subtype_name)
        # Base description; append HA annotation if this is a VIP primary
        description = f"{vendor} {model} ({subtype_name})".strip()
        ha_peers    = ha_annotations.get(nb_id, "")
        if ha_peers:
            description = f"{description} [HA-VIP, peer: {ha_peers}]"
        now_iso        = _now_iso()

        # Resolve Kentik site ID from the state map
        kentik_site_id = ""
        if nb_site and nb_site in site_state:
            raw_site_id = site_state[nb_site].get("kentik_site_id", "")
            if raw_site_id not in ("", "DRY_RUN"):
                kentik_site_id = raw_site_id

        # ── Already tracked in our CSV ──────────────────────────────────
        existing = device_state.get(nb_id) if nb_id else None

        if existing and existing.get("kentik_device_id") not in ("", "DRY_RUN", None):
            changed = (
                existing.get("hostname")  != hostname or
                existing.get("mgmt_ip")   != mgmt_ip or
                existing.get("vendor")    != vendor or
                existing.get("model")     != model or
                existing.get("version")   != version
            )
            existing["last_seen"] = now_iso

            if changed:
                print(f"  Updating '{device_name}' ({mgmt_ip}) — attributes changed")
                if not dry_run:
                    update_payload: dict = {"device_description": description}
                    if kentik_site_id:
                        try:
                            update_payload["site_id"] = int(kentik_site_id)
                        except ValueError:
                            pass
                    try:
                        kentik.update_device(existing["kentik_device_id"], update_payload)
                        existing.update({
                            "hostname": hostname, "mgmt_ip": mgmt_ip,
                            "vendor": vendor, "model": model, "version": version,
                        })
                        updated_count += 1
                    except Exception as exc:
                        print(f"  [error] Update '{device_name}': {exc}", file=sys.stderr)
            continue

        # ── New device — create or adopt ────────────────────────────────
        if device_name in existing_kentik:
            # Device already exists in Kentik (possibly from a previous run
            # before CSV state existed, or created manually).
            kentik_device_id = existing_kentik[device_name].get("id", "")
            print(f"  Adopting existing Kentik device '{device_name}' (id={kentik_device_id})")

        elif dry_run:
            site_name = site_state.get(nb_site, {}).get("leaf_title", "") if nb_site else ""
            print(f"  [dry-run] Would create Kentik device: '{device_name}' ({mgmt_ip})")
            kentik_device_id = "DRY_RUN"
            if report is not None:
                dev_entry: dict = {
                    "hostname":    hostname,
                    "device_name": device_name,
                    "mgmt_ip":     mgmt_ip,
                    "vendor":      vendor,
                    "model":       model,
                    "subtype":     kentik_subtype,
                    "site":        site_name,
                }
                if ha_peers:
                    dev_entry["ha_peers"] = ha_peers
                report["devices"].append(dev_entry)

        else:
            create_payload: dict = {
                "device_name":        device_name,
                "device_subtype":     kentik_subtype,
                "device_description": description,
                "sending_ips":        [mgmt_ip],
                "device_sample_rate": 1,
                "plan_id":            int(KENTIK_PLAN_ID),
                "device_bgp_type":    "none",
                # Flow-only device: disable SNMP polling (required flag even
                # when NMS is not used).
                "minimize_snmp":      True,
            }
            if kentik_site_id:
                try:
                    create_payload["site_id"] = int(kentik_site_id)
                except ValueError:
                    pass

            try:
                new_dev          = kentik.create_device(create_payload)
                kentik_device_id = new_dev.get("id", "")
                print(f"  Created Kentik device '{device_name}' (id={kentik_device_id})")
                created_count += 1
                # Track for teardown
                created["devices"][kentik_device_id] = {
                    "name":       device_name,
                    "nb_id":      nb_id,
                    "created_at": _now_iso(),
                }
            except Exception as exc:
                print(f"  [error] Could not create '{device_name}' ({mgmt_ip}): {exc}",
                      file=sys.stderr)
                continue

        device_state[nb_id] = {
            "nb_device_id":       nb_id,
            "hostname":           hostname,
            "mgmt_ip":            mgmt_ip,
            "kentik_device_name": device_name,
            "kentik_device_id":   kentik_device_id,
            "kentik_site_id":     kentik_site_id,
            "vendor":             vendor,
            "model":              model,
            "version":            version,
            "subtype_name":       subtype_name,
            "onboarded_at":       now_iso,
            "last_seen":          now_iso,
        }

    if not dry_run:
        save_csv(DEVICES_CSV, DEVICES_FIELDNAMES, device_state)

    print(
        f"\n  Summary: {created_count} created, {updated_count} updated, "
        f"{skipped_no_ip} skipped (no IP/hostname), "
        f"{skipped_filter} skipped (filter), "
        f"{skipped_ha} skipped (HA secondary), "
        f"{len(device_state)} total tracked"
    )
    if report is not None:
        report["summary"].update({
            "devices_to_create":      len(report["devices"]),
            "devices_updated":        updated_count,
            "devices_skipped_no_ip":  skipped_no_ip,
            "devices_skipped_filter": skipped_filter,
            "devices_skipped_ha":     skipped_ha,
        })
    return device_state


# ── Interface sync ────────────────────────────────────────────────────────

# Interface names to exclude — too numerous and not useful as inventory items
_SKIP_IF_PREFIXES = ("tunnel", "nve", "bdi", "pseudowire", "lisp", "multilink")


def _should_skip_interface(name: str) -> bool:
    """Return True for interface types we do not want in Kentik."""
    return name.lower().startswith(_SKIP_IF_PREFIXES)


def _first_ip(ips: list[dict]) -> str:
    """Return the first IPv4 address (without prefix length) or ''."""
    for entry in ips or []:
        loc = entry.get("ipLoc", "")
        if loc:
            return loc.split("/")[0]
    return ""


def sync_interfaces(
    nb: "NetBrainClient",
    device_state: dict[str, dict],
    kentik: KentikClient,
    dry_run: bool,
    created: dict,
    report: dict | None = None,
) -> None:
    """
    Sync NetBrain interface inventory into Kentik.

    For every onboarded device (present in device_state with a valid Kentik ID),
    fetches interface attributes from NetBrain and creates/updates the
    corresponding Kentik interface records.

    State is tracked in kentik_interfaces.csv so only new/changed interfaces
    are touched on subsequent runs.
    """
    interface_state = load_csv(INTERFACES_CSV, "composite_key")

    # Load all existing Kentik interfaces once and index them two ways so we can
    # recognise interfaces that already exist (e.g. created by a prior run that
    # crashed before its CSV was saved) and adopt them instead of recreating:
    #   - by (device_id, snmp_id)   — when NetBrain provided a mibIndex
    #   - by (device_id, snmp_alias) — the interface name, stable across runs and
    #     the only reliable key when NetBrain has no mibIndex
    existing_by_key: dict[tuple[str, str], dict] = {}
    existing_by_alias: dict[tuple[str, str], dict] = {}
    try:
        for intf in kentik.list_interfaces():
            dev_id = intf.get("deviceId", "")
            if not dev_id:
                continue
            snmp_id_val = intf.get("snmpId", "")
            if snmp_id_val:
                existing_by_key[(dev_id, snmp_id_val)] = intf
            alias_val = intf.get("snmpAlias", "")
            if alias_val:
                existing_by_alias[(dev_id, alias_val)] = intf
    except Exception as exc:
        print(f"[warn] Could not list Kentik interfaces: {exc}", file=sys.stderr)

    created_count = 0
    skipped_count = 0
    # Per-device counter used to synthesise a unique snmpId for interfaces that
    # NetBrain reports without a mibIndex (Kentik requires a unique snmpId per
    # device; omitting it causes DuplicateKeyError when a device has more than
    # one such interface).
    synth_snmp_counter: dict[str, int] = {}
    _SYNTH_SNMP_BASE = 900000

    for dev_idx, (nb_id, dev) in enumerate(device_state.items(), start=1):
        kentik_device_id = dev.get("kentik_device_id", "")
        hostname          = dev.get("hostname", "")
        if not hostname:
            continue
        if not dry_run and (not kentik_device_id or kentik_device_id == "DRY_RUN"):
            continue

        try:
            interfaces = nb.get_interface_attributes(hostname)
        except Exception as exc:
            # Don't let one device's transient fetch failure abort the whole
            # interface sync — log it and move on. Progress is preserved.
            print(f"  [warn] Could not fetch interfaces for '{hostname}': {exc}",
                  file=sys.stderr)
            continue
        if not interfaces:
            continue

        # Persist progress periodically so an interruption doesn't lose the
        # interfaces created so far (also lets teardown/re-runs pick them up).
        if not dry_run and dev_idx % 25 == 0:
            save_csv(INTERFACES_CSV, INTERFACES_FIELDNAMES, interface_state)
            save_created_resources(created)

        now_iso = _now_iso()

        for if_name, attrs in interfaces.items():
            if _should_skip_interface(if_name):
                skipped_count += 1
                continue

            snmp_id_raw = attrs.get("mibIndex", "")
            snmp_id     = str(snmp_id_raw) if snmp_id_raw else ""
            speed_raw   = str(attrs.get("bandwidth", ""))
            description = str(attrs.get("descr", "")).strip()
            ip          = _first_ip(attrs.get("ips", []))

            composite_key = f"{nb_id}|{if_name}"
            existing_row  = interface_state.get(composite_key)

            if existing_row and existing_row.get("kentik_interface_id") not in ("", "DRY_RUN", None):
                # Already tracked — update last_seen and continue
                existing_row["last_seen"] = now_iso
                continue

            # Synthesise a unique snmpId when NetBrain has no mibIndex so that
            # devices with multiple index-less interfaces don't collide.
            if not snmp_id and not dry_run:
                n = synth_snmp_counter.get(kentik_device_id, 0)
                synth_snmp_counter[kentik_device_id] = n + 1
                snmp_id = str(_SYNTH_SNMP_BASE + n)

            # Check if already exists in Kentik (prior run without CSV entry).
            # Prefer matching by interface name (snmpAlias) since it is stable
            # across runs; fall back to (device, snmp_id).
            existing_intf = existing_by_alias.get((kentik_device_id, if_name))
            if existing_intf is None and snmp_id:
                existing_intf = existing_by_key.get((kentik_device_id, snmp_id))

            if existing_intf is not None:
                kentik_intf_id = existing_intf.get("id", "")
                # Keep the snmp_id we record consistent with what Kentik stores.
                snmp_id = existing_intf.get("snmpId", snmp_id) or snmp_id
                print(f"  Adopting interface '{if_name}' on {hostname} (id={kentik_intf_id})")
            elif dry_run:
                kentik_intf_id = "DRY_RUN"
                if report is not None:
                    report["interfaces"].append({
                        "device":      hostname,
                        "interface":   if_name,
                        "snmp_id":     snmp_id,
                        "speed":       speed_raw,
                        "ip":          ip,
                        "description": description,
                    })
            else:
                create_payload: dict = {
                    "deviceId":            kentik_device_id,
                    "snmpAlias":           if_name,
                    "interfaceDescription": description,
                }
                if snmp_id:
                    create_payload["snmpId"] = snmp_id
                # Kentik requires snmp_speed to be a valid integer; omitting it
                # (or sending NaN) is rejected. Default to 0 when NetBrain has no
                # usable bandwidth value.
                snmp_speed = 0
                if speed_raw:
                    try:
                        val = float(speed_raw)
                        if math.isfinite(val):
                            snmp_speed = int(val)
                    except (ValueError, TypeError):
                        pass
                create_payload["snmpSpeed"] = snmp_speed
                if ip:
                    create_payload["interfaceIp"] = ip
                try:
                    new_intf       = kentik.create_interface(create_payload)
                    kentik_intf_id = new_intf.get("id", "")
                    created_count += 1
                    print(f"  Created interface '{if_name}' on {hostname} (id={kentik_intf_id})")
                    # Register in the in-memory indexes so a repeated interface
                    # name/id within the same run is adopted, not recreated.
                    existing_by_alias[(kentik_device_id, if_name)] = new_intf
                    if snmp_id:
                        existing_by_key[(kentik_device_id, snmp_id)] = new_intf
                    # Track for teardown
                    created["interfaces"][kentik_intf_id] = {
                        "name":      if_name,
                        "device_id": kentik_device_id,
                        "created_at": _now_iso(),
                    }
                except Exception as exc:
                    print(
                        f"  [error] Could not create interface '{if_name}' on {hostname}: {exc}",
                        file=sys.stderr,
                    )
                    continue

            interface_state[composite_key] = {
                "composite_key":      composite_key,
                "nb_device_id":       nb_id,
                "hostname":           hostname,
                "if_name":            if_name,
                "snmp_id":            snmp_id,
                "kentik_device_id":   kentik_device_id,
                "kentik_interface_id": kentik_intf_id,
                "interface_ip":       ip,
                "speed_raw":          speed_raw,
                "description":        description,
                "onboarded_at":       now_iso,
                "last_seen":          now_iso,
            }

    if not dry_run:
        save_csv(INTERFACES_CSV, INTERFACES_FIELDNAMES, interface_state)

    total = len(interface_state)
    if dry_run:
        would_create = len(report["interfaces"]) if report is not None else 0
        print(f"\n  Interfaces: {would_create} would be created, {skipped_count} skipped")
        if report is not None:
            report["summary"]["interfaces_to_create"] = would_create
    else:
        print(f"\n  Interfaces: {created_count} created, {skipped_count} skipped, {total} total tracked")


# ── Entry point ────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Sync NetBrain device inventory to Kentik NMS"
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Print actions without making any Kentik API calls",
    )
    parser.add_argument(
        "--tenant", default=NB_TENANT or None,
        help="NetBrain tenant name (overrides NB_TENANT env var)",
    )
    parser.add_argument(
        "--domain", default=NB_DOMAIN or None,
        help="NetBrain domain name (overrides NB_DOMAIN env var)",
    )
    args = parser.parse_args()

    report: dict | None = None
    if args.dry_run:
        print("=== DRY RUN — no changes will be made to Kentik ===\n")
        report = {
            "dry_run":             True,
            "generated_at":        "",  # filled in after syncs
            "summary":             {},
            "sites":               [],
            "site_markets":        [],
            "devices":             [],
            "devices_filtered":    [],
            "devices_ha_secondary": [],
            "interfaces":          [],
        }

    missing = [v for v in (
                   "KENTIK_EMAIL", "KENTIK_API_TOKEN", "KENTIK_PLAN_ID",
                   "NB_URL", "NB_USERNAME", "NB_PASSWORD",
               ) if not os.environ.get(v)]
    if missing:
        print(f"[error] Missing required env vars: {', '.join(missing)}", file=sys.stderr)
        sys.exit(1)

    nb = NetBrainClient(
        tenant_name=args.tenant,
        domain_name=args.domain,
        verify_ssl=VERIFY_SSL,
    )

    print("Authenticating to NetBrain...")
    try:
        tenant_name, domain_name = nb.authenticate()
        print(f"  Tenant: {tenant_name}  |  Domain: {domain_name}")
    except Exception as exc:
        print(f"[error] NetBrain authentication failed: {exc}", file=sys.stderr)
        sys.exit(1)

    created: dict = {}
    try:
        print("\nFetching device inventory from NetBrain...")
        devices = nb.get_devices()
        print(f"  Found {len(devices)} devices")

        if not devices:
            print("No devices returned from NetBrain. Nothing to sync.")
            return

        kentik = KentikClient()

        # Load existing created-resources state (accumulate across runs)
        created = load_created_resources()

        print("\n--- Syncing sites ---")
        site_state = sync_sites(
            nb, devices, kentik, dry_run=args.dry_run, created=created, report=report,
        )

        print("\n--- Syncing site markets ---")
        sync_site_markets(
            site_state, kentik, dry_run=args.dry_run, created=created, report=report,
        )

        print("\n--- Syncing devices ---")
        # sync_devices returns the filtered device_state (used for interface sync)
        device_state = sync_devices(
            devices, site_state, kentik,
            dry_run=args.dry_run, created=created, report=report,
        )
        if not args.dry_run:
            # Reload from CSV so we have fresh Kentik IDs for new devices
            device_state = load_csv(DEVICES_CSV, "nb_device_id")

        print("\n--- Syncing interfaces ---")
        if args.dry_run:
            print("  (fetching interface data from NetBrain — this may take a moment...)")
        sync_interfaces(
            nb, device_state, kentik,
            dry_run=args.dry_run, created=created, report=report,
        )

        if args.dry_run and report is not None:
            import json as _json
            report["generated_at"] = _now_iso()
            report["summary"]["sites_to_create"]         = len(report["sites"])
            report["summary"]["site_markets_to_create"]  = len(report["site_markets"])
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            report_path = DATA_DIR / "dry_run_report.json"
            report_path.write_text(
                _json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            print(f"\n=== Dry-run report written to: {report_path} ===")
            print(f"  Sites to create:          {report['summary'].get('sites_to_create', 0)}")
            print(f"  Site markets to create:   {report['summary'].get('site_markets_to_create', 0)}")
            print(f"  Devices to create:        {report['summary'].get('devices_to_create', 0)}")
            print(f"  Devices filtered (skip):  {report['summary'].get('devices_skipped_filter', 0)}")
            print(f"  Devices skipped (HA):     {report['summary'].get('devices_skipped_ha', 0)}")
            print(f"  Devices skipped (no IP):  {report['summary'].get('devices_skipped_no_ip', 0)}")
            print(f"  Interfaces to create:     {report['summary'].get('interfaces_to_create', 0)}")

        if not args.dry_run:
            save_created_resources(created)
            print("\nSync complete.")
            print(f"  Sites CSV:          {SITES_CSV}")
            print(f"  Site markets CSV:   {MARKETS_CSV}")
            print(f"  Devices CSV:        {DEVICES_CSV}")
            print(f"  Interfaces CSV:     {INTERFACES_CSV}")
            print(f"  Created resources:  {CREATED_JSON}")

    except RuntimeError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        sys.exit(1)
    except Exception:
        # Unexpected error — still persist tracking state so partial work is recoverable
        if not args.dry_run:
            save_created_resources(created)
        raise
    finally:
        nb.logout()


if __name__ == "__main__":
    main()
