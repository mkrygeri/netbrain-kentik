#!/usr/bin/env python3
"""
NetBrain → Kentik periodic status sync.

Queries each onboarded device for:
  - Interface operational status (admin-status + oper-status)
  - BGP neighbour session states

Results are formatted as InfluxDB line protocol and pushed to the Kentik
kmetrics endpoint, making them visible in Kentik NMS dashboards alongside
metrics from kprobe/kproxy agents.

Measurement names follow the OpenConfig/ranger-config conventions:
  /interfaces/counters       — per-interface admin + oper status
  /protocols/bgp/neighbors   — per-BGP-peer session state

Required env vars (shared with onboard_devices.py):
    KENTIK_EMAIL          — Kentik account email
    KENTIK_API_TOKEN      — Kentik API token
    NB_DATA_DIR           — directory containing kentik_devices.csv (default: ./data)

Optional env vars:
    KENTIK_NMS_URL   — kmetrics ingest endpoint
                       (default: https://grpc.api.kentik.com/kmetrics/v202207/metrics)
    NB_VERIFY_SSL    — verify TLS certs (default: true)
    NB_TENANT        — NetBrain tenant name (default: first accessible)
    NB_DOMAIN        — NetBrain domain name (default: first accessible)

Usage:
    python3 sync_status.py [--dry-run] [--device HOSTNAME]

    # Recommended cron: every 5 minutes
    */5 * * * * cd /path/to/netbrain && source .env && python3 sync_status.py >> logs/status.log 2>&1
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from netbrain_client import NetBrainClient, NetBrainError

# ── Configuration ──────────────────────────────────────────────────────────

KENTIK_EMAIL     = os.environ.get("KENTIK_EMAIL", "")
KENTIK_API_TOKEN = os.environ.get("KENTIK_API_TOKEN", "")
KENTIK_NMS_URL   = os.environ.get(
    "KENTIK_NMS_URL",
    "https://grpc.api.kentik.com/kmetrics/v202207/metrics",
).rstrip("/")

NB_TENANT    = os.environ.get("NB_TENANT", "")
NB_DOMAIN    = os.environ.get("NB_DOMAIN", "")
VERIFY_SSL   = os.environ.get("NB_VERIFY_SSL", "true").lower() == "true"
DATA_DIR     = Path(os.environ.get("NB_DATA_DIR", "./data"))

DEVICES_CSV    = DATA_DIR / "kentik_devices.csv"
INTERFACES_CSV = DATA_DIR / "kentik_interfaces.csv"

# Seconds to sleep between per-device API calls to avoid hammering NetBrain
INTER_DEVICE_SLEEP = 0.1


# ── BGP helpers ────────────────────────────────────────────────────────────

# OpenConfig BGP session-state integers
BGP_STATE_MAP: dict[str, int] = {
    "idle":         1,
    "connect":      2,
    "active":       3,
    "opensent":     4,
    "open sent":    4,
    "openconfirm":  5,
    "open confirm": 5,
    "established":  6,
}

# Column-name patterns used to locate key fields in the BGP table
# (case-insensitive substring match; first match wins)
_BGP_COL_NEIGHBOR = ["neighbor", "peer", "remote address", "bgp neighbor", "remote addr"]
_BGP_COL_AS       = ["remote as", "peer as", "bgp as", " as "]
_BGP_COL_STATE    = ["state/pfxrcd", "state", "status", "bgp state", "session state"]
_BGP_COL_VRF      = ["vrf", "routing instance", "rd"]


def _find_col(columns: list[str], patterns: list[str]) -> int | None:
    """Return the index of the first column whose lowercase name contains a pattern."""
    lc = [c.lower().strip() for c in columns]
    for pattern in patterns:
        for i, col in enumerate(lc):
            if pattern in col:
                return i
    return None


def _bgp_state_int(state_str: str) -> int:
    """Map a BGP state string to an OpenConfig integer (1–6).  Default: 1 (Idle)."""
    if not state_str:
        return 1
    clean = state_str.lower().strip()
    # Handle "Established (N prefixes received)" format
    if clean.startswith("established"):
        return 6
    for keyword, val in BGP_STATE_MAP.items():
        if keyword in clean:
            return val
    return 1


# ── LLDP helpers ───────────────────────────────────────────────────────────

# LLDP chassis-id subtype (LLDP-MIB lldpChassisIdSubtype) → Kentik string
_CHASSIS_ID_TYPE: dict[int, str] = {
    1: "chassis_component",
    2: "if_alias",
    3: "port_component",
    4: "mac_address",
    5: "network_address",
    6: "if_name",
    7: "local",
}

# LLDP port-id subtype → Kentik string
_PORT_ID_TYPE: dict[int, str] = {
    1: "interface_alias",
    2: "port_component",
    3: "mac_address",
    4: "network_address",
    5: "interface_name",
    6: "agent_circuit_id",
    7: "local",
}

# Column-name patterns for lldpNbrTable (case-insensitive substring match)
_LLDP_COL_LOCAL_PORT   = ["local port", "local interface", "port", "intf"]
_LLDP_COL_CHASSIS_ID   = ["chassis id", "chassis-id", "remote chassis id", "chassisid"]
_LLDP_COL_CHASSIS_TYPE = ["chassis id subtype", "chassis type", "chassis id type", "chassis subtype"]
_LLDP_COL_PORT_ID      = ["port id", "port-id", "remote port id", "portid"]
_LLDP_COL_PORT_TYPE    = ["port id subtype", "port type", "port id type", "port subtype"]
_LLDP_COL_PORT_DESC    = ["port description", "port desc", "remote port desc"]
_LLDP_COL_SYS_NAME     = ["system name", "remote system name", "sysname", "sys name"]
_LLDP_COL_SYS_DESC     = ["system description", "remote system desc", "sysdesc", "sys desc"]


def _lldp_chassis_type_str(raw: str) -> str:
    """Normalise a chassis-id subtype (int or string) to a Kentik-style string."""
    try:
        return _CHASSIS_ID_TYPE.get(int(raw.strip()), raw.strip().lower().replace(" ", "_"))
    except (ValueError, AttributeError):
        return str(raw).strip().lower().replace(" ", "_") or "local"


def _lldp_port_type_str(raw: str) -> str:
    """Normalise a port-id subtype (int or string) to a Kentik-style string."""
    try:
        return _PORT_ID_TYPE.get(int(raw.strip()), raw.strip().lower().replace(" ", "_"))
    except (ValueError, AttributeError):
        return str(raw).strip().lower().replace(" ", "_") or "local"


# ── Interface status helpers ───────────────────────────────────────────────

def _parse_intf_status(intf_status: str) -> tuple[int, int]:
    """
    Parse NetBrain intfStatus into (admin_status, oper_status) integers.

    NetBrain format: "{hardware_state}/{protocol_state}"
    e.g. "up/up", "up/down", "administratively down/down"

    OpenConfig/Kentik convention:
      admin-status  1 = up (interface not shut), 2 = down (administratively disabled)
      oper-status   1 = up,                      2 = down
    """
    if not intf_status:
        return 1, 2  # enabled but unknown / assume down

    parts       = intf_status.split("/", 1)
    hw_state    = parts[0].strip().lower()
    proto_state = parts[1].strip().lower() if len(parts) > 1 else hw_state

    # admin-status: admin-shutdown if the hardware state contains "admin"
    admin_status = 2 if "admin" in hw_state else 1

    # oper-status: up only when the protocol/line state is exactly "up"
    oper_status = 1 if proto_state == "up" else 2

    return admin_status, oper_status


# ── InfluxDB line-protocol formatting ─────────────────────────────────────

def _escape_tag(value: str) -> str:
    """Escape special characters in an InfluxDB tag value."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace(" ",  "\\ ")
        .replace(",",  "\\,")
        .replace("=",  "\\=")
    )


def _ts_ns() -> int:
    """Current time as a nanosecond Unix timestamp (InfluxDB line protocol)."""
    return int(time.time() * 1_000_000_000)


def _format_intf_line(
    device_ip: str,
    device_name: str,
    ifindex: str,
    name: str,
    description: str,
    speed: str,
    admin_status: int,
    oper_status: int,
    ts_ns: int,
) -> str:
    """
    Build one /interfaces/counters InfluxDB line for interface status.

    Tags  : device_ip, device_name, ifindex, name, description, speed, logical
    Fields: admin-status (int), oper-status (int)
    """
    tags = (
        f"/interfaces/counters"
        f",device_ip={_escape_tag(device_ip)}"
        f",device_name={_escape_tag(device_name)}"
        f",ifindex={_escape_tag(ifindex)}"
        f",name={_escape_tag(name)}"
        f",description={_escape_tag(description)}"
        f",speed={_escape_tag(speed or '0')}"
        f",logical=false"
    )
    fields = f"admin-status={admin_status}i,oper-status={oper_status}i"
    return f"{tags} {fields} {ts_ns}"


def _format_bgp_line(
    device_ip: str,
    device_name: str,
    peer_as: str,
    peer_addr: str,
    session_state: int,
    ts_ns: int,
) -> str:
    """
    Build one /protocols/bgp/neighbors InfluxDB line.

    Tags  : device_ip, device_name, peer-as, transport/remote-address
    Fields: session-state (int), peer-admin-status (int)
    """
    tags = (
        f"/protocols/bgp/neighbors"
        f",device_ip={_escape_tag(device_ip)}"
        f",device_name={_escape_tag(device_name)}"
        f",peer-as={_escape_tag(peer_as)}"
        f",transport/remote-address={_escape_tag(peer_addr)}"
    )
    fields = f"session-state={session_state}i,peer-admin-status=1i"
    return f"{tags} {fields} {ts_ns}"


def _format_lldp_global_line(
    device_ip: str,
    device_name: str,
    chassis_id: str,
    chassis_id_type: str,
    system_name: str,
    system_description: str,
    capabilities: int,
    ts_ns: int,
) -> str:
    """
    Build one /lldp/global InfluxDB line for a device's own LLDP identity.

    Tags  : capabilities, chassis-id, chassis-id-type, device_ip, device_name,
            index (=0), system-description, system-name
    Fields: entries-aged-out (int)
    """
    tags = (
        f"/lldp/global"
        f",capabilities={capabilities}"
        f",chassis-id={_escape_tag(chassis_id)}"
        f",chassis-id-type={_escape_tag(chassis_id_type)}"
        f",device_ip={_escape_tag(device_ip)}"
        f",device_name={_escape_tag(device_name)}"
        f",index=0"
        f",system-description={_escape_tag(system_description)}"
        f",system-name={_escape_tag(system_name)}"
    )
    return f"{tags} entries-aged-out=0i {ts_ns}"


def _format_lldp_neighbor_line(
    device_ip: str,
    device_name: str,
    local_port_index: str,
    remote_idx: int,
    chassis_id: str,
    chassis_id_type: str,
    port_id: str,
    port_id_type: str,
    port_description: str,
    system_name: str,
    system_description: str,
    ts_ns: int,
) -> str:
    """
    Build one /lldp/interfaces/neighbors InfluxDB line.

    index format: "0.{local_port_index}.{remote_idx}"
    (matches the SNMP LLDP-MIB lldpRemTimeMark.lldpRemLocalPortNum.lldpRemIndex)

    Tags  : chassis-id, chassis-id-type, device_ip, device_name, index,
            local-port-index, port-description, port-id, port-id-type,
            system-description, system-name
    Fields: placeholder-metric=0  (Kentik uses this to drive the Connections panel)
    """
    index = f"0.{local_port_index}.{remote_idx}"
    tags  = (
        f"/lldp/interfaces/neighbors"
        f",chassis-id={_escape_tag(chassis_id)}"
        f",chassis-id-type={_escape_tag(chassis_id_type)}"
        f",device_ip={_escape_tag(device_ip)}"
        f",device_name={_escape_tag(device_name)}"
        f",index={_escape_tag(index)}"
        f",local-port-index={_escape_tag(local_port_index)}"
        f",port-description={_escape_tag(port_description)}"
        f",port-id={_escape_tag(port_id)}"
        f",port-id-type={_escape_tag(port_id_type)}"
        f",system-description={_escape_tag(system_description)}"
        f",system-name={_escape_tag(system_name)}"
    )
    return f"{tags} placeholder-metric=0i {ts_ns}"


# ── CSV helpers ────────────────────────────────────────────────────────────

def _load_csv(path: Path, key_field: str) -> dict[str, dict]:
    if not path.exists():
        return {}
    result: dict[str, dict] = {}
    with path.open(newline="") as fh:
        for row in csv.DictReader(fh):
            k = row.get(key_field, "").strip()
            if k:
                result[k] = row
    return result


# ── Kentik kmetrics push ───────────────────────────────────────────────────

def push_to_kentik(lines: list[str]) -> None:
    """POST InfluxDB line protocol to the Kentik kmetrics endpoint."""
    if not lines:
        return
    if not all([KENTIK_EMAIL, KENTIK_API_TOKEN]):
        raise RuntimeError("KENTIK_EMAIL and KENTIK_API_TOKEN must be set")

    body = "\n".join(lines).encode()
    req  = urllib.request.Request(KENTIK_NMS_URL, data=body, method="POST")
    req.add_header("Content-Type",        "application/influx")
    req.add_header("X-CH-Auth-Email",     KENTIK_EMAIL)
    req.add_header("X-CH-Auth-API-Token", KENTIK_API_TOKEN)

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            _ = resp.read()  # consume response
    except urllib.error.HTTPError as exc:
        body_text = exc.read().decode(errors="replace")
        raise RuntimeError(
            f"Kentik kmetrics push HTTP {exc.code}: {body_text[:400]}"
        ) from exc


# ── Per-device collection ──────────────────────────────────────────────────

def collect_interface_lines(
    nb: NetBrainClient,
    device_name: str,
    device_ip: str,
    ts_ns: int,
    interface_attrs: dict | None = None,
    skip_prefixes: tuple[str, ...] = ("tunnel", "nve", "bdi", "pseudowire", "lisp", "multilink"),
) -> list[str]:
    """
    Return InfluxDB lines for /interfaces/counters (status fields only).

    Pass pre-fetched ``interface_attrs`` to avoid a duplicate NetBrain call
    when collect_lldp_lines() is also being called for the same device.
    """
    lines: list[str] = []
    interfaces = interface_attrs if interface_attrs is not None else nb.get_interface_attributes(device_name)

    for if_name, attrs in interfaces.items():
        if if_name.lower().startswith(skip_prefixes):
            continue

        intf_status  = attrs.get("intfStatus", "")
        admin_status, oper_status = _parse_intf_status(intf_status)

        ifindex     = str(attrs.get("mibIndex", "0"))
        description = str(attrs.get("descr", "")).strip()
        speed       = str(attrs.get("bandwidth", "0"))

        lines.append(_format_intf_line(
            device_ip=device_ip,
            device_name=device_name,
            ifindex=ifindex,
            name=if_name,
            description=description,
            speed=speed,
            admin_status=admin_status,
            oper_status=oper_status,
            ts_ns=ts_ns,
        ))

    return lines


def collect_lldp_lines(
    nb: NetBrainClient,
    device_name: str,
    device_ip: str,
    ts_ns: int,
    device_attrs: dict | None = None,
    interface_attrs: dict | None = None,
) -> list[str]:
    """
    Return InfluxDB lines for all three LLDP measurements:

    /lldp/global
        One line per device with its own chassis identity, system name, and
        system description.  Source: device CSV row + interface attribute MAC.

    /lldp/interfaces/neighbors
        One line per LLDP neighbour entry from lldpNbrTable.
        This is what Kentik NMS uses to draw the Connections panel.
        The ``local-port-index`` tag is the SNMP ifIndex of the local port,
        resolved via the interface attributes map.

    ``device_attrs``   — row from kentik_devices.csv (vendor/model/version)
    ``interface_attrs``— pre-fetched dict from get_interface_attributes();
                         pass when you also called collect_interface_lines() to
                         avoid a duplicate NetBrain API call.
    """
    lines: list[str] = []

    # ── Resolve interface name → ifIndex map ──────────────────────────────
    if interface_attrs is None:
        interface_attrs = nb.get_interface_attributes(device_name)

    # Build normalised-name → ifIndex lookup (lower-case, no whitespace)
    ifindex_by_name: dict[str, str] = {}
    for if_name, attrs in interface_attrs.items():
        idx = str(attrs.get("mibIndex", ""))
        if idx:
            # Store under original name and normalised variants
            ifindex_by_name[if_name.lower().strip()] = idx
            # Short form: "GigabitEthernet0/1" → "gi0/1" not trivial; also store full
            ifindex_by_name[if_name.strip()] = idx

    # ── /lldp/global ─────────────────────────────────────────────────────
    # Build system-description from device inventory row if available
    vendor  = (device_attrs or {}).get("vendor", "")
    model   = (device_attrs or {}).get("model", "")
    version = (device_attrs or {}).get("version", "")
    sys_desc = " ".join(filter(None, [vendor, model, version])).strip() or device_name

    # Chassis ID: prefer management IP (type=network_address) since we rarely
    # have the chassis MAC directly from NetBrain's inventory API.
    lines.append(_format_lldp_global_line(
        device_ip=device_ip,
        device_name=device_name,
        chassis_id=device_ip,
        chassis_id_type="network_address",
        system_name=device_name,
        system_description=sys_desc,
        capabilities=0,
        ts_ns=ts_ns,
    ))

    # ── /lldp/interfaces/neighbors ────────────────────────────────────────
    neighbors = nb.get_lldp_neighbors(device_name)
    if not neighbors:
        return lines

    columns = list(neighbors[0].keys()) if neighbors else []

    # Locate columns with flexible matching
    col_local_port   = _find_col(columns, _LLDP_COL_LOCAL_PORT)
    col_chassis_id   = _find_col(columns, _LLDP_COL_CHASSIS_ID)
    col_chassis_type = _find_col(columns, _LLDP_COL_CHASSIS_TYPE)
    col_port_id      = _find_col(columns, _LLDP_COL_PORT_ID)
    col_port_type    = _find_col(columns, _LLDP_COL_PORT_TYPE)
    col_port_desc    = _find_col(columns, _LLDP_COL_PORT_DESC)
    col_sys_name     = _find_col(columns, _LLDP_COL_SYS_NAME)
    col_sys_desc     = _find_col(columns, _LLDP_COL_SYS_DESC)

    if col_chassis_id is None and col_sys_name is None:
        # Can't build meaningful lines without at least chassis-id or system-name
        return lines

    # Track per-port remote-entry counter so index is unique per local port
    port_remote_counter: dict[str, int] = {}

    for row in neighbors:
        col_names = list(row.keys())

        def _get(col_idx: int | None) -> str:
            if col_idx is None or col_idx >= len(col_names):
                return ""
            return str(row.get(col_names[col_idx], "")).strip()

        local_port   = _get(col_local_port)
        chassis_id   = _get(col_chassis_id)
        chassis_type = _lldp_chassis_type_str(_get(col_chassis_type) or "7")
        port_id      = _get(col_port_id)
        port_type    = _lldp_port_type_str(_get(col_port_type) or "7")
        port_desc    = _get(col_port_desc)
        sys_name     = _get(col_sys_name)
        sys_desc_nb  = _get(col_sys_desc)

        if not chassis_id and not sys_name:
            continue  # skip empty rows

        # Resolve local port ifIndex
        local_ifindex = (
            ifindex_by_name.get(local_port.lower().strip())
            or ifindex_by_name.get(local_port.strip())
            or "0"
        )

        # Per-port remote-entry counter (1-based)
        port_remote_counter[local_ifindex] = port_remote_counter.get(local_ifindex, 0) + 1
        remote_idx = port_remote_counter[local_ifindex]

        lines.append(_format_lldp_neighbor_line(
            device_ip=device_ip,
            device_name=device_name,
            local_port_index=local_ifindex,
            remote_idx=remote_idx,
            chassis_id=chassis_id or sys_name,
            chassis_id_type=chassis_type,
            port_id=port_id or local_port,
            port_id_type=port_type,
            port_description=port_desc,
            system_name=sys_name,
            system_description=sys_desc_nb,
            ts_ns=ts_ns,
        ))

    return lines


def collect_bgp_lines(
    nb: NetBrainClient,
    device_name: str,
    device_ip: str,
    ts_ns: int,
) -> list[str]:
    """
    Query NetBrain for the BGP neighbour table and return InfluxDB lines
    for /protocols/bgp/neighbors (session-state field).

    Column detection is flexible to handle vendor variations.
    """
    lines: list[str] = []
    rows = nb.get_bgp_neighbors(device_name)
    if not rows:
        return lines

    columns = list(rows[0].keys()) if rows else []

    # Locate the key column indices
    col_neighbor = _find_col(columns, _BGP_COL_NEIGHBOR)
    col_as       = _find_col(columns, _BGP_COL_AS)
    col_state    = _find_col(columns, _BGP_COL_STATE)

    if col_neighbor is None or col_state is None:
        # Can't parse without at least neighbor IP and state
        return lines

    for row in rows:
        col_names = list(row.keys())

        peer_addr = str(row.get(col_names[col_neighbor], "")).strip() if col_neighbor < len(col_names) else ""
        peer_as   = str(row.get(col_names[col_as], "")).strip()       if col_as is not None and col_as < len(col_names) else "0"
        state_str = str(row.get(col_names[col_state], "")).strip()    if col_state < len(col_names) else ""

        if not peer_addr:
            continue

        session_state = _bgp_state_int(state_str)

        lines.append(_format_bgp_line(
            device_ip=device_ip,
            device_name=device_name,
            peer_as=peer_as,
            peer_addr=peer_addr,
            session_state=session_state,
            ts_ns=ts_ns,
        ))

    return lines


# ── Main ───────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Push NetBrain interface/BGP status to Kentik NMS kmetrics"
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Print InfluxDB lines to stdout; do not push to Kentik",
    )
    parser.add_argument(
        "--device", default=None,
        help="Limit collection to a single device hostname (for testing)",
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

    if args.dry_run:
        print("=== DRY RUN — lines will be printed but NOT pushed to Kentik ===\n",
              file=sys.stderr)

    missing = [v for v in (
                   "KENTIK_EMAIL", "KENTIK_API_TOKEN",
                   "NB_URL", "NB_USERNAME", "NB_PASSWORD",
               ) if not os.environ.get(v)]
    if missing:
        print(f"[error] Missing required env vars: {', '.join(missing)}", file=sys.stderr)
        sys.exit(1)

    if not DEVICES_CSV.exists():
        print(
            f"[error] Devices CSV not found at {DEVICES_CSV}. "
            "Run onboard_devices.py first.",
            file=sys.stderr,
        )
        sys.exit(1)

    # Load the device inventory from CSV
    device_rows = _load_csv(DEVICES_CSV, "nb_device_id")
    if args.device:
        device_rows = {
            k: v for k, v in device_rows.items()
            if v.get("hostname", "").lower() == args.device.lower()
        }
        if not device_rows:
            print(f"[error] Device '{args.device}' not found in {DEVICES_CSV}", file=sys.stderr)
            sys.exit(1)

    nb = NetBrainClient(
        tenant_name=args.tenant,
        domain_name=args.domain,
        verify_ssl=VERIFY_SSL,
    )

    print(f"Authenticating to NetBrain...", file=sys.stderr)
    try:
        tenant_name, domain_name = nb.authenticate()
        print(f"  Tenant: {tenant_name}  |  Domain: {domain_name}", file=sys.stderr)
    except Exception as exc:
        print(f"[error] NetBrain authentication failed: {exc}", file=sys.stderr)
        sys.exit(1)

    all_lines: list[str] = []
    ts_ns = _ts_ns()
    device_count = len(device_rows)

    print(f"Collecting status for {device_count} devices...", file=sys.stderr)

    try:
        for i, (_, dev) in enumerate(device_rows.items(), start=1):
            hostname  = dev.get("hostname", "")
            mgmt_ip   = dev.get("mgmt_ip", "")
            dev_name  = dev.get("kentik_device_name", hostname)

            if not hostname or not mgmt_ip:
                continue

            print(f"  [{i}/{device_count}] {hostname} ({mgmt_ip})", file=sys.stderr)

            # Fetch interface attrs once; shared by interface-status and LLDP collectors
            ifattrs = nb.get_interface_attributes(hostname)

            intf_lines = collect_interface_lines(nb, hostname, mgmt_ip, ts_ns,
                                                 interface_attrs=ifattrs)
            bgp_lines  = collect_bgp_lines(nb, hostname, mgmt_ip, ts_ns)
            lldp_lines = collect_lldp_lines(nb, hostname, mgmt_ip, ts_ns,
                                             device_attrs=dev,
                                             interface_attrs=ifattrs)

            all_lines.extend(intf_lines)
            all_lines.extend(bgp_lines)
            all_lines.extend(lldp_lines)

            if i < device_count:
                time.sleep(INTER_DEVICE_SLEEP)

    finally:
        nb.logout()

    print(
        f"\nGenerated {len(all_lines)} metric lines "
        f"({sum(1 for l in all_lines if '/interfaces/counters' in l)} interface-status, "
        f"{sum(1 for l in all_lines if '/bgp/' in l)} BGP, "
        f"{sum(1 for l in all_lines if '/lldp/' in l)} LLDP)",
        file=sys.stderr,
    )

    if not all_lines:
        print("No data to push.", file=sys.stderr)
        return

    if args.dry_run:
        for line in all_lines:
            print(line)
    else:
        try:
            push_to_kentik(all_lines)
            print(f"Pushed {len(all_lines)} lines to {KENTIK_NMS_URL}", file=sys.stderr)
        except RuntimeError as exc:
            print(f"[error] Push failed: {exc}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
