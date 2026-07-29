# NetBrain → Kentik Status Sync

`sync_status.py` collects **operational status** from each onboarded NetBrain
device and pushes it to the Kentik NMS kmetrics ingest endpoint as InfluxDB
line-protocol. This lets NetBrain-sourced status appear in Kentik NMS
dashboards alongside metrics collected by kprobe/kproxy agents.

> **Important — what this sync does *not* send.** Despite the measurement name
> `/interfaces/counters`, this sync only carries interface **status** fields
> (`admin-status`, `oper-status`). It does **not** send traffic counters
> (`in-octets`, `out-octets`, packets, errors, discards, utilization). NetBrain's
> CMDB is a topology/inventory source, not a real-time metrics poller, so those
> counter values are not available to send. If you were expecting to see traffic
> volume, that is why it is absent.

## Endpoint & authentication

| Item | Value |
| --- | --- |
| URL | `KENTIK_NMS_URL` (default `https://grpc.api.kentik.com/kmetrics/v202207/metrics`) |
| Method | `POST` |
| Content-Type | `application/influx` |
| Auth headers | `X-CH-Auth-Email`, `X-CH-Auth-API-Token` |
| Body | newline-separated InfluxDB line-protocol |

All lines from a single run share one nanosecond timestamp (`ts_ns`) captured at
the start of collection.

## What gets sent

For every device listed in `data/kentik_devices.csv`, the sync queries NetBrain
and emits up to four measurement types:

| Measurement | Source (NetBrain) | One line per | Typically present? |
| --- | --- | --- | --- |
| `/interfaces/counters` | interface attributes (`intfStatus`) | physical interface | ✅ Yes |
| `/lldp/global` | device CSV row + mgmt IP | device | ✅ Yes (one per device) |
| `/protocols/bgp/neighbors` | BGP neighbor table | BGP peer | ⚠️ Only if the device has a populated BGP table |
| `/lldp/interfaces/neighbors` | `lldpNbrTable` | LLDP neighbor | ⚠️ Only if the device has LLDP neighbor data |

> **Why you may have seen little data.** In the current lab environment the BGP
> and LLDP-neighbor tables come back **empty** from NetBrain. A recent full run
> produced 1,735 interface-status lines and 205 `/lldp/global` lines (one per
> device) but **0 BGP** and **0 LLDP-neighbor** lines. So the only status you
> will see today is per-interface `admin-status`/`oper-status` plus a device
> identity record per device.

---

## 1. `/interfaces/counters` — interface status

One line per physical interface. Interfaces whose names start with `tunnel`,
`nve`, `bdi`, `pseudowire`, `lisp`, or `multilink` are skipped.

**Tags:** `device_ip`, `device_name`, `ifindex`, `name`, `description`, `speed`, `logical`
**Fields:** `admin-status` (int), `oper-status` (int)

`admin-status` / `oper-status` are derived from NetBrain's `intfStatus` string
(format `"{hardware_state}/{protocol_state}"`, e.g. `up/up`, `up/down`,
`administratively down/down`):

| Field | Value | Meaning |
| --- | --- | --- |
| `admin-status` | `1` | up — interface not shut |
| `admin-status` | `2` | down — administratively disabled (`intfStatus` hardware part contains `admin`) |
| `oper-status` | `1` | up — protocol/line state is exactly `up` |
| `oper-status` | `2` | down — anything else |

**Real example** (device `CA-TOR-R1`):

```text
/interfaces/counters,device_ip=10.8.86.41,device_name=CA-TOR-R1,ifindex=1,name=Ethernet0/0,description=to\ LAN,speed=10000,logical=false admin-status=1i,oper-status=1i 1784060637135595008
/interfaces/counters,device_ip=10.8.86.41,device_name=CA-TOR-R1,ifindex=2,name=Ethernet0/1,description=to\ NALA-MPLS-1,speed=500000,logical=false admin-status=1i,oper-status=1i 1784060637135595008
/interfaces/counters,device_ip=10.8.86.41,device_name=CA-TOR-R1,ifindex=4,name=Ethernet0/3,description=,speed=10000,logical=false admin-status=2i,oper-status=2i 1784060637135595008
```

- `ifindex` comes from NetBrain's `mibIndex` (SNMP ifIndex).
- `speed` comes from `bandwidth` (kbps as reported by NetBrain).
- `description` comes from `descr`; spaces are escaped as `\ ` per line protocol.
- Interface #4 above is administratively shut → both status fields are `2`.

---

## 2. `/lldp/global` — device identity

One line per device, representing the device's own LLDP identity. This is always
emitted even when the device has no LLDP neighbors.

**Tags:** `capabilities`, `chassis-id`, `chassis-id-type`, `device_ip`, `device_name`, `index` (always `0`), `system-description`, `system-name`
**Fields:** `entries-aged-out` (int, always `0`)

- `chassis-id` = management IP, with `chassis-id-type=network_address` (NetBrain's
  inventory API rarely exposes the chassis MAC).
- `system-description` = `"{vendor} {model} {version}"` from the device CSV row.

**Real example** (device `CA-TOR-R1`):

```text
/lldp/global,capabilities=0,chassis-id=10.8.86.41,chassis-id-type=network_address,device_ip=10.8.86.41,device_name=CA-TOR-R1,index=0,system-description=Cisco\ CGS-MGS-AGS\ 15.4(2)T4,system-name=CA-TOR-R1 entries-aged-out=0i 1784060637135595008
```

---

## 3. `/protocols/bgp/neighbors` — BGP session state

One line per BGP peer, emitted **only** when NetBrain returns a populated BGP
neighbor table for the device (empty in the current lab).

**Tags:** `device_ip`, `device_name`, `peer-as`, `transport/remote-address`
**Fields:** `session-state` (int), `peer-admin-status` (int, always `1`)

`session-state` maps the OpenConfig BGP FSM state:

| State string | `session-state` |
| --- | --- |
| Idle | `1` |
| Connect | `2` |
| Active | `3` |
| OpenSent | `4` |
| OpenConfirm | `5` |
| Established (incl. `Established (N prefixes received)`) | `6` |

**Representative example** (format; not from live data since the lab BGP table is empty):

```text
/protocols/bgp/neighbors,device_ip=10.8.86.41,device_name=CA-TOR-R1,peer-as=65001,transport/remote-address=192.168.1.1 session-state=6i,peer-admin-status=1i 1784060637135595008
```

---

## 4. `/lldp/interfaces/neighbors` — LLDP neighbors

One line per LLDP neighbor entry from `lldpNbrTable`. This is what Kentik NMS
uses to draw the topology Connections panel. Emitted **only** when NetBrain
returns LLDP neighbor rows (empty in the current lab).

**Tags:** `chassis-id`, `chassis-id-type`, `device_ip`, `device_name`, `index`,
`local-port-index`, `port-description`, `port-id`, `port-id-type`,
`system-description`, `system-name`
**Fields:** `placeholder-metric` (int, always `0`)

- `index` format is `0.{local-port-ifindex}.{remote-entry-number}`, matching the
  SNMP `lldpRemTimeMark.lldpRemLocalPortNum.lldpRemIndex` structure.
- `local-port-index` is the SNMP ifIndex of the local port, resolved from the
  interface attribute map.
- `chassis-id-type` / `port-id-type` are normalized from LLDP-MIB subtype integers
  (e.g. `4`→`mac_address`, `5`→`network_address`, `7`→`local`, port `5`→`interface_name`).

**Representative example** (format; not from live data since the lab LLDP table is empty):

```text
/lldp/interfaces/neighbors,chassis-id=00:1a:2b:3c:4d:5e,chassis-id-type=mac_address,device_ip=10.8.86.41,device_name=CA-TOR-R1,index=0.2.1,local-port-index=2,port-description=to\ core,port-id=Gi0/1,port-id-type=interface_name,system-description=Cisco\ IOS,system-name=CORE-SW1 placeholder-metric=0i 1784060637135595008
```

---

## Running it

```bash
# Preview lines for a single device without pushing
python3 sync_status.py --dry-run --device CA-TOR-R1

# Preview all devices
python3 sync_status.py --dry-run

# Live push to Kentik
python3 sync_status.py

# Recommended cron (every 5 minutes)
*/5 * * * * cd /path/to/netbrain && source .env && python3 sync_status.py >> logs/status.log 2>&1
```

Run summary (stderr) reports counts, e.g.:

```text
Generated 15 metric lines (14 interface-status, 0 BGP, 1 LLDP)
```

## Line-protocol notes

- Tag values are escaped for spaces (`\ `), commas (`\,`), equals (`\=`), and
  backslashes per InfluxDB line protocol.
- Integer fields use the `i` suffix (e.g. `oper-status=1i`).
- The trailing number is a nanosecond Unix timestamp.
