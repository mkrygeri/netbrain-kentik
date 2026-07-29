# NetBrain → Kentik Data Mapping

This document describes how NetBrain CMDB device data is mapped to Kentik NMS device and site records.

---

## Authentication / Session

| NetBrain | Kentik |
|---|---|
| `POST /V1/Session` (username + password) | `X-CH-Auth-Email` + `X-CH-Auth-API-Token` headers |
| Token valid for session duration | Token sent on every request |
| Tenant → Domain → CurrentDomain required before CMDB access | No equivalent concept |

---

## Sites

NetBrain site paths are hierarchical and use backslash separators.  
Kentik sites are flat records with a title, type, and optional coordinates.

| NetBrain Field | NetBrain Source | Kentik Field | Transformation |
|---|---|---|---|
| `site` (path) | Device attribute | `title` | Strip `My Network\` root prefix, replace `\` with `/` |
| *(none — hierarchy)* | — | `type` | Hardcoded to `SITE_TYPE_OTHER` (see [QUESTIONS.md](QUESTIONS.md)) |
| *(none)* | — | `lat` / `lon` | Not mapped; NetBrain stores `loc` as a text field |

### Site path example

```
NetBrain:  "My Network\\US\\New England\\Boston"
Kentik:    title = "US/New England/Boston"
           type  = SITE_TYPE_OTHER
```

Devices assigned to `"My Network\\Unassigned"` will create a Kentik site titled `"Unassigned"`.

---

## Devices

NetBrain devices are fetched with `GET /V1/CMDB/Devices?fullattr=1&version=1`.

| NetBrain Field | NetBrain Source API | Kentik Field | Transformation |
|---|---|---|---|
| `name` / `hostname` | `devices[].name` | `device_name` | Sanitised: alphanumeric + `_`, 4–60 chars |
| `mgmtIP` | `devices[].mgmtIP` | `sending_ips[0]` | Direct copy |
| `mgmtIP` | `devices[].mgmtIP` | `nms.ip_address` | Direct copy |
| `subTypeName` | `devices[].subTypeName` | `device_subtype` | Keyword-mapped (see table below) |
| `vendor` + `model` + `subTypeName` | `devices[].vendor`, `.model` | `device_description` | Concatenated: `"<vendor> <model> (<subTypeName>)"` |
| `site` (path) | `devices[].site` | `site_id` | Looked up from synced site state CSV |
| `id` | `devices[].id` | *(CSV tracking only)* | NetBrain device UUID stored locally |
| `sn` | `devices[].sn` | *(not mapped)* | See [QUESTIONS.md](QUESTIONS.md) for label ideas |
| `oid` | `devices[].oid` | *(not mapped)* | Could be used for SNMP OID tracking |
| `ver` | `devices[].ver` | *(CSV tracking only)* | Used for drift detection |
| `fDiscoveryTime` | `devices[].fDiscoveryTime` | *(not mapped)* | |
| `lDiscoveryTime` | `devices[].lDiscoveryTime` | *(not mapped)* | |

### Fields set to static values at device creation

| Kentik Field | Value | Reason |
|---|---|---|
| `minimize_snmp` | `true` | NetBrain is the source of truth; Kentik is not polling SNMP |
| `device_sample_rate` | `1` | Placeholder; no flow traffic expected from these devices |
| `plan_id` | `$KENTIK_PLAN_ID` | From environment variable — required by Kentik |

---

## Device subtype mapping

NetBrain `subTypeName` is free-text (vendor-defined).  
The script uses keyword matching (case-insensitive, first match wins):

| Keywords in `subTypeName` | Kentik `device_subtype` |
|---|---|
| `firewall`, `asa`, `palo alto`, `fortinet`, `fortigate`, `checkpoint`, `juniper srx` | `firewall` |
| `switch`, `nexus`, `catalyst`, `nxos` | `switch` |
| `wireless`, `wlc`, `aironet` | `wireless` |
| `big-ip`, `f5`, `load balancer` | `host` |
| `router` | `router` |
| *(no match)* | `router` *(fallback)* |

---

## Device name sanitisation

Kentik device names must be alphanumeric + underscores, 4–60 characters.

| Input (NetBrain `name`) | Output (Kentik `device_name`) |
|---|---|
| `core-rtr-01.example.com` | `core_rtr_01_example_com` |
| `NYC-DIST-SW-01` | `NYC_DIST_SW_01` |
| `fw` | `nb_fw` *(padded to 4+ chars)* |
| `a-very-long-hostname-that-exceeds-sixty-characters-in-total` | *(truncated to 60)* |

---

## What is NOT synced

| NetBrain Data | Reason Not Synced |
|---|---|
| Interface inventory | Not implemented in v1; see [QUESTIONS.md](QUESTIONS.md) |
| Device configuration / CLI output | Not relevant for Kentik device registration |
| ARP / routing tables | Operational data, not inventory |
| BGP neighbour state | Not implemented in v1 |
| Device reachability status | Not natively exposed via Kentik device API |
| Custom NetBrain attributes | No equivalent field in Kentik device model |
| `loc` (location text) | Kentik expects lat/lon floats; conversion not implemented |
| Multiple management IPs | Only `mgmtIP` is used; secondary IPs ignored |

---

## CSV state files

Two CSV files in `./data/` track what has been synced:

### `kentik_sites.csv`

| Column | Description |
|---|---|
| `nb_site_path` | Original NetBrain site path (primary key) |
| `site_title` | Kentik site title (transformed from nb_site_path) |
| `kentik_site_id` | Kentik site UUID |
| `last_updated` | ISO-8601 timestamp of last sync |

### `kentik_devices.csv`

| Column | Description |
|---|---|
| `nb_device_id` | NetBrain device UUID (primary key) |
| `hostname` | NetBrain hostname (for drift detection) |
| `mgmt_ip` | Management IP (for drift detection) |
| `kentik_device_name` | Sanitised Kentik device name |
| `kentik_device_id` | Kentik device UUID |
| `kentik_site_id` | Kentik site UUID assigned to this device |
| `vendor` | Vendor string (for drift detection) |
| `model` | Model string (for drift detection) |
| `version` | Software version (for drift detection) |
| `subtype_name` | Original NetBrain subTypeName |
| `onboarded_at` | ISO-8601 timestamp of first sync |
| `last_seen` | ISO-8601 timestamp of most recent sync run |
