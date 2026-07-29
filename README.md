# NetBrain → Kentik Sync

A one-way synchronization toolchain that uses **NetBrain** as the source of truth for
network inventory and mirrors it into **Kentik** for NMS monitoring. It onboards sites,
site markets, devices, and interfaces, then periodically pushes interface/BGP/LLDP status
to Kentik as InfluxDB line-protocol metrics.

The sync is **idempotent and additive**: onboarded state is tracked in CSV files under
`data/`, so re-runs only create or update what actually changed. Every Kentik resource the
tooling creates is recorded in `data/created_resources.json`, which lets `teardown.py`
cleanly remove *only* what this tooling created — pre-existing Kentik resources are never
touched.

---

## Contents

| Script | Purpose |
| --- | --- |
| `onboard_devices.py` | Sync NetBrain sites, markets, devices, and interfaces into Kentik. |
| `sync_status.py` | Push per-interface / BGP / LLDP status to Kentik NMS (run on a schedule). |
| `teardown.py` | Delete the Kentik resources that `onboard_devices.py` created. |
| `netbrain_client.py` | Thin NetBrain REST API client (used by the scripts above). |

---

## Requirements

- **Python 3.10+**
- **`requests`** (only external dependency — used for NetBrain API calls).
  Kentik calls use the Python standard library only.

```bash
python3 -m pip install requests
```

---

## Configuration

All credentials and options are read from **environment variables**. Copy the example
file and fill in your values:

```bash
cp .env.example .env
# edit .env, then load it into your shell:
set -a && source .env && set +a
```

> **Never commit `.env`.** It is git-ignored by default.

### Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `NB_URL` | ✅ | NetBrain server base URL (e.g. `https://netbrain.example.com`). |
| `NB_USERNAME` | ✅ | NetBrain username. |
| `NB_PASSWORD` | ✅ | NetBrain password. |
| `KENTIK_EMAIL` | ✅ | Kentik account email. |
| `KENTIK_API_TOKEN` | ✅ | Kentik API token. |
| `KENTIK_PLAN_ID` | ✅ (onboarding) | Kentik plan ID used when creating devices. |
| `KENTIK_API_URL` | — | Kentik API base URL. Default `https://grpc.api.kentik.com` (EU: `https://grpc.api.kentik.eu`). |
| `KENTIK_NMS_URL` | — | kmetrics ingest endpoint for `sync_status.py`. Default `https://grpc.api.kentik.com/kmetrics/v202207/metrics`. |
| `NB_TENANT` | — | NetBrain tenant name (default: first accessible). |
| `NB_DOMAIN` | — | NetBrain domain name (default: first accessible). |
| `NB_DATA_DIR` | — | Directory for CSV state files. Default `./data`. |
| `NB_VERIFY_SSL` | — | Verify TLS certs. Default `true`; set `false` only for lab/self-signed certs. |
| `NB_FORCE_IPV4` | — | Force IPv4 for all outbound API connections. Default `true` (works around broken IPv6 routing to the Kentik API). |
| `NB_DEVICE_WHITELIST` | — | Comma-separated subtype keywords to onboard even if normally filtered. Default `infoblox,nios`. |
| `NB_SKIP_EXTRA` | — | Comma-separated subtype keywords to skip in addition to the built-in filter. |

---

## Usage

Always **dry-run first** to preview the changes without touching Kentik.

### 1. Onboard inventory

```bash
# Preview everything that would be created/updated (writes data/dry_run_report.json)
python3 onboard_devices.py --dry-run

# Apply for real
python3 onboard_devices.py

# Limit NetBrain tenant/domain (overrides NB_TENANT / NB_DOMAIN)
python3 onboard_devices.py --tenant "My Tenant" --domain "My Domain"
```

What it does, in dependency order:

1. **Sites** — one Kentik site per NetBrain leaf-site. Each site's **LAN segments** are
   pulled from the NetBrain One-IP table and written to the site's IP-address
   classification (device-interface subnets → *infrastructure networks*, everything else
   → *other networks*). Redundant prefixes are consolidated — a more-specific prefix
   (e.g. a `/32` host route) is dropped when a broader prefix already covers it, without
   ever synthesizing supernets that were never configured.
2. **Site markets** — NetBrain parent-site groupings become Kentik site markets.
3. **Devices** — flow-only onboarding (`device_bgp_type=none`, `minimize_snmp=true`,
   sending IP + sample rate). Non-network device types (VMs, containers, generic servers)
   are filtered out; adjust with `NB_DEVICE_WHITELIST` / `NB_SKIP_EXTRA`.
4. **Interfaces** — created per device; existing interfaces are adopted by name so re-runs
   are cheap and safe.

### 2. Push status metrics

`sync_status.py` reads the onboarded devices and pushes their interface/BGP/LLDP status to
Kentik NMS using OpenConfig-style measurement names (`/interfaces/counters`,
`/protocols/bgp/neighbors`, `/lldp/global`).

```bash
# Preview the InfluxDB lines without pushing
python3 sync_status.py --dry-run

# Push status for all onboarded devices
python3 sync_status.py

# Push a single device (handy for testing)
python3 sync_status.py --device CORE-RTR-01
```

Recommended schedule (cron, every 5 minutes):

```cron
*/5 * * * * cd /path/to/netbrain && set -a && . ./.env && set +a && python3 sync_status.py >> logs/status.log 2>&1
```

### 3. Teardown (optional)

Removes only the Kentik resources this tooling created (tracked in
`data/created_resources.json`), in reverse dependency order.

```bash
# Preview deletions
python3 teardown.py --dry-run

# Delete (prompts for confirmation)
python3 teardown.py

# Delete without the confirmation prompt
python3 teardown.py --force
```

---

## State & data files

Written under `NB_DATA_DIR` (default `./data`, git-ignored):

| File | Contents |
| --- | --- |
| `kentik_sites.csv` | NetBrain site path → Kentik site ID, market, LAN-segment count. |
| `kentik_site_markets.csv` | Market name → Kentik market ID. |
| `kentik_devices.csv` | NetBrain device → Kentik device ID, site, metadata. |
| `kentik_interfaces.csv` | Per-interface mapping to Kentik interface IDs. |
| `created_resources.json` | Every resource this tooling created (used by `teardown.py`). |
| `dry_run_report.json` | Summary produced by `onboard_devices.py --dry-run`. |

These files are the sync's memory. Keep them if you want incremental, idempotent re-runs;
delete them to force a full re-evaluation (existing Kentik resources are still adopted, not
duplicated).

---

## How it works

```
NetBrain REST API ──► onboard_devices.py ──► Kentik Config APIs (sites, markets, devices, interfaces)
NetBrain REST API ──► sync_status.py     ──► Kentik NMS kmetrics (InfluxDB line protocol)
                      teardown.py         ──► Kentik Config APIs (delete tracked resources)
```

- **Adoption over duplication** — existing Kentik sites/devices/interfaces are matched by
  title/name and reused rather than recreated.
- **Rate-limit aware** — Kentik API calls proactively honor `X-RateLimit-*` response
  headers to pace requests and avoid `429` throttling.
- **Resilient** — NetBrain calls retry with backoff and re-authenticate on session
  expiry; partial progress is saved so long runs can resume.

---

## Security notes

- Secrets live only in `.env` (git-ignored). Do not hard-code credentials.
- `NB_VERIFY_SSL=false` disables TLS verification and must be used only in isolated
  lab/training environments.
- The sync is **one-way** (NetBrain → Kentik). It never writes back to NetBrain.
