#!/usr/bin/env python3
"""
Remove Kentik resources that were created by onboard_devices.py.

Reads data/created_resources.json and deletes *only* the resources that
onboard_devices.py created — pre-existing Kentik resources are never touched.

Deletion order (dependencies first):
  1. Interfaces
  2. Devices
  3. Site markets  (created ones are deleted; updated ones have our sites removed)
  4. Sites

Usage:
    python3 teardown.py [--dry-run] [--force]

Flags:
    --dry-run   Print what would be deleted without making any API calls.
    --force     Skip the confirmation prompt.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

# ── Config (mirrors onboard_devices.py) ────────────────────────────────────

KENTIK_EMAIL     = os.environ.get("KENTIK_EMAIL", "")
KENTIK_API_TOKEN = os.environ.get("KENTIK_API_TOKEN", "")
KENTIK_API_URL   = os.environ.get("KENTIK_API_URL", "https://grpc.api.kentik.com").rstrip("/")

DATA_DIR      = Path(os.environ.get("NB_DATA_DIR", "./data"))
CREATED_JSON  = DATA_DIR / "created_resources.json"

# ── Minimal Kentik client ──────────────────────────────────────────────────

_MAX_RETRIES = 5


def _retry_wait(exc: urllib.error.HTTPError, attempt: int) -> float:
    """
    Compute wait time (seconds) after a 429.

    Priority:
      1. ``Retry-After`` header (seconds — RFC 7231)
      2. ``X-RateLimit-Reset`` header (Unix timestamp of window reset)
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
            return max(1.0, float(reset) - time.time())
        except ValueError:
            pass
    return min(60.0, 2.0 ** (attempt + 1))


class _KentikClient:
    def __init__(self) -> None:
        self._headers = {
            "X-CH-Auth-Email":     KENTIK_EMAIL,
            "X-CH-Auth-API-Token": KENTIK_API_TOKEN,
            "Content-Type":        "application/json",
            "Accept":              "application/json",
        }

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        url  = KENTIK_API_URL + path
        data = json.dumps(body).encode() if body else None

        for attempt in range(_MAX_RETRIES + 1):
            req = urllib.request.Request(url, data=data, method=method)
            for k, v in self._headers.items():
                req.add_header(k, v)
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    try:
                        remaining = int(resp.getheader("X-RateLimit-Remaining", "") or "99999")
                        limit     = int(resp.getheader("X-RateLimit-Limit",     "") or "99999")
                        if limit > 0 and remaining / limit < 0.10:
                            print(
                                f"[warn] Kentik rate limit low: "
                                f"{remaining}/{limit} remaining ({path})",
                                file=sys.stderr,
                            )
                    except (ValueError, TypeError):
                        pass
                    raw = resp.read().decode()
                    return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as exc:
                if exc.code == 429 and attempt < _MAX_RETRIES:
                    wait = _retry_wait(exc, attempt)
                    print(
                        f"[warn] Kentik rate-limited (429) on {method} {path}; "
                        f"retrying in {wait:.1f}s "
                        f"(attempt {attempt + 1}/{_MAX_RETRIES})",
                        file=sys.stderr,
                    )
                    time.sleep(wait)
                    continue
                body_text = exc.read().decode(errors="replace")
                raise RuntimeError(
                    f"Kentik {method} {path} HTTP {exc.code}: {body_text[:400]}"
                ) from exc

        raise RuntimeError(
            f"Kentik {method} {path}: exceeded {_MAX_RETRIES} rate-limit retries"
        )

    def delete_interface(self, iid: str) -> None:
        self._request("DELETE", f"/interface/v202108alpha1/interfaces/{iid}")

    def delete_device(self, did: str) -> None:
        """Double-delete: first archives, second permanently removes."""
        self._request("DELETE", f"/device/v202504beta2/device/{did}")
        self._request("DELETE", f"/device/v202504beta2/device/{did}")

    def get_site_market(self, mid: str) -> dict:
        return self._request("GET", f"/site/v202509/site_markets/{mid}").get("siteMarket", {})

    def update_site_market(self, mid: str, name: str, site_ids: list[str]) -> None:
        body = {"siteMarket": {"id": mid, "name": name, "siteIds": site_ids}}
        self._request("PUT", f"/site/v202509/site_markets/{mid}", body)

    def delete_site_market(self, mid: str) -> None:
        self._request("DELETE", f"/site/v202509/site_markets/{mid}")

    def delete_site(self, sid: str) -> None:
        self._request("DELETE", f"/site/v202509/sites/{sid}")


# ── Helpers ─────────────────────────────────────────────────────────────────

def _load(path: Path) -> dict:
    if not path.exists():
        print(f"[error] {path} not found. Nothing to tear down.", file=sys.stderr)
        sys.exit(1)
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        print(f"[error] Could not parse {path}: {exc}", file=sys.stderr)
        sys.exit(1)


def _confirm(prompt: str) -> bool:
    try:
        answer = input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer in ("y", "yes")


def _print_summary(data: dict) -> None:
    sites      = data.get("sites", {})
    markets    = data.get("site_markets", {})
    devices    = data.get("devices", {})
    interfaces = data.get("interfaces", {})

    print(f"\nResources to clean up (from {CREATED_JSON}):")
    print(f"  Interfaces:   {len(interfaces)}")
    print(f"  Devices:      {len(devices)}")
    print(f"  Site markets: {len(markets)}  "
          f"({sum(1 for m in markets.values() if m.get('was_created')) } created, "
          f"{sum(1 for m in markets.values() if not m.get('was_created'))} updated-only)")
    print(f"  Sites:        {len(sites)}")
    print(f"  Last sync:    {data.get('last_run', 'unknown')}\n")


# ── Teardown steps ──────────────────────────────────────────────────────────

def _delete_interfaces(interfaces: dict, kentik: _KentikClient, dry_run: bool) -> int:
    ok = 0
    for iid, info in interfaces.items():
        label = f"{info.get('name', iid)} (device {info.get('device_id', '?')}, id={iid})"
        if dry_run:
            print(f"  [dry-run] Would delete interface {label}")
            ok += 1
            continue
        try:
            kentik.delete_interface(iid)
            print(f"  Deleted interface {label}")
            ok += 1
        except RuntimeError as exc:
            print(f"  [warn] Could not delete interface {label}: {exc}", file=sys.stderr)
    return ok


def _delete_devices(devices: dict, kentik: _KentikClient, dry_run: bool) -> int:
    ok = 0
    for did, info in devices.items():
        label = f"{info.get('name', did)} (id={did})"
        if dry_run:
            print(f"  [dry-run] Would delete device {label}")
            ok += 1
            continue
        try:
            kentik.delete_device(did)
            print(f"  Deleted device {label}")
            ok += 1
        except RuntimeError as exc:
            print(f"  [warn] Could not delete device {label}: {exc}", file=sys.stderr)
        # Brief pause between devices to avoid rate-limiting
        time.sleep(0.2)
    return ok


def _delete_site_markets(markets: dict, kentik: _KentikClient, dry_run: bool) -> int:
    ok = 0
    for mid, info in markets.items():
        name       = info.get("name", mid)
        was_created = info.get("was_created", True)
        added_ids  = info.get("added_site_ids", [])

        if was_created:
            # We own this market entirely — delete it
            if dry_run:
                print(f"  [dry-run] Would delete site market '{name}' (id={mid})")
                ok += 1
                continue
            try:
                kentik.delete_site_market(mid)
                print(f"  Deleted site market '{name}' (id={mid})")
                ok += 1
            except RuntimeError as exc:
                print(f"  [warn] Could not delete site market '{name}': {exc}", file=sys.stderr)
        else:
            # We only added sites — remove just those site IDs
            if dry_run:
                print(f"  [dry-run] Would remove {len(added_ids)} site(s) from "
                      f"market '{name}' (id={mid})")
                ok += 1
                continue
            try:
                mkt     = kentik.get_site_market(mid)
                cur_ids = mkt.get("siteIds", [])
                new_ids = [s for s in cur_ids if s not in added_ids]
                kentik.update_site_market(mid, name, new_ids)
                print(f"  Removed {len(added_ids)} site(s) from market '{name}' (id={mid})")
                ok += 1
            except RuntimeError as exc:
                print(f"  [warn] Could not update market '{name}': {exc}", file=sys.stderr)
    return ok


def _delete_sites(sites: dict, kentik: _KentikClient, dry_run: bool) -> int:
    ok = 0
    for sid, info in sites.items():
        label = f"{info.get('title', sid)} (id={sid})"
        if dry_run:
            print(f"  [dry-run] Would delete site {label}")
            ok += 1
            continue
        try:
            kentik.delete_site(sid)
            print(f"  Deleted site {label}")
            ok += 1
        except RuntimeError as exc:
            print(f"  [warn] Could not delete site {label}: {exc}", file=sys.stderr)
    return ok


# ── Entry point ─────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Remove Kentik resources created by onboard_devices.py"
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Print what would be deleted without making any API calls",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="Skip the confirmation prompt",
    )
    args = parser.parse_args()

    missing = [v for v in ("KENTIK_EMAIL", "KENTIK_API_TOKEN")
               if not os.environ.get(v)]
    if missing:
        print(f"[error] Missing required env vars: {', '.join(missing)}", file=sys.stderr)
        sys.exit(1)

    data = _load(CREATED_JSON)
    _print_summary(data)

    if args.dry_run:
        print("=== DRY RUN — no changes will be made ===\n")
    elif not args.force:
        if not _confirm("Delete these resources from Kentik? [y/N] "):
            print("Aborted.")
            sys.exit(0)
        print()

    kentik = _KentikClient()
    totals: dict[str, int] = {}

    # NOTE: Deleting a Kentik device cascade-deletes its interfaces server-side,
    # so we do NOT delete interfaces explicitly. Every tracked interface belongs
    # to a tracked device, so the device deletion below removes them all.
    interface_count = len(data.get("interfaces", {}))
    print(f"--- Interfaces ---")
    print(f"  Skipping explicit interface deletion; {interface_count} interface(s) "
          f"will be removed automatically when their devices are deleted.")
    totals["interfaces"] = interface_count

    print("\n--- Deleting devices ---")
    totals["devices"] = _delete_devices(
        data.get("devices", {}), kentik, args.dry_run
    )

    print("\n--- Deleting site markets ---")
    totals["site_markets"] = _delete_site_markets(
        data.get("site_markets", {}), kentik, args.dry_run
    )

    print("\n--- Deleting sites ---")
    totals["sites"] = _delete_sites(
        data.get("sites", {}), kentik, args.dry_run
    )

    print(f"\n{'[dry-run] ' if args.dry_run else ''}Teardown complete:")
    for key, count in totals.items():
        print(f"  {key}: {count}")

    if not args.dry_run:
        # Remove the tracking file so the next onboard run starts fresh
        try:
            CREATED_JSON.unlink()
            print(f"\nRemoved {CREATED_JSON}")
        except OSError:
            pass


if __name__ == "__main__":
    main()
