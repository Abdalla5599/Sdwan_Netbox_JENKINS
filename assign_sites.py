import argparse
import getpass
import json
import urllib.request
import urllib.error

API = "http://127.0.0.1:8000/api/"

SITE_MAP = {
    "Site 102": {
        "slug": "site-102",
        "devices": ["C8000V-3", "C8000V-4"],
    },
    "Site 103": {
        "slug": "site-103",
        "devices": ["C8000V-5", "C8000V-6"],
    },
    "Site 400": {
        "slug": "site-400",
        "devices": ["C8000v-1", "C8000V--2"],
    },
    "Site 500": {
        "slug": "site-500",
        "devices": ["C8000V-7", "C8000V-8"],
    },
}

parser = argparse.ArgumentParser()
parser.add_argument(
    "--apply",
    action="store_true",
    help="Create sites and reassign devices in NetBox.",
)
args = parser.parse_args()

token = getpass.getpass("NetBox v2 token (hidden): ").strip()
if not token:
    raise SystemExit("No token supplied.")

def api(method, path, payload=None):
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    body = json.dumps(payload).encode() if payload is not None else None
    if body is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(
        API + path.lstrip("/"),
        data=body,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            raw = response.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f"HTTP {exc.code}: {exc.read().decode(errors='replace')}"
        ) from exc

def get_all(endpoint):
    url = endpoint + "/?limit=100"
    records = []
    while url:
        result = api("GET", url)
        records.extend(result["results"])
        url = result.get("next")
        if url:
            url = url.replace("http://localhost:8000/api/", "")
    return records

sites = get_all("dcim/sites")
devices = get_all("dcim/devices")

sites_by_name = {s["name"]: s for s in sites}
devices_by_name = {d["name"]: d for d in devices}

expected = [
    name for config in SITE_MAP.values()
    for name in config["devices"]
]
missing = [name for name in expected if name not in devices_by_name]
if missing:
    raise SystemExit(f"Devices not found in NetBox: {missing}")

print("\n=== SITE ASSIGNMENT PLAN ===")
print("Mode:", "APPLY" if args.apply else "DRY RUN (read-only)")

for site_name, config in SITE_MAP.items():
    site = sites_by_name.get(site_name)
    print(f"\n{site_name}: {'EXISTS' if site else 'WOULD CREATE'}")

    for name in config["devices"]:
        current = devices_by_name[name].get("site") or {}
        current_name = current.get("name", "Unknown")
        action = (
            "ALREADY ASSIGNED"
            if site and current.get("id") == site["id"]
            else f"ASSIGN from {current_name} to {site_name}"
        )
        print(f"  {name}: {action}")

if not args.apply:
    print("\nDry run complete. No NetBox records changed.")
    print("Review the mapping before using --apply.")
    raise SystemExit(0)

for site_name, config in SITE_MAP.items():
    site = sites_by_name.get(site_name)
    if not site:
        site = api(
            "POST",
            "dcim/sites/",
            {"name": site_name, "slug": config["slug"]},
        )
        print(f"Created site: {site_name}")

    for name in config["devices"]:
        device = devices_by_name[name]
        current = device.get("site") or {}
        if current.get("id") == site["id"]:
            print(f"Unchanged: {name}")
            continue

        api("PATCH", f"dcim/devices/{device['id']}/", {"site": site["id"]})
        print(f"Assigned {name} -> {site_name}")

print("\nSite assignment complete.")
print("Existing sites were not deleted.")
