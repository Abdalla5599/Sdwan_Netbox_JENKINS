import json
import getpass
import urllib.request
import urllib.error
from pathlib import Path

BASE_URL = "http://127.0.0.1:8000"
MANIFEST = Path("inventory_manifest.json")

def api_get(path, token):
    request = urllib.request.Request(
        f"{BASE_URL}/api/{path}/?limit=1",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)

if not MANIFEST.exists():
    raise SystemExit(f"Manifest not found: {MANIFEST}")

data = json.loads(MANIFEST.read_text())
# print(type(data))
devices = data["devices"]
interfaces = [
    interface
    for device in devices
    for interface in device["interfaces"]
]
tunnels = [i for i in interfaces if i["name"].startswith("Tunnel")]
ip_count = sum(len(i["ipv4_assignments"]) for i in interfaces)
duplicates = data.get("review_required", {}).get(
    "duplicate_cidr_addresses", {}
)

print("=== NetBox READ-ONLY DRY RUN ===")
print(f"Devices in manifest: {len(devices)}")
print(f"Interfaces: {len(interfaces)}")
print(f"Tunnel interfaces: {len(tunnels)}")
print(f"CIDR assignments observed: {ip_count}")
print(f"Duplicate addresses requiring review: {len(duplicates)}")

print("\nDevice names (preserved exactly):")
for device in devices:
    print(f"  {device['name']}")

token = getpass.getpass("\nNetBox v2 token (hidden): ").strip()
endpoints = [
    "dcim/sites",
    "dcim/manufacturers",
    "dcim/device-types",
    "dcim/device-roles",
    "dcim/devices",
    "dcim/interfaces",
    "ipam/vrfs",
    "ipam/ip-addresses",
]

print("\nNetBox API inventory counts:")
for endpoint in endpoints:
    try:
        result = api_get(endpoint, token)
        print(f"  {endpoint}: {result.get('count', 'unknown')}")
    except urllib.error.HTTPError as error:
        print(f"  {endpoint}: HTTP {error.code}")
    except Exception as error:
        print(f"  {endpoint}: ERROR ({type(error).__name__})")

print("\nDRY RUN COMPLETE — no NetBox records were changed.")