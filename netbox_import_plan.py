import json
import getpass
import urllib.request
import urllib.error
from pathlib import Path
from collections import defaultdict

BASE_URL = "http://127.0.0.1:8000"
MANIFEST = Path("inventory_manifest.json")

SITE_NAME = "SD-WAN Lab"
MANUFACTURER_NAME = "Cisco"
DEVICE_MODEL = "C8000V"
ROLE_NAME = "Router"


def get_collection(endpoint, token):
    url = f"{BASE_URL}/api/{endpoint}/?limit=100"
    records = []

    while url:
        request = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            },
        )
        with urllib.request.urlopen(request, timeout=15) as response:
            result = json.load(response)

        records.extend(result["results"])
        url = result.get("next")

    return records


def nested_name(value):
    return value.get("name") if isinstance(value, dict) else None


if not MANIFEST.exists():
    raise SystemExit(f"Missing manifest: {MANIFEST}")

manifest = json.loads(MANIFEST.read_text())

##  devices dictionary
devices = manifest["devices"]

token = getpass.getpass("NetBox v2 write token (hidden): ").strip()
if not token:
    raise SystemExit("No token supplied.")

try:
    sites = get_collection("dcim/sites", token)
    manufacturers = get_collection("dcim/manufacturers", token)
    device_types = get_collection("dcim/device-types", token)
    roles = get_collection("dcim/device-roles", token)
    existing_devices = get_collection("dcim/devices", token)
    existing_interfaces = get_collection("dcim/interfaces", token)
    existing_ips = get_collection("ipam/ip-addresses", token)
except urllib.error.HTTPError as error:
    raise SystemExit(f"NetBox API returned HTTP {error.code}. Check the token and permissions.")
except Exception as error:
    raise SystemExit(f"API check failed: {type(error).__name__}: {error}")

###### PRECHECKES

site_exists = any(x["name"] == SITE_NAME for x in sites)
manufacturer = next(
    (x for x in manufacturers if x["name"] == MANUFACTURER_NAME), None
)
role_exists = any(x["name"] == ROLE_NAME for x in roles)
device_type_exists = any(
    x.get("model") == DEVICE_MODEL
    and nested_name(x.get("manufacturer")) == MANUFACTURER_NAME
    for x in device_types
)

device_by_id = {x["id"]: x["name"] for x in existing_devices}
device_names = {x["name"] for x in existing_devices}

existing_interface_keys = set()
for interface in existing_interfaces:
    device_ref = interface.get("device")
    device_name = nested_name(device_ref)

    if not device_name and isinstance(device_ref, dict):
        device_name = device_by_id.get(device_ref.get("id"))

    if device_name:
        existing_interface_keys.add((device_name, interface["name"]))

existing_ip_addresses = {x["address"] for x in existing_ips}

interfaces_to_create = []
addresses_by_cidr = defaultdict(list)
all_assignments = []

for device in devices:
    for interface in device["interfaces"]:
        key = (device["name"], interface["name"])

        if key not in existing_interface_keys:
            interfaces_to_create.append(key)

        for assignment in interface.get("ipv4_assignments", []):
            cidr = assignment["address"]
            addresses_by_cidr[cidr].append(
                (device["name"], interface["name"], interface["source_type"])
            )
            all_assignments.append(
                (device["name"], interface, assignment)
            )

duplicate_cidrs = {
    cidr for cidr, owners in addresses_by_cidr.items()
    if len(owners) > 1
}

ip_plan = []
held_loopbacks = []
held_duplicates = []

for device_name, interface, assignment in all_assignments:
    cidr = assignment["address"]
    interface_name = interface["name"]

    if interface["source_type"] == "Loopback":
        held_loopbacks.append((device_name, interface_name, cidr))
    elif cidr in duplicate_cidrs:
        held_duplicates.append((device_name, interface_name, cidr))
    elif cidr not in existing_ip_addresses:
        ip_plan.append((device_name, interface_name, cidr))

missing_devices = [
    device for device in devices
    if device["name"] not in device_names
]

tunnels = [
    (device["name"], interface)
    for device in devices
    for interface in device["interfaces"]
    if interface["name"].startswith("Tunnel")
]

print("\n========== NETBOX IMPORT PLAN: DRY RUN ==========")
print("No create, update, or delete requests will be sent.")

print("\nReference records:")
print(f"  Site '{SITE_NAME}': {'EXISTS' if site_exists else 'WOULD CREATE'}")
print(f"  Manufacturer '{MANUFACTURER_NAME}': "
      f"{'EXISTS' if manufacturer else 'WOULD CREATE'}")
print(f"  Device type '{DEVICE_MODEL}': "
      f"{'EXISTS' if device_type_exists else 'WOULD CREATE'}")
print(f"  Device role '{ROLE_NAME}': "
      f"{'EXISTS' if role_exists else 'WOULD CREATE'}")

print("\nInventory:")
print(f"  Devices in manifest: {len(devices)}")
print(f"  Devices to create: {len(missing_devices)}")
print(f"  Interfaces in manifest: "
      f"{sum(len(d['interfaces']) for d in devices)}")
print(f"  Interfaces to create: {len(interfaces_to_create)}")
print(f"  Tunnel interfaces in manifest: {len(tunnels)}")
print(f"  Eligible IPv4 assignments to create: {len(ip_plan)}")
print(f"  Loopback IP assignments held for VRF review: {len(held_loopbacks)}")
print(f"  Duplicate CIDR assignments held for review: {len(held_duplicates)}")

print("\nDevice names to create:")
for device in missing_devices:
    print(f"  {device['name']}")

print("\nTunnel source mappings to preserve:")
for device_name, interface in tunnels:
    source = interface.get("unnumbered_source") or "unknown"
    borrowed = ", ".join(interface.get("borrowed_ipv4", [])) or "none reported"
    print(f"  {device_name}: {interface['name']} -> {source}; borrowed={borrowed}")

if held_loopbacks:
    print("\nLoopback assignments held:")
    for device, interface, cidr in held_loopbacks:
        print(f"  {device}: {interface} = {cidr}")

if held_duplicates:
    print("\nOther duplicate assignments held:")
    for device, interface, cidr in held_duplicates:
        print(f"  {device}: {interface} = {cidr}")

print("\nIP assignments already present in NetBox are not scheduled for creation.")
print("Tunnel borrowed addresses will not be duplicated as IP assignments.")
print("Operational status and unnumbered-source data remain in the manifest.")
print("\nDRY RUN COMPLETE — NetBox was not modified.")
