import argparse
import getpass
import ipaddress
import json
import re
import urllib.request
import urllib.error
from collections import defaultdict
from pathlib import Path

API = "http://127.0.0.1:8000/api/"
MANIFEST = Path("inventory_manifest.json")

SITE = {"name": "SD-WAN Lab", "slug": "sd-wan-lab"}
MANUFACTURER = {"name": "Cisco", "slug": "cisco"}
DEVICE_TYPE = {"model": "C8000V", "slug": "c8000v"}
ROLE = {"name": "Router", "slug": "router"}


def request(method, path, token, payload=None):
    url = path if path.startswith("http") else API + path.lstrip("/")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    body = None

    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode()

    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            raw = response.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")
        raise RuntimeError(f"HTTP {exc.code} {method} {url}: {detail}") from exc


def all_rows(endpoint, token):
    url = f"{endpoint}/?limit=100"
    rows = []

    while url:
        result = request("GET", url, token)
        rows.extend(result["results"])
        url = result.get("next")

    return rows


def related_name(value):
    return value.get("name") if isinstance(value, dict) else None


def normalized_mac(value):
    if not value:
        return None
    raw = re.sub(r"[^0-9a-fA-F]", "", value)
    if len(raw) != 12:
        return None
    return ":".join(raw[i:i + 2] for i in range(0, 12, 2)).lower()


def description_for(interface):
    parts = [
        f"pyATS source_type={interface.get('source_type')}",
        f"observed_oper_status={interface.get('oper_status')}",
    ]
    observed = [
        item["address"] for item in interface.get("ipv4_assignments", [])
    ] + interface.get("borrowed_ipv4", [])

    if observed:
        parts.append("observed IPv4=" + ",".join(observed))
    if interface.get("vrf") is not None:
        parts.append(f"observed VRF={interface['vrf']}")
    if interface.get("unnumbered_source"):
        parts.append("unnumbered source=" + interface["unnumbered_source"])

    return "; ".join(parts)[:200]


def interface_key(row, device_by_id):
    device = row.get("device")
    if isinstance(device, dict):
        device_name = device.get("name") or device_by_id.get(device.get("id"))
    elif isinstance(device, int):
        device_name = device_by_id.get(device)
    else:
        device_name = None
    return (device_name, row.get("name"))


parser = argparse.ArgumentParser()
parser.add_argument(
    "--apply",
    action="store_true",
    help="Create missing NetBox records. Without this flag, no writes occur.",
)
args = parser.parse_args()

if not MANIFEST.exists():
    raise SystemExit(f"Manifest not found: {MANIFEST}")

manifest = json.loads(MANIFEST.read_text())
devices = manifest["devices"]
token = getpass.getpass("NetBox v2 token (hidden): ").strip()

if not token:
    raise SystemExit("No token supplied.")

try:
    sites = all_rows("dcim/sites", token)
    manufacturers = all_rows("dcim/manufacturers", token)
    device_types = all_rows("dcim/device-types", token)
    roles = all_rows("dcim/device-roles", token)
    current_devices = all_rows("dcim/devices", token)
    current_interfaces = all_rows("dcim/interfaces", token)
    current_ips = all_rows("ipam/ip-addresses", token)

    site_exists = any(x["name"] == SITE["name"] for x in sites)
    manufacturer_exists = any(
        x["name"] == MANUFACTURER["name"] for x in manufacturers
    )
    role_exists = any(x["name"] == ROLE["name"] for x in roles)
    type_exists = any(
        x.get("model") == DEVICE_TYPE["model"]
        and related_name(x.get("manufacturer")) == MANUFACTURER["name"]
        for x in device_types
    )

    device_names = {x["name"] for x in current_devices}
    device_by_id = {x["id"]: x["name"] for x in current_devices}
    interface_keys = {
        interface_key(x, device_by_id) for x in current_interfaces
    }

    current_ip_hosts = set()
    for item in current_ips:
        try:
            current_ip_hosts.add(str(ipaddress.ip_interface(item["address"]).ip))
        except ValueError:
            pass

    # Hold all loopback IPs out of IPAM for now. Their repeated addresses
    # need correct VRF modelling before assignment.
    loopbacks = []
    candidates = []
    host_owners = defaultdict(list)

    for device in devices:
        for interface in device["interfaces"]:
            name = interface["name"]
            if interface.get("source_type") == "Loopback":
                for assignment in interface.get("ipv4_assignments", []):
                    loopbacks.append(
                        (device["name"], name, assignment["address"])
                    )
                continue

            for assignment in interface.get("ipv4_assignments", []):
                address = assignment["address"]
                host = str(ipaddress.ip_interface(address).ip)
                candidates.append(
                    (device["name"], interface, address, host)
                )
                host_owners[host].append((device["name"], name, address))

    duplicate_hosts = {
        host for host, owners in host_owners.items() if len(owners) > 1
    }
    eligible_ips = [
        item for item in candidates
        if item[3] not in duplicate_hosts and item[3] not in current_ip_hosts
    ]

    all_interface_count = sum(len(d["interfaces"]) for d in devices)
    missing_devices = [d for d in devices if d["name"] not in device_names]
    missing_interfaces = [
        (d["name"], i)
        for d in devices for i in d["interfaces"]
        if (d["name"], i["name"]) not in interface_keys
    ]

    print("\n======= NETBOX SYNC DRY RUN =======")
    print("Mode:", "APPLY" if args.apply else "DRY RUN (read-only)")
    print(f"Site: {'EXISTS' if site_exists else 'WOULD CREATE'} — {SITE['name']}")
    print(f"Manufacturer: {'EXISTS' if manufacturer_exists else 'WOULD CREATE'} — Cisco")
    print(f"Device type: {'EXISTS' if type_exists else 'WOULD CREATE'} — C8000V")
    print(f"Device role: {'EXISTS' if role_exists else 'WOULD CREATE'} — Router")
    print(f"Devices in manifest: {len(devices)}")
    print(f"Devices to create: {len(missing_devices)}")
    print(f"Interfaces in manifest: {all_interface_count}")
    print(f"Interfaces to create: {len(missing_interfaces)}")
    print(f"Tunnel interfaces in manifest: {sum(1 for d in devices for i in d['interfaces'] if i['name'].startswith('Tunnel'))}")
    print(f"Loopback IP assignments held for VRF review: {len(loopbacks)}")
    print(f"Duplicate non-loopback host IPs held: {len(duplicate_hosts)}")
    print(f"IPv4 assignments eligible to create: {len(eligible_ips)}")

    if not args.apply:
        print("\nNo NetBox records were changed.")
        print("Review this plan before running with --apply.")
        raise SystemExit(0)

    # Create or reuse reference records.
    site = next((x for x in sites if x["name"] == SITE["name"]), None)
    if not site:
        site = request("POST", "dcim/sites/", token, SITE)
        print("Created site:", site["name"])

    manufacturer = next(
        (x for x in manufacturers if x["name"] == MANUFACTURER["name"]), None
    )
    if not manufacturer:
        manufacturer = request("POST", "dcim/manufacturers/", token, MANUFACTURER)
        print("Created manufacturer:", manufacturer["name"])

    role = next((x for x in roles if x["name"] == ROLE["name"]), None)
    if not role:
        role = request("POST", "dcim/device-roles/", token, ROLE)
        print("Created device role:", role["name"])

    device_type = next(
        (x for x in device_types
         if x.get("model") == DEVICE_TYPE["model"]
         and related_name(x.get("manufacturer")) == MANUFACTURER["name"]),
        None,
    )
    if not device_type:
        device_type = request(
            "POST", "dcim/device-types/", token,
            {
                **DEVICE_TYPE,
                "manufacturer": manufacturer["id"],
            },
        )
        print("Created device type:", device_type["model"])

    # Create or reuse devices, preserving exact names.
    device_records = {x["name"]: x for x in current_devices}
    for device in devices:
        name = device["name"]
        if name not in device_records:
            record = request(
                "POST", "dcim/devices/", token,
                {
                    "name": name,
                    "device_type": device_type["id"],
                    "role": role["id"],
                    "site": site["id"],
                },
            )
            device_records[name] = record
            print("Created device:", name)

    # Create or reuse interfaces. C8000V interfaces are virtual in this
    # lab; source type and observed status are retained in the description.
    interface_records = {}
    device_id_to_name = {
        record["id"]: record["name"] for record in device_records.values()
    }

    for row in current_interfaces:
        key = interface_key(row, device_id_to_name)
        if key[0] and key[1]:
            interface_records[key] = row

    for device in devices:
        device_name = device["name"]
        for interface in device["interfaces"]:
            key = (device_name, interface["name"])
            if key in interface_records:
                continue

            payload = {
                "device": device_records[device_name]["id"],
                "name": interface["name"],
                "type": "other" if interface["name"].startswith("GigabitEthernet") else "virtual",
                "description": description_for(interface),
            }
            if interface.get("enabled") is not None:
                payload["enabled"] = bool(interface["enabled"])

            mac = normalized_mac(interface.get("mac_address"))
            if mac:
                payload["mac_address"] = mac

            record = request("POST", "dcim/interfaces/", token, payload)
            interface_records[key] = record
            print("Created interface:", f"{device_name}:{interface['name']}")

    # Create only safe, non-loopback, non-duplicate IPv4 assignments.
    for device_name, interface, address, host in eligible_ips:
        key = (device_name, interface["name"])
        if key not in interface_records:
            raise RuntimeError(f"Missing NetBox interface for {device_name}:{interface['name']}")

        request(
            "POST", "ipam/ip-addresses/", token,
            {
                "address": address,
                "assigned_object_type": "dcim.interface",
                "assigned_object_id": interface_records[key]["id"],
            },
        )
        current_ip_hosts.add(host)
        print("Created IP assignment:", f"{device_name}:{interface['name']} = {address}")

    print("\nSYNC COMPLETE.")
    print("Loopback IP objects were intentionally held for VRF review.")
    print("Tunnel borrowed addresses were documented, not assigned a second time.")
    print("Review NetBox before running further synchronization.")

except Exception as exc:
    raise SystemExit(f"\nSync stopped: {exc}")
