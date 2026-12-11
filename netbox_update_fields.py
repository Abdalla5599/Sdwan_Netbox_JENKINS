import argparse
import getpass
import json
import urllib.request
import urllib.error
from pathlib import Path

API = "http://127.0.0.1:8000/api/"
MANIFEST = Path("inventory_manifest.json")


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
        raise RuntimeError(
            f"HTTP {exc.code} {method} {url}: "
            f"{exc.read().decode(errors='replace')}"
        ) from exc


def all_rows(endpoint, token):
    url = f"{endpoint}/?limit=100"
    rows = []
    while url:
        data = request("GET", url, token)
        rows.extend(data["results"])
        url = data.get("next")
    return rows


def device_name_for(interface, devices_by_id):
    device = interface.get("device")
    if isinstance(device, dict):
        return device.get("name") or devices_by_id.get(device.get("id"))
    if isinstance(device, int):
        return devices_by_id.get(device)
    return None


def object_id(value):
    if isinstance(value, dict):
        return value.get("id")
    return value


parser = argparse.ArgumentParser()
parser.add_argument(
    "--apply", action="store_true",
    help="Write updates to NetBox. Without this flag, the script is read-only."
)
args = parser.parse_args()

if not MANIFEST.exists():
    raise SystemExit(f"Manifest not found: {MANIFEST}")

manifest = json.loads(MANIFEST.read_text())
token = getpass.getpass("NetBox v2 write token (hidden): ").strip()
if not token:
    raise SystemExit("No token supplied.")

try:
    definitions = {
        field["name"]: field
        for field in all_rows("extras/custom-fields", token)
    }
    for name in ("sdwan_unnumbered_source", "sdwan_oper_status"):
        if name not in definitions:
            raise RuntimeError(f"Custom field not found: {name}")

    def field_type(field):
        value = field.get("type")
        return value.get("value") if isinstance(value, dict) else value

    if field_type(definitions["sdwan_unnumbered_source"]) != "object":
        raise RuntimeError("sdwan_unnumbered_source is not an object field.")
    if field_type(definitions["sdwan_oper_status"]) != "text":
        raise RuntimeError("sdwan_oper_status is not a text field.")

    devices = all_rows("dcim/devices", token)
    interfaces = all_rows("dcim/interfaces", token)
    devices_by_id = {d["id"]: d["name"] for d in devices}

    by_key = {}
    for item in interfaces:
        dev_name = device_name_for(item, devices_by_id)
        if dev_name:
            by_key[(dev_name, item["name"])] = item

    plans = []
    missing = []
    tunnel_count = 0

    for device in manifest["devices"]:
        for source_data in device["interfaces"]:
            name = source_data["name"]
            key = (device["name"], name)
            current = by_key.get(key)

            if current is None:
                missing.append(key)
                continue

            old_cf = current.get("custom_fields") or {}
            new_cf = dict(old_cf)
            desired = {}

            status = source_data.get("oper_status")
            if status is not None:
                desired["sdwan_oper_status"] = str(status)

            source_name = source_data.get("unnumbered_source")
            if source_name:
                source = by_key.get((device["name"], source_name))
                if source is None:
                    missing.append((device["name"], f"{name} source {source_name}"))
                    continue
                desired["sdwan_unnumbered_source"] = source["id"]
                tunnel_count += 1

            changed = False
            for field_name, value in desired.items():
                actual = object_id(old_cf.get(field_name))
                if actual != value:
                    changed = True
                new_cf[field_name] = value

            if changed:
                plans.append((current, new_cf, desired, key))

    print("\n=== STRUCTURED UPDATE DRY RUN ===")
    print(f"Mode: {'APPLY' if args.apply else 'DRY RUN (read-only)'}")
    print(f"Manifest interfaces matched: {len(interfaces) - len(missing)}/104")
    print(f"Tunnel source mappings planned: {tunnel_count}/16")
    print(f"Interfaces needing updates: {len(plans)}")
    print(f"Unresolved records or sources: {len(missing)}")

    for current, _, desired, key in plans[:8]:
        print(f"  {key[0]}:{key[1]} -> {desired}")

    if missing:
        print("\nMissing records:")
        for item in missing:
            print(f"  {item}")
        raise SystemExit("Stopped: resolve missing records before applying.")

    if not args.apply:
        print("\nNo NetBox records changed.")
        print("Review the plan, then rerun with --apply to write it.")
        raise SystemExit(0)

    updated = 0
    for current, new_cf, _, key in plans:
        request(
            "PATCH",
            f"dcim/interfaces/{current['id']}/",
            token,
            {"custom_fields": new_cf},
        )
        updated += 1
        print(f"Updated: {key[0]}:{key[1]}")

    print(f"\nUpdate complete: {updated} interfaces updated.")

except Exception as exc:
    raise SystemExit(f"\nUpdate stopped: {exc}")
