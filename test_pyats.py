# from pyats.topology import loader
#
# print("pyATS is ready!")
# print("Next, we will load the C8000V testbed.")


# import json
# import getpass
# import urllib.request
# import urllib.error
# from pathlib import Path
# from collections import defaultdict
#
# BASE_URL = "http://127.0.0.1:8000"
# MANIFEST = Path("inventory_manifest.json")
#
# SITE_NAME = "SD-WAN Lab"
# MANUFACTURER_NAME = "Cisco"
# DEVICE_MODEL = "C8000V"
# ROLE_NAME = "Router"


# def get_collection(endpoint, token):
#     url = f"{BASE_URL}/api/{endpoint}/?limit=100"
#     records = []
#
#     while url:
#         request = urllib.request.Request(
#             url,
#             headers={
#                 "Authorization": f"Bearer {token}",
#                 "Accept": "application/json",
#             },
#         )
#         with urllib.request.urlopen(request, timeout=15) as response:
#             result = json.load(response)
#
#         records.extend(result["results"])
#         url = result.get("next")
#
#     return records
#
#
# def nested_name(value):
#     return value.get("name") if isinstance(value, dict) else None
#
#
# if not MANIFEST.exists():
#     raise SystemExit(f"Missing manifest: {MANIFEST}")

import json
import getpass
import urllib.request
import urllib.error
from pathlib import Path
from collections import defaultdict

# BASE_URL = "http://127.0.0.1:8000"
# MANIFEST = Path("inventory_manifest.json")

#
# manifest = json.loads(MANIFEST.read_text())
# devices = manifest["devices"]
# print(devices)

with open("inventory_manifest.json", "r") as f:
    manifest = json.load(f)
    devices = manifest["devices"]
print(devices)