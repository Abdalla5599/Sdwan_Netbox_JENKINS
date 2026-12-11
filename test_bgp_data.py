import os
import argparse
import json
from vmanage_client import VManageClient


# Read device ID from command line
parser = argparse.ArgumentParser(
    description="Collect BGP information from a Cisco SD-WAN device"
)

parser.add_argument(
    "--device-id",
    required=True,
    help="Cisco SD-WAN System IP"
)

args = parser.parse_args()
device_id = args.device_id


# Connect to vManage
client = VManageClient()

# Retrieve BGP summary
summary = client.get_bgp_summary(device_id)

bgp_data = {
    "device": {},
    "neighbors": []
}

# Extract BGP information for VRF 1
for item in summary.get("data", []):
    if item.get("vrf-name") == "1":
        bgp_data["device"] = {
            "hostname": item.get("vdevice-host-name"),
            "system_ip": item.get("vdevice-name"),
            "router_id": item.get("router-id"),
            "vrf": item.get("vrf-name"),
            "prefixes": item.get("prefixes"),
            "paths": item.get("paths")
        }

# Retrieve BGP neighbors
neighbors = client.get_bgp_neighbors(device_id)

for neighbor in neighbors.get("data", []):
    bgp_data["neighbors"].append({
        "neighbor_ip": neighbor.get("peer-addr"),
        "remote_as": neighbor.get("as"),
        "state": neighbor.get("state"),
        "vpn": neighbor.get("vpn-id"),
        "afi_safi": neighbor.get("afi-safi")
    })

# Save JSON output inside the project directory

output_dir = "bgp_datasets"
os.makedirs(output_dir, exist_ok=True)

output_file = os.path.join(
    output_dir,
    f"bgp_data_{device_id}.json"
)

with open(output_file, "w") as file:
    json.dump(bgp_data, file, indent=4)

print("\n========== BGP DATASET ==========")
print(json.dumps(bgp_data, indent=4))
print(f"\nDataset saved to: {output_file}")
