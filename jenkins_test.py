
import sys
from vmanage_client import VManageClient


print("========== JENKINS TEST ==========")
print("Python version:", sys.version)

print("\nConnecting to vManage...")

client = VManageClient()

print("vManage authentication successful!")

devices = client.get_c8000v_devices()

print("\n========== TARGET DEVICES ==========")

targets = ["C8000V-7", "C8000V-8"]

for device in devices:
    if device.get("host-name") in targets:
        print("Hostname:", device.get("host-name"))
        print("System IP:", device.get("system-ip"))
        print("Device ID:", device.get("deviceId"))
        print("-------------------")

print("\n========== INVENTORY SUMMARY ==========")
print("Total C8000V devices:", len(devices))

print("\nJenkins test completed successfully.")
