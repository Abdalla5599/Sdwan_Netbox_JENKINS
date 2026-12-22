
import os
import requests
from dotenv import load_dotenv
from requests.packages.urllib3.exceptions import InsecureRequestWarning

# Load environment variables
load_dotenv()

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)


class VManageClient:

    def __init__(self):
        self.host = os.getenv("VMANAGE_HOST")
        self.port = os.getenv("VMANAGE_PORT")
        self.username = os.getenv("VMANAGE_USERNAME")
        self.password = os.getenv("VMANAGE_PASSWORD")

        if not all([self.host, self.port, self.username, self.password]):
            raise ValueError("Missing vManage environment variables")

        self.base_url = f"https://{self.host}:{self.port}"
        self.session = requests.Session()
        self.session.verify = False
        self.authenticate()

    def authenticate(self):

        login_url = f"{self.base_url}/j_security_check"

        credentials = {
            "j_username": self.username,
            "j_password": self.password
        }

        response = self.session.post(
            login_url,
            data=credentials,
            timeout=20
        )

        if "JSESSIONID" not in self.session.cookies:
            raise ConnectionError("vManage authentication failed")

        token_url = f"{self.base_url}/dataservice/client/token"

        response = self.session.get(token_url, timeout=20)
        response.raise_for_status()

        token = response.text.strip()

        if not token:
            raise ConnectionError("Unable to retrieve vManage API token")

        self.session.headers.update({
            "X-XSRF-TOKEN": token
        })

        return self.session

    def get_devices(self):

        devices_url = f"{self.base_url}/dataservice/device"

        response = self.session.get(
            devices_url,
            timeout=30
        )

        response.raise_for_status()

        return response.json().get("data", [])

    def get_c8000v_devices(self):

        devices = self.get_devices()

        return [
            device for device in devices
            if device.get("device-type") == "vedge"
        ]

    def get_bgp_summary(self, device_id):

        bgp_url = f"{self.base_url}/dataservice/device/bgp/summary"

        response = self.session.get(
            bgp_url,
            params={"deviceId": device_id},
            timeout=90
        )

        response.raise_for_status()

        return response.json()

    def get_bgp_neighbors(self, device_id):

        bgp_url = f"{self.base_url}/dataservice/device/bgp/neighbors"

        response = self.session.get(
            bgp_url,
            params={"deviceId": device_id},
            timeout=30
        )

        response.raise_for_status()

        return response.json()

    def get_control_connections(self, device_id):

        url = f"{self.base_url}/dataservice/device/control/connections"

        response = self.session.get(
            url,
            params={"deviceId": device_id},
            timeout=90
        )

        response.raise_for_status()

        return response.json()

    def get_device_interfaces(self, device_id):

        url = f"{self.base_url}/dataservice/device/interface"

        response = self.session.get(
            url,
            params={"deviceId": device_id},
            timeout=90
        )

        response.raise_for_status()

        return response.json()

    def get_device_vpns(self, device_id):

        url = f"{self.base_url}/dataservice/device/vpn"

        response = self.session.get(
            url,
            params={"deviceId": device_id},
            timeout=30
        )

        response.raise_for_status()

        return response.json()

    def get_ospf_neighbors(self, device_id):

        url = f"{self.base_url}/dataservice/device/ospf/neighbor"

        response = self.session.get(
            url,
            params={"deviceId": device_id},
            timeout=30
        )

        response.raise_for_status()

        return response.json()

    def get_eigrp_topology(self, device_id):

        url = f"{self.base_url}/dataservice/device/eigrp/topology"

        response = self.session.get(
            url,
            params={"deviceId": device_id},
            timeout=90
        )

        response.raise_for_status()

        return response.json()

    def get_eigrp_interfaces(self, device_id):

        url = f"{self.base_url}/dataservice/device/eigrp/interface"

        response = self.session.get(
            url,
            params={"deviceId": device_id},
            timeout=90
        )

        response.raise_for_status()

        return response.json()
