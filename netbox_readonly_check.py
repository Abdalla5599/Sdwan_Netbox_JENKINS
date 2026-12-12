
import os
import json
import urllib.request
import urllib.error


BASE_URL = "http://netbox:8080/api/"

EXPECTED = {
    "dcim/sites": 4,
    "dcim/devices": 8,
    "dcim/interfaces": 104,
    "ipam/ip-addresses": 38,
}


def main():
    token = os.environ.get("NETBOX_TOKEN")

    if not token:
        raise SystemExit("ERROR: NETBOX_TOKEN is not configured")

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }

    for endpoint, expected_count in EXPECTED.items():
        url = f"{BASE_URL}{endpoint}/?limit=1"
        request = urllib.request.Request(
            url,
            headers=headers,
            method="GET",
        )

        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                result = json.load(response)

        except urllib.error.HTTPError as error:
            raise SystemExit(
                f"NetBox API error on {endpoint}: HTTP {error.code}"
            )

        except urllib.error.URLError as error:
            raise SystemExit(
                f"NetBox connection error: {error.reason}"
            )

        actual = result["count"]
        print(f"{endpoint}: {actual} (expected {expected_count})")

        if actual != expected_count:
            raise SystemExit(
                f"Inventory baseline mismatch: {endpoint}"
            )

    print("NETBOX READ-ONLY VERIFICATION PASSED")


if __name__ == "__main__":
    main()
