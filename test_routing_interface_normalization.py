import unittest
from unittest.mock import Mock

from test_config_analysis import load_routing_context


class TestRoutingInterfaceNormalization(unittest.TestCase):

    def setUp(self):
        self.client = Mock()

        self.client.get_eigrp_topology.return_value = {
            "data": [
                {
                    "originating-interface": "Gi4",
                    "prefix": "10.10.10.0/24",
                }
            ]
        }

        self.client.get_eigrp_interfaces.return_value = {
            "data": [
                {
                    "name": "Gi4",
                    "hello-interval": 5,
                    "hold-time": 15,
                }
            ]
        }

    def get_context(self, interfaces):
        return load_routing_context(
            hostname="C8000V--2",
            client=self.client,
            include_eigrp=True,
            interfaces=interfaces,
            system_ip="100.0.0.10",
        )

    def test_long_inventory_name_matches_short_eigrp_names(self):
        context = self.get_context([
            {
                "ifname": "GigabitEthernet4",
                "vpn-id": 1,
            }
        ])

        eigrp = context["eigrp"]

        self.assertEqual(len(eigrp["service_eigrp"]), 1)
        self.assertEqual(
            eigrp["service_eigrp"][0]["vpn-id"], 1
        )

        self.assertEqual(
            len(eigrp["service_eigrp_interfaces"]), 1
        )
        self.assertEqual(
            eigrp["service_eigrp_interfaces"][0]["vpn-id"], 1
        )

    def test_conflicting_normalized_interface_vpns_remain_unclassified(self):
        context = self.get_context([
            {
                "ifname": "GigabitEthernet4",
                "vpn-id": 1,
            },
            {
                "ifname": "Gi4",
                "vpn-id": 2,
            },
        ])

        eigrp = context["eigrp"]

        self.assertEqual(len(eigrp["service_eigrp"]), 0)
        self.assertEqual(
            len(eigrp["other_or_unclassified_eigrp"]), 1
        )
        self.assertIsNone(
            eigrp["other_or_unclassified_eigrp"][0]["vpn-id"]
        )

        self.assertEqual(
            len(eigrp["other_or_unclassified_eigrp_interfaces"]), 1
        )
        self.assertIsNone(
            eigrp["other_or_unclassified_eigrp_interfaces"][0]["vpn-id"]
        )

    def test_exact_interface_name_matching_still_works(self):
        context = self.get_context([
            {
                "ifname": "Gi4",
                "vpn-id": 10,
            }
        ])

        eigrp = context["eigrp"]

        self.assertEqual(len(eigrp["service_eigrp"]), 1)
        self.assertEqual(
            eigrp["service_eigrp"][0]["vpn-id"], 10
        )


if __name__ == "__main__":
    unittest.main()
