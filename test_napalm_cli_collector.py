import unittest
from unittest.mock import Mock, patch

import napalm_cli_collector as collector


class TestNapalmCliCollector(unittest.TestCase):

    def setUp(self):
        self.hostname = "C8000V-7"
        self.ssh_host = "192.168.122.251"

        self.environment = patch.dict(
            "os.environ",
            {
                "C8000V_SSH_USERNAME": "test_user",
                "C8000V_SSH_PASSWORD": "test_password",
            },
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_successful_collection(self):
        fake_device = Mock()
        fake_device.cli.return_value = {
            "show version": "Cisco IOS XE Software",
            "show inventory": "NAME: Chassis",
            "show ip interface brief": "GigabitEthernet3 up up",
        }

        fake_driver = Mock(return_value=fake_device)

        with patch("napalm.get_network_driver", return_value=fake_driver):
            result = collector.collect_cli_evidence(
                self.hostname, self.ssh_host
            )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["source"], "napalm")
        self.assertEqual(result["hostname"], self.hostname)
        self.assertEqual(len(result["commands"]), 3)

        fake_device.open.assert_called_once()
        fake_device.cli.assert_called_once()
        fake_device.close.assert_called_once()

    def test_eigrp_neighbors_command_is_allowed(self):
        command = "show ip eigrp vrf 1 neighbors"

        fake_device = Mock()
        fake_device.cli.return_value = {
            command: "172.18.20.3 Gi4 00:18:57"
        }

        fake_driver = Mock(return_value=fake_device)

        with patch("napalm.get_network_driver", return_value=fake_driver):
            result = collector.collect_cli_evidence(
                "C8000V--2",
                "192.168.122.87",
                commands=[command],
            )

        self.assertEqual(result["status"], "success")
        self.assertEqual(
            result["commands"][command],
            "172.18.20.3 Gi4 00:18:57",
        )
        fake_device.cli.assert_called_once_with([command])
        fake_device.close.assert_called_once()
        self.assertEqual(len(collector.DEFAULT_COMMANDS), 3)

    def test_eigrp_neighbors_command_supports_vpn_10(self):
        command = collector.build_eigrp_neighbors_command(10)
        self.assertEqual(command, "show ip eigrp vrf 10 neighbors")

    def test_eigrp_command_rejects_invalid_vpn_ids(self):
        invalid_vpns = (0, 512, 65528, "invalid", None, True)

        for vpn_id in invalid_vpns:
            with self.subTest(vpn_id=vpn_id):
                with self.assertRaises(ValueError):
                    collector.build_eigrp_neighbors_command(vpn_id)

    def test_non_service_eigrp_command_rejected_before_credentials(self):
        invalid_commands = [
            "show ip eigrp vrf 512 neighbors",
            "show ip eigrp vrf 65528 neighbors",
            "show ip eigrp vrf 10 neighbors | include 172.18.20.3",
        ]

        with patch("napalm_cli_collector.load_dotenv") as mock_env:
            for command in invalid_commands:
                with self.subTest(command=command):
                    with self.assertRaises(ValueError):
                        collector.collect_cli_evidence(
                            self.hostname,
                            self.ssh_host,
                            commands=[command],
                        )

            mock_env.assert_not_called()

    def test_cli_failure_closes_session(self):
        fake_device = Mock()
        fake_device.cli.side_effect = TimeoutError("CLI timeout")
        fake_driver = Mock(return_value=fake_device)

        with patch("napalm.get_network_driver", return_value=fake_driver):
            with self.assertRaises(TimeoutError):
                collector.collect_cli_evidence(
                    self.hostname, self.ssh_host
                )

        fake_device.open.assert_called_once()
        fake_device.cli.assert_called_once()
        fake_device.close.assert_called_once()

    def test_empty_cli_output_is_rejected(self):
        fake_device = Mock()
        fake_device.cli.return_value = {
            "show version": "",
            "show inventory": "NAME: Chassis",
            "show ip interface brief": "GigabitEthernet3 up up",
        }
        fake_driver = Mock(return_value=fake_device)

        with patch("napalm.get_network_driver", return_value=fake_driver):
            with self.assertRaises((ValueError, RuntimeError)):
                collector.collect_cli_evidence(
                    self.hostname, self.ssh_host
                )

        fake_device.close.assert_called_once()

    def test_missing_cli_result_is_rejected(self):
        fake_device = Mock()
        fake_device.cli.return_value = {
            "show version": "Cisco IOS XE Software",
            "show inventory": "NAME: Chassis",
        }
        fake_driver = Mock(return_value=fake_device)

        with patch("napalm.get_network_driver", return_value=fake_driver):
            with self.assertRaises((ValueError, RuntimeError)):
                collector.collect_cli_evidence(
                    self.hostname, self.ssh_host
                )

        fake_device.close.assert_called_once()

    def test_connection_failure_does_not_run_cli(self):
        fake_device = Mock()
        fake_device.open.side_effect = TimeoutError("SSH timeout")
        fake_driver = Mock(return_value=fake_device)

        with patch("napalm.get_network_driver", return_value=fake_driver):
            with self.assertRaises(TimeoutError):
                collector.collect_cli_evidence(
                    self.hostname, self.ssh_host
                )

        fake_device.open.assert_called_once()
        fake_device.cli.assert_not_called()
        fake_device.close.assert_not_called()

    def test_unauthorized_command_rejected_before_credentials(self):
        with patch("napalm_cli_collector.load_dotenv") as mock_env:
            with self.assertRaises(ValueError):
                collector.collect_cli_evidence(
                    self.hostname,
                    self.ssh_host,
                    commands=["configure terminal"],
                )

        mock_env.assert_not_called()

    def test_invalid_hostname_rejected(self):
        with self.assertRaises(ValueError):
            collector.collect_cli_evidence("", self.ssh_host)

    def test_invalid_ssh_host_rejected(self):
        with self.assertRaises(ValueError):
            collector.collect_cli_evidence(self.hostname, "")

    def test_empty_command_list_rejected(self):
        with self.assertRaises(ValueError):
            collector.collect_cli_evidence(
                self.hostname, self.ssh_host, commands=[]
            )

    def test_invalid_commands_type_rejected(self):
        with self.assertRaises(ValueError):
            collector.collect_cli_evidence(
                self.hostname, self.ssh_host, commands="show version"
            )

    def test_empty_command_rejected(self):
        with self.assertRaises(ValueError):
            collector.collect_cli_evidence(
                self.hostname, self.ssh_host, commands=[""]
            )

    def test_missing_credentials_rejected(self):
        with patch.dict("os.environ", {}, clear=True):
            with patch("napalm_cli_collector.load_dotenv"):
                with self.assertRaises(ValueError):
                    collector.collect_cli_evidence(
                        self.hostname, self.ssh_host
                    )


    def test_eigrp_neighbor_parser_correlates_target_interface(self):
        output = """EIGRP-IPv4 VR(eigrp-name) Address-Family Neighbors for AS(100)
           VRF(1)
H   Address                 Interface              Hold Uptime   SRTT   RTO  Q  Seq
                                                   (sec)         (ms)       Cnt Num
1   172.18.20.4             Gi4                      11 00:03:13   93   558  0  129
0   172.18.20.3             Gi4                      14 00:03:13   84   504  0  144
"""
        result = collector.correlate_eigrp_neighbors(
            output, "GigabitEthernet4"
        )

        self.assertEqual(result["correlation_status"], "matched")
        self.assertTrue(result["target_interface_has_neighbor"])
        self.assertEqual(result["neighbor_count"], 2)
        self.assertEqual(result["matched_neighbor_count"], 2)
        self.assertEqual(
            [item["address"] for item in result["matched_neighbors"]],
            ["172.18.20.4", "172.18.20.3"],
        )

    def test_eigrp_neighbor_parser_does_not_match_another_interface(self):
        output = """Address Interface Hold Uptime
172.18.20.4 Gi4 11 00:03:13
"""
        result = collector.correlate_eigrp_neighbors(
            output, "GigabitEthernet3"
        )

        self.assertEqual(result["correlation_status"], "no_match")
        self.assertFalse(result["target_interface_has_neighbor"])
        self.assertEqual(result["neighbor_count"], 1)
        self.assertEqual(result["matched_neighbor_count"], 0)

    def test_eigrp_neighbor_parser_handles_valid_empty_table(self):
        output = """EIGRP-IPv4 VR(eigrp-name) Address-Family Neighbors for AS(100)
VRF(1)
H Address Interface Hold Uptime SRTT RTO Q Cnt Seq Num
"""
        result = collector.correlate_eigrp_neighbors(
            output, "GigabitEthernet4"
        )

        self.assertEqual(result["correlation_status"], "no_neighbors")
        self.assertFalse(result["target_interface_has_neighbor"])
        self.assertEqual(result["neighbor_count"], 0)

    def test_eigrp_neighbor_parser_rejects_unrecognized_output(self):
        with self.assertRaises(ValueError):
            collector.parse_eigrp_neighbors("Unexpected CLI response")

    def test_eigrp_neighbor_parser_rejects_invalid_target_interface(self):
        with self.assertRaises(ValueError):
            collector.correlate_eigrp_neighbors(
                "Address Interface Hold Uptime",
                "",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
