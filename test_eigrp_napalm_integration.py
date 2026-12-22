import json
import unittest
from unittest.mock import patch, Mock

import test_config_analysis as analysis


class TestEigrpNapalmIntegration(unittest.TestCase):

    def setUp(self):
        self.hostname = "C8000V--2"
        self.ssh_host = "192.168.122.87"
        self.command = "show ip eigrp vrf 1 neighbors"

        self.interface_data = {
            "ifname": "GigabitEthernet4",
            "vpn-id": 1,
            "ip-address": "172.18.20.2",
            "admin-status": "up",
            "oper-status": "up",
        }

        self.routing_data = {
            "eigrp": {
                "service_eigrp": [
                    {
                        "routing-interface": "Gi4",
                        "vpn-id": 1,
                        "prefix": "10.10.10.0/24",
                    },
                    {
                        "routing-interface": "Gi3",
                        "vpn-id": 1,
                        "prefix": "10.10.30.0/24",
                    },
                ],
                "other_or_unclassified_eigrp": [],
                "service_eigrp_interfaces": [
                    {
                        "routing-interface": "Gi4",
                        "vpn-id": 1,
                        "hello-interval": 5,
                    },
                    {
                        "routing-interface": "Gi3",
                        "vpn-id": 1,
                        "hello-interval": 10,
                    },
                ],
                "other_or_unclassified_eigrp_interfaces": [],
            }
        }

        self.cli_output = (
            "H   Address                 Interface              Hold Uptime\n"
            "1   172.18.20.4             Gi4                    11 00:03:13\n"
            "0   172.18.20.3             Gi4                    14 00:03:13\n"
        )

        self.cli_result = {
            "source": "NAPALM",
            "hostname": self.hostname,
            "management_host": self.ssh_host,
            "status": "success",
            "commands": {
                self.command: self.cli_output,
            },
        }

        self.correlation = {
            "target_interface": "GigabitEthernet4",
            "correlation_status": "matched",
            "target_interface_has_neighbor": True,
            "neighbors": [
                {"address": "172.18.20.4", "interface": "Gi4"},
                {"address": "172.18.20.3", "interface": "Gi4"},
            ],
            "matched_neighbors": [
                {"address": "172.18.20.4", "interface": "Gi4"},
                {"address": "172.18.20.3", "interface": "Gi4"},
            ],
            "neighbor_count": 2,
            "matched_neighbor_count": 2,
        }

        self.valid_ai_response = json.dumps({
            "decision": {
                "category": "standard",
                "hostname": self.hostname,
                "change_summary": "Remove EIGRP from GigabitEthernet4.",
                "affected_interface": "GigabitEthernet4",
                "confidence_score": 0.98,
            }
        })

    def run_analysis(self, proposed_change):
        operational_client = Mock()
        operational_client.get_device_interfaces.return_value = {
            "data": [self.interface_data],
        }

        patches = [
            patch.object(analysis, "VManageClient",
                         return_value=operational_client),
            patch.object(
                analysis,
                "get_device_system_ip",
                return_value="100.0.0.10",
            ),
            patch.object(
                analysis,
                "load_interface_context",
                return_value=self.interface_data,
            ),
            patch.object(
                analysis,
                "load_routing_context",
                return_value=json.loads(json.dumps(self.routing_data)),
            ),
            patch.object(
                analysis,
                "resolve_ssh_management_host",
                return_value=self.ssh_host,
            ),
            patch.object(
                analysis,
                "build_eigrp_neighbors_command",
                return_value=self.command,
            ),
            patch.object(
                analysis,
                "collect_cli_evidence",
                return_value=self.cli_result,
            ),
            patch.object(
                analysis,
                "correlate_eigrp_neighbors",
                return_value=self.correlation,
            ),
            patch.object(analysis, "OllamaClient"),
        ]

        patch_names = [
            "VManageClient",
            "get_device_system_ip",
            "load_interface_context",
            "load_routing_context",
            "resolve_ssh_management_host",
            "build_eigrp_neighbors_command",
            "collect_cli_evidence",
            "correlate_eigrp_neighbors",
            "OllamaClient",
        ]

        entered = []
        started_mocks = {}

        try:
            for name, patcher in zip(patch_names, patches):
                entered.append(patcher)
                started_mocks[name] = patcher.start()

            ollama_instance = started_mocks["OllamaClient"].return_value
            ollama_instance.ask.return_value = self.valid_ai_response

            result = analysis.analyze_change(
                proposed_change,
                self.hostname,
                "router eigrp 100",
            )

            return result, operational_client, ollama_instance, started_mocks

        finally:
            for patcher in reversed(entered):
                patcher.stop()

    def test_targeted_eigrp_interface_change_collects_cli_evidence(self):
        proposed_change = (
            "Remove EIGRP from interface GigabitEthernet4"
        )

        (analysis_result, outcome), operational_client, ollama, mocks = (
            self.run_analysis(proposed_change)
        )

        mocks["collect_cli_evidence"].assert_called_once_with(
            self.hostname,
            self.ssh_host,
            commands=[self.command],
        )

        mocks["resolve_ssh_management_host"].assert_called_once_with(
            self.hostname
        )

        mocks["build_eigrp_neighbors_command"].assert_called_once_with(1)

        mocks["correlate_eigrp_neighbors"].assert_called_once_with(
            self.cli_output,
            "GigabitEthernet4",
        )

        self.assertEqual(
            analysis_result.decision.category,
            "standard",
        )

        self.assertEqual(analysis_result.decision.hostname, self.hostname)

        self.assertEqual(ollama.ask.call_count, 1)

        prompt = ollama.ask.call_args.args[0]

        self.assertIn('"eigrp_cli_operational_data"', prompt)
        self.assertIn('"correlation_status": "matched"', prompt)
        self.assertIn('"matched_neighbor_count": 2', prompt)

        self.assertEqual(outcome.action, "human_review")

    def test_non_interface_eigrp_change_does_not_collect_cli(self):
        proposed_change = "Change EIGRP hello interval to 10 seconds"

        with patch.object(analysis, "VManageClient"), \
             patch.object(
                 analysis,
                 "get_device_system_ip",
                 return_value="100.0.0.10",
             ), \
             patch.object(
                 analysis,
                 "load_routing_context",
                 return_value=self.routing_data,
             ), \
             patch.object(analysis, "OllamaClient") as ollama_class, \
             patch.object(analysis, "collect_cli_evidence") as cli_collector:

            ollama_class.return_value.ask.return_value = (
                self.valid_ai_response
            )

            analysis.analyze_change(
                proposed_change,
                self.hostname,
                "router eigrp 100",
            )

            cli_collector.assert_not_called()

    def test_unrelated_change_does_not_collect_cli(self):
        proposed_change = "Update the system logging hostname"

        with patch.object(analysis, "OllamaClient") as ollama_class, \
             patch.object(analysis, "collect_cli_evidence") as cli_collector:

            ollama_class.return_value.ask.return_value = (
                self.valid_ai_response
            )

            analysis.analyze_change(
                proposed_change,
                self.hostname,
                "hostname old-name",
            )

            cli_collector.assert_not_called()


if __name__ == "__main__":
    unittest.main()
