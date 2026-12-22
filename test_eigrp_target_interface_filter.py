import unittest

from test_config_analysis import filter_eigrp_evidence_by_interface


class TestEigrpTargetInterfaceFilter(unittest.TestCase):

    def setUp(self):
        self.evidence = {
            "service_eigrp": [
                {"routing-interface": "Gi4", "prefix": "10.1.1.0/24"},
                {"routing-interface": "Gi3", "prefix": "10.1.2.0/24"},
            ],
            "other_or_unclassified_eigrp": [
                {"routing-interface": "GigabitEthernet4", "prefix": "10.2.1.0/24"},
                {"routing-interface": "Gi5", "prefix": "10.2.2.0/24"},
            ],
            "service_eigrp_interfaces": [
                {"routing-interface": "Gi4", "hello-interval": 5},
                {"routing-interface": "Gi3", "hello-interval": 10},
            ],
            "other_or_unclassified_eigrp_interfaces": [
                {"routing-interface": "GigabitEthernet4", "hold-time": 15},
                {"routing-interface": "Gi5", "hold-time": 20},
            ],
        }

    def test_only_target_interface_records_are_retained(self):
        result = filter_eigrp_evidence_by_interface(
            self.evidence,
            "GigabitEthernet4",
        )

        for records in result.values():
            self.assertEqual(len(records), 1)
            self.assertIn(
                records[0]["routing-interface"],
                ("Gi4", "GigabitEthernet4"),
            )

    def test_short_target_name_matches_long_record_name(self):
        result = filter_eigrp_evidence_by_interface(
            self.evidence,
            "Gi4",
        )

        self.assertEqual(
            len(result["other_or_unclassified_eigrp"]), 1
        )
        self.assertEqual(
            result["other_or_unclassified_eigrp"][0]["routing-interface"],
            "GigabitEthernet4",
        )

    def test_non_target_records_are_excluded(self):
        result = filter_eigrp_evidence_by_interface(
            self.evidence,
            "Gi4",
        )

        for records in result.values():
            for record in records:
                self.assertNotEqual(
                    record["routing-interface"].casefold(),
                    "gi3",
                )
                self.assertNotEqual(
                    record["routing-interface"].casefold(),
                    "gi5",
                )


if __name__ == "__main__":
    unittest.main()
