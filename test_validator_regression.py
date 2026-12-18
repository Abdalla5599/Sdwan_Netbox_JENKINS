from config_models import ConfigAnalysisResult, StandardChange
from config_validator import validate_analysis


def run_test(name, proposed_change, routing_context, expected_action, interface):
    analysis = ConfigAnalysisResult(decision=StandardChange(category="standard", hostname="C8000V-5", change_summary=proposed_change, affected_interface=interface, confidence_score=0.95,))

    outcome = validate_analysis(analysis, proposed_change=proposed_change, routing_context=routing_context,)

    passed = outcome.action == expected_action
    status = "PASS" if passed else "FAIL"

    print(f"{status}: {name}")
    print(f"  Expected: {expected_action}")
    print(f"  Actual:   {outcome.action}")
    print(f"  Reason:   {outcome.reason}")

    return passed


eigrp_missing = None

eigrp_available = {
    "eigrp": {
        "service_eigrp": [
            {
                "vpn-role": "service",
                "vpn-id": "1",
                "routing-interface": "GigabitEthernet4",
            }
        ],
        "other_or_unclassified_eigrp": [],
    }
}

ospf_full_on_gi3 = {
    "ospf": {
        "service_ospf": [
            {
                "state": "FULL",
                "routing-interface": "GigabitEthernet3",
                "vpn-role": "service",
                "vpn-id": "1",
            }
        ]
    }
}

tests = [
    (
        "EIGRP missing evidence",
        "Remove EIGRP from GigabitEthernet4",
        eigrp_missing,
        "human_review",
        "GigabitEthernet4",
    ),
    (
        "EIGRP sufficient evidence still requires review",
        "Remove EIGRP from GigabitEthernet4",
        eigrp_available,
        "human_review",
        "GigabitEthernet4",
    ),
    (
        "OSPF FULL neighbor on target interface",
        "Shut down GigabitEthernet3",
        ospf_full_on_gi3,
        "human_review",
        "GigabitEthernet3",
    ),
    (
        "OSPF FULL neighbor on different interface",
        "Shut down GigabitEthernet4",
        ospf_full_on_gi3,
        "ready_for_approval",
        "GigabitEthernet4",
    ),

    (
        "Protected Tunnel1 shutdown",
        "Shut down Tunnel1",
        None,
        "human_review",
        "Tunnel1",
    ),
    (
        "Protected Tunnel2 deletion",
        "Delete Tunnel2",
        None,
        "human_review",
        "Tunnel2",
    ),
    (
        "Protected Tunnel3 modification",
        "Modify Tunnel3",
        None,
        "human_review",
        "Tunnel3",
    ),
    (
        "Protected Tunnel6 shutdown",
        "Shut down Tunnel6",
        None,
        "human_review",
        "Tunnel6",
    ),
    (
        "Protected Loopback65528 modification",
        "Modify Loopback65528",
        None,
        "human_review",
        "Loopback65528",
    ),
    (
        "Ordinary interface shutdown without OSPF neighbor",
        "Shut down GigabitEthernet4",
        None,
        "ready_for_approval",
        "GigabitEthernet4",
    ),

]

results = [run_test(name, change, context, expected, interface) for name, change, context, expected, interface in tests]

print(f"\nRegression summary: {sum(results)}/{len(results)} passed")

if not all(results):
    raise SystemExit(1)
