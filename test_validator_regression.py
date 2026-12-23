from config_models import ConfigAnalysisResult, StandardChange, DangerousConfig
from config_validator import validate_analysis


def run_test(
    name,
    proposed_change,
    routing_context,
    expected_action,
    interface,
    decision_type="standard",
    expected_category=None,
):
    if decision_type == "dangerous":
        decision = DangerousConfig(
            category="dangerous",
            hostname="C8000V-5",
            risk_level="High",
            impact_analysis="Test scenario: potentially disruptive change.",
            confidence_score=0.95,
        )
    else:
        decision = StandardChange(
            category="standard",
            hostname="C8000V-5",
            change_summary=proposed_change,
            affected_interface=interface,
            confidence_score=0.95,
        )

    analysis = ConfigAnalysisResult(decision=decision)

    outcome = validate_analysis(
        analysis,
        proposed_change=proposed_change,
        routing_context=routing_context,
    )

    passed = (
        outcome.action == expected_action
        and (
            expected_category is None
            or outcome.category == expected_category
        )
    )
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

dangerous_tests = [
    (
        "Dangerous interface shutdown with FULL OSPF on target",
        "Shut down GigabitEthernet3",
        ospf_full_on_gi3,
        "human_review",
        "GigabitEthernet3",
        "dangerous",
    ),
    (
        "Dangerous interface shutdown with FULL OSPF on different interface",
        "Shut down GigabitEthernet4",
        ospf_full_on_gi3,
        "blocked",
        "GigabitEthernet4",
        "dangerous",
    ),
    (
        "Dangerous explicit OSPF configuration removal",
        "Remove OSPF configuration from GigabitEthernet3",
        ospf_full_on_gi3,
        "blocked",
        "GigabitEthernet3",
        "dangerous",
    ),
]

results = [
    run_test(name, change, context, expected, interface)
    for name, change, context, expected, interface in tests
]

results.extend(
    run_test(name, change, context, expected, interface, decision_type)
    for name, change, context, expected, interface, decision_type in dangerous_tests
)


bgp_tests = [
    (
        "BGP neighbor removal is blocked",
        "Remove BGP neighbor 172.17.80.2",
        None, "blocked", None, "dangerous",
    ),
    (
        "BGP remote-as modification is blocked",
        "Change neighbor 172.17.80.2 remote-as to 65002",
        None, "blocked", None, "dangerous",
    ),
    (
        "BGP timer modification is blocked",
        "Change BGP timers to keepalive 10 hold-time 30",
        None, "blocked", None, "dangerous",
    ),
    (
        "Interface description with BGP mention is not blocked",
        "Update interface description because BGP is running",
        None, "ready_for_approval", "GigabitEthernet3", None,
    ),
    (
        "BGP operational status check is not blocked",
        "Check BGP neighbor state",
        None, "ready_for_approval", None, None,
    ),
]

results.extend(
    run_test(
        name, change, context, expected, interface,
        expected_category=category,
    )
    for name, change, context, expected, interface, category in bgp_tests
)

print(f"\nRegression summary: {sum(results)}/{len(results)} passed")

if not all(results):
    raise SystemExit(1)
