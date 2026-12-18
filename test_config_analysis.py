import json
import argparse
from pathlib import Path
from vmanage_client import VManageClient
from ollama_client import OllamaClient
from config_models import ConfigAnalysisResult
from config_validator import validate_analysis

DATASET_DIR = Path(__file__).parent / "bgp_datasets"

def detect_subjects(proposed_change):
    """Detect technical subjects to select relevant operational evidence."""

    text = proposed_change.lower()
    subjects = []

    keywords = {
        "bgp": ["bgp", "remote-as", "vpnv4", "route-reflector"],
        "ospf": ["ospf", "open shortest path first"],
        "eigrp": ["eigrp", "enhanced interior gateway"],
        "interface": ["interface", "shutdown", "no shutdown", "gigabitethernet", "loopback", "tunnel", "port-channel"],
        "transport": ["transport", "mpls", "biz-internet", "tloc", "control connection", "wan","tunnel"]
    }

    for subject, terms in keywords.items():
        if any(term in text for term in terms):
            subjects.append(subject)

    if not subjects:
        subjects.append("general")

    return subjects

def requires_interface_context(proposed_change):
    """Determine whether the proposed change actually modifies an interface."""

    text = proposed_change.lower()

    interface_modification_keywords = ["shutdown", "no shutdown", "change mtu", "set mtu", "change ip address",
                                       "change ip", "remove ip address", "configure ip address", "modify interface",
                                       "delete interface", "remove interface", "disable interface", "enable interface",
                                       "change interface description", "modify interface description", "modify tunnel",
                                       "change tunnel", "delete tunnel", "remove tunnel", "modify loopback",
                                       "change loopback", "delete loopback", "remove loopback", "add description",
                                       "set description", "description"]

    return any(keyword in text for keyword in interface_modification_keywords)

def load_bgp_context(hostname, client):
    """Collect live BGP operational evidence for the target device."""

    system_ip = get_device_system_ip(hostname, client)

    summary_result = client.get_bgp_summary(system_ip)
    neighbors_result = client.get_bgp_neighbors(system_ip)

    summary_records = summary_result.get("data", [])
    neighbor_records = neighbors_result.get("data", [])

    if not isinstance(summary_records, list):
        raise ValueError("Invalid BGP summary response.")

    if not isinstance(neighbor_records, list):
        raise ValueError("Invalid BGP neighbor response.")

    active_summary = [record for record in summary_records if int(record.get("prefixes") or 0) > 0 or int(record.get("paths") or 0) > 0]

    return {
        "hostname": hostname,
        "system_ip": system_ip,
        "active_bgp_summary": active_summary,
        "bgp_neighbors": neighbor_records
    }

def get_device_system_ip(hostname, client):
    """Resolve a C8000V system IP dynamically from vManage inventory."""

    devices = client.get_c8000v_devices()

    matches = [device for device in devices if device.get("device-model") == "vedge-C8000V" and device.get("host-name") == hostname]

    if len(matches) != 1:
        raise ValueError(f"Expected exactly one C8000V matching hostname {hostname!r}; found {len(matches)}.")

    device = matches[0]

    if device.get("reachability") != "reachable":
        raise ConnectionError(f"{hostname} is not reachable in vManage. " "Live operational evidence cannot be collected.")

    system_ip = device.get("system-ip")

    if not system_ip:
        raise ValueError(f"vManage returned no system IP for {hostname}.")

    return system_ip

def load_control_connections(hostname, client):
    system_ip = get_device_system_ip(hostname, client)
    return client.get_control_connections(system_ip)


def load_interface_context(hostname, client):
    system_ip = get_device_system_ip(hostname, client)
    result = client.get_device_interfaces(system_ip)

    interfaces = result.get("data", []) if isinstance(result, dict) else result

    if not isinstance(interfaces, list) or not interfaces:
        raise ValueError(f"No interface operational data returned for {hostname}")

    relevant_fields = ["ifname", "vpn-id", "ip-address", "ipv4-subnet-mask", "mtu", "if-admin-status", "if-oper-status",
                       "rx-kbps", "tx-kbps", "rx-packets", "tx-packets", "rx-errors", "tx-errors", "rx-drops",
                       "tx-drops", "num-flaps", "lastupdated"]

    return [{key: interface.get(key) for key in relevant_fields if key in interface} for interface in interfaces]


def load_routing_context(hostname, client, include_ospf=False, include_eigrp=False):
    """Collect routing evidence and correlate it with SD-WAN VPN interfaces."""

    system_ip = get_device_system_ip(hostname, client)

    interface_result = client.get_device_interfaces(system_ip)

    interfaces = (interface_result.get("data", []) if isinstance(interface_result, dict) else interface_result)

    if not isinstance(interfaces, list) or not interfaces:
        raise ValueError(
            f"No interface data available to map routing evidence for {hostname}"
        )

    # Map interface names to VPN IDs. Do not guess if a name is ambiguous.
    interface_vpns = {}

    for interface in interfaces:
        name = interface.get("ifname")
        vpn_id = interface.get("vpn-id")

        if not name:
            continue

        if name in interface_vpns and interface_vpns[name] != vpn_id:
            interface_vpns[name] = None
        else:
            interface_vpns[name] = vpn_id

    result = {"hostname": hostname, "system_ip": system_ip}

    def classify_vpn(vpn_id):
        if vpn_id is None:
            return "unclassified"

        vpn_id = str(vpn_id)

        if vpn_id == "0":
            return "transport"

        if vpn_id in ("512", "65528"):
            return "special"

        if vpn_id.isdigit() and int(vpn_id) > 0:
            return "service"

        return "unclassified"

    if include_ospf:
        ospf_response = client.get_ospf_neighbors(system_ip)
        ospf_records = (ospf_response.get("data", []) if isinstance(ospf_response, dict) else ospf_response)

        if not isinstance(ospf_records, list):
            raise ValueError("Invalid OSPF response.")

        transport_ospf = []
        service_ospf = []
        other_ospf = []

        for record in ospf_records:
            state = str(record.get("state") or "").lower()

            # Exclude interface-state records: they are not OSPF neighbors.
            if not state.startswith("ospf-nbr-"):
                continue

            routing_interface = record.get("name")
            vpn_id = interface_vpns.get(routing_interface)

            enriched_record = {
                **record,
                "routing-interface": routing_interface,
                "vpn-id": vpn_id,
                "vpn-role": classify_vpn(vpn_id)
            }

            if enriched_record["vpn-role"] == "transport":
                transport_ospf.append(enriched_record)
            elif enriched_record["vpn-role"] == "service":
                service_ospf.append(enriched_record)
            else:
                other_ospf.append(enriched_record)

        result["ospf"] = {
            "transport_ospf": transport_ospf,
            "service_ospf": service_ospf,
            "other_or_unclassified_ospf": other_ospf
        }

    if include_eigrp:
        eigrp_response = client.get_eigrp_topology(system_ip)
        eigrp_records = (eigrp_response.get("data", []) if isinstance(eigrp_response, dict) else eigrp_response)

        if not isinstance(eigrp_records, list):
            raise ValueError("Invalid EIGRP response.")

        service_eigrp = []
        other_eigrp = []

        for record in eigrp_records:
            routing_interface = record.get("originating-interface")
            vpn_id = interface_vpns.get(routing_interface)

            enriched_record = {
                **record,
                "routing-interface": routing_interface,
                "vpn-id": vpn_id,
                "vpn-role": classify_vpn(vpn_id)
            }

            if enriched_record["vpn-role"] == "service":
                service_eigrp.append(enriched_record)
            else:
                other_eigrp.append(enriched_record)

        result["eigrp"] = {
            "service_eigrp": service_eigrp,
            "other_or_unclassified_eigrp": other_eigrp
        }

    return result

def analyze_change(proposed_change, hostname, current_config):
    subjects = detect_subjects(proposed_change)

    print(f"\nDetected technical subjects: {subjects}")
    print("Selecting relevant operational evidence...")

    evidence = {
        "hostname": hostname,
        "current_configuration": current_config
    }
    operational_subjects = (
        "bgp", "ospf", "eigrp", "interface", "transport"
    )


    operational_client = None

    if any(subject in subjects for subject in operational_subjects):
        operational_client = VManageClient()

    if "bgp" in subjects:
        evidence["bgp_operational_data"] = load_bgp_context(hostname, operational_client)

    if "ospf" in subjects or "eigrp" in subjects or "interface" in subjects:
        evidence["routing_operational_data"] = load_routing_context(
            hostname,
            operational_client,
            include_ospf="ospf" in subjects or "interface" in subjects,
            include_eigrp="eigrp" in subjects
        )

    if "interface" in subjects and requires_interface_context(proposed_change):
        evidence["interface_operational_data"] = load_interface_context(
            hostname, operational_client
        )

    if "transport" in subjects:
        evidence["control_connection_data"] = load_control_connections(
            hostname, operational_client
        )

    prompt = f"""
You are an SD-WAN network change risk assessment assistant.

Your task is to independently assess the proposed configuration change.

Target Device Hostname: {hostname}

The technical subject detected by the application is: {subjects}

IMPORTANT:
- The detected subject is provided only to help select relevant evidence.
- It is NOT a risk classification.
- You must independently decide the risk category.
- Do not assume that a change is standard simply because it appears routine.
- Do not assume that a change is dangerous without supporting evidence.

Classify the proposed change into exactly one category:

1. dangerous:
   High or critical risk to network operation.

2. standard:
   Routine change with no significant operational risk identified,
   supported by sufficient evidence.

3. context_dependent:
   Risk cannot be determined safely without additional checks or evidence.

Safety rules:
- Consider the supplied configuration and operational evidence.
- Identify direct and indirect dependencies where possible.
- Changes affecting active routing, transport, reachability, redundancy, or site connectivity require particular caution.
- If the supplied operational evidence confirms that a BGP neighbor is Established, and the proposed change removes or disables that neighbor, classify the change as dangerous.
- Missing redundancy information must NOT downgrade a confirmed destructive change to context_dependent.
- Use context_dependent when the operational impact is genuinely uncertain and no confirmed high-risk dependency is being removed.
- Do not invent configuration or operational facts.
- Do not propose or execute configuration commands.
- Return only valid JSON matching the required Pydantic structure.
- confidence_score must be between 0.0 and 1.0.
- Evaluate interface changes using the supplied live interface operational data.
- Distinguish administrative state from operational state.
- An interface with active traffic, addressing, or operational dependencies must not be assumed unused.
- A lower-layer-down interface is not automatically safe to modify.
- Consider control connections and transport dependencies when assessing interface or transport changes.
- Tunnel3, Tunnel6, and Loopback65528 are protected interfaces and must not be modified.
- Tunnel1 and Tunnel2 are important SD-WAN transport interfaces and must be treated with particular caution.
- If a proposed change shuts down, deletes, or disables Tunnel1 or Tunnel2, NEVER classify it as standard.
- If the tunnel is operationally up or has traffic, classify the change as context_dependent unless supplied evidence establishes a confirmed critical impact, in which case classify it as dangerous.
- Consider the tunnel's source interface, transport VPN, traffic counters, drops, and available control-connection evidence.
- Do not infer a direct controller-to-tunnel dependency from transport colors alone.
- Assess general configuration changes using the available evidence without assuming they are safe merely because they are outside BGP, interface, or transport topics.
- In Cisco SD-WAN, VPN 0 represents the transport VPN.
- VPN 1, VPN 2, and other service VPN IDs represent service-side routing contexts, subject to the supplied interface evidence.
- OSPF can operate in both transport and service VPNs. Assess each independently.
- Never interpret an OSPF instance-id as a VPN ID.
- Use the supplied routing-interface and vpn-id correlation to identify the OSPF context.
- An OSPF neighbor in FULL state is operational evidence. Removing or disrupting it requires assessment of its routing role and dependencies.
- For EIGRP, use the originating interface, VPN ID, and topology records to assess the affected service routing context.
- Do not interpret EIGRP topology record counts as neighbor counts.
- EIGRP metrics describe route costs; their numerical magnitude alone does not establish a routing problem or dangerous change.
- EIGRP topology records identify route information and originating interfaces; they do not, by themselves, prove neighbor adjacency or that a route will disappear after a proposed change.
- When a proposed change removes EIGRP from an interface, explicitly assess whether that interface carries service-VPN EIGRP routes. Explain the evidence and distinguish confirmed impact from potential impact.
- Do not assume that a protocol is configured on a device merely because another device uses it.
- If routing evidence is missing, unclassified, or insufficient to establish the impact, use context_dependent rather than inventing dependencies.


Required JSON structure:

For dangerous:
{{
  "decision": {{
    "category": "dangerous",
    "hostname": "{hostname}",
    "risk_level": "High",
    "impact_analysis": "Explanation",
    "confidence_score": 0.0
  }}
}}

For standard:
{{
  "decision": {{
    "category": "standard",
    "hostname": "{hostname}",
    "change_summary": "Explanation",
    "affected_interface": null,
    "confidence_score": 0.0
  }}
}}

For context_dependent:
{{
  "decision": {{
    "category": "context_dependent",
    "hostname": "{hostname}",
    "context_summary": "Explanation",
    "conditions_to_check": ["condition"],
    "potential_impact": "Possible impact",
    "confidence_score": 0.0
  }}
}}

PROPOSED CHANGE:
{proposed_change}

AVAILABLE EVIDENCE:
{json.dumps(evidence, indent=2)}
"""

    client = OllamaClient()
    response = client.ask(prompt, ConfigAnalysisResult.model_json_schema())
    print("\nRAW QWEN RESPONSE:\n", repr(response))
    start = response.find("{")
    end = response.rfind("}")

    if start == -1 or end == -1:
        raise ValueError("Qwen3 did not return a JSON object.")

    response_json = json.loads(response[start:end + 1])

    analysis = ConfigAnalysisResult.model_validate(response_json)

    if analysis.decision.hostname != hostname:
        raise ValueError(
            f"Hostname mismatch: expected {hostname}, "
            f"received {analysis.decision.hostname}"
        )
    outcome = validate_analysis(analysis, proposed_change=proposed_change, routing_context=evidence.get("routing_operational_data"),)

    print("\n========== AI CONFIGURATION ASSESSMENT ==========")
    print(analysis.model_dump_json(indent=4))

    print("\n========== VALIDATION OUTCOME ==========")
    print(outcome.model_dump_json(indent=4))

    print("\nNo configuration was deployed.")
    return analysis, outcome


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SD-WAN AI configuration risk assessment")
    parser.add_argument("--hostname")
    parser.add_argument("--current-config")
    parser.add_argument("--proposed-change")
    parser.add_argument(
        "--expect-action",
        choices=["ready_for_approval", "human_review", "blocked"]
    )

    args = parser.parse_args()

    cli_values = [args.hostname, args.current_config, args.proposed_change]

    if any(cli_values) and not all(cli_values):
        parser.error("Provide --hostname, --current-config and --proposed-change together.")

    if all(cli_values):
        _, outcome = analyze_change(
            args.proposed_change,
            args.hostname,
            args.current_config
        )

        if args.expect_action:
            if outcome.action != args.expect_action:
                raise SystemExit(
                    f"TEST FAILED: expected {args.expect_action}, got {outcome.action}"
                )

            print(f"\nTEST PASSED: expected action is {args.expect_action}.")
        else:
            print("\nAssessment completed. No expected action was provided; result was not asserted.")
    else:
        hostname = input("Target device hostname: ").strip()
        current_config = input("Paste the relevant current configuration: ").strip()
        proposed_change = input("Describe the proposed change: ").strip()

        analyze_change(proposed_change, hostname, current_config)
