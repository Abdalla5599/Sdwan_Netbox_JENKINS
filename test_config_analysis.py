import json
import argparse
import re
import os
from pathlib import Path

from dotenv import load_dotenv
from vmanage_client import VManageClient
from ollama_client import OllamaClient
from config_models import ConfigAnalysisResult
from config_validator import validate_analysis
from napalm_cli_collector import (
    build_eigrp_neighbors_command,
    collect_cli_evidence,
    correlate_eigrp_neighbors,
    normalize_interface_name,
)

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

    interface_modification_keywords = ["shutdown", "shut down", "no shutdown", "remove eigrp from", "change mtu",
                                       "change the mtu", "set mtu", "set the mtu", "change ip address", "change ip",
                                       "remove ip address", "configure ip address", "modify interface",
                                       "delete interface", "remove interface", "disable interface", "enable interface",
                                       "modify tunnel", "change tunnel", "delete tunnel", "remove tunnel",
                                       "modify loopback", "change loopback", "delete loopback", "remove loopback"]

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


def load_interface_context(hostname, interfaces, proposed_change):
    """Return operational data for only the interface targeted by the proposal."""

    if not isinstance(interfaces, list) or not interfaces:
        raise ValueError(f"No interface operational data returned for {hostname}")

    proposed_text = proposed_change.lower()
    matches = []

    for interface in interfaces:
        name = interface.get("ifname")

        if not name:
            continue

        candidates = [name]

        # Also recognise the common Gi abbreviation for GigabitEthernet.
        if name.lower().startswith("gigabitethernet"):
            candidates.append("Gi" + name[len("GigabitEthernet"):])

        if any(re.search(rf"(?<![a-z0-9]){re.escape(candidate.lower())}(?![a-z0-9])", proposed_text) for candidate in candidates):
            matches.append(interface)

    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly one target interface in the proposal for {hostname}; "
            f"found {len(matches)}."
        )

    relevant_fields = [
        "ifname", "vpn-id", "ip-address", "ipv4-subnet-mask", "mtu",
        "if-admin-status", "if-oper-status", "rx-kbps", "tx-kbps",
        "rx-packets", "tx-packets", "rx-errors", "tx-errors",
        "rx-drops", "tx-drops", "num-flaps", "lastupdated"
    ]

    interface = matches[0]
    return {
        key: interface.get(key)
        for key in relevant_fields
        if key in interface
    }


def normalized_interface_key(name):
    if not isinstance(name, str) or not name.strip():
        return None
    return normalize_interface_name(name)


def load_routing_context(
    hostname, client, include_ospf=False, include_eigrp=False,
    interfaces=None, system_ip=None
):
    """Collect routing evidence and correlate it with SD-WAN VPN interfaces."""

    if system_ip is None:
        system_ip = get_device_system_ip(hostname, client)

    if interfaces is None:
        interface_result = client.get_device_interfaces(system_ip)
        interfaces = (
            interface_result.get("data", [])
            if isinstance(interface_result, dict)
            else interface_result
        )

    if not isinstance(interfaces, list) or not interfaces:
        raise ValueError(
            f"No interface data available to map routing evidence for {hostname}"
        )

    # Map interface names to VPN IDs. Do not guess if a name is ambiguous.
    interface_vpns = {}

    for interface in interfaces:
        name = interface.get("ifname")
        vpn_id = interface.get("vpn-id")

        key = normalized_interface_key(name)

        if key is None:
            continue

        if key in interface_vpns and interface_vpns[key] != vpn_id:
            interface_vpns[key] = None
        else:
            interface_vpns[key] = vpn_id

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
            vpn_id = interface_vpns.get(
                normalized_interface_key(routing_interface)
            )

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
        # Collect EIGRP topology evidence.
        eigrp_response = client.get_eigrp_topology(system_ip)
        eigrp_records = (
            eigrp_response.get("data", [])
            if isinstance(eigrp_response, dict)
            else eigrp_response
        )

        if not isinstance(eigrp_records, list):
            raise ValueError("Invalid EIGRP topology response.")

        service_eigrp = []
        other_eigrp = []

        for record in eigrp_records:
            routing_interface = record.get("originating-interface")
            vpn_id = interface_vpns.get(
                normalized_interface_key(routing_interface)
            )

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

        # Collect EIGRP interface timer evidence.
        eigrp_interface_response = client.get_eigrp_interfaces(system_ip)
        eigrp_interface_records = (
            eigrp_interface_response.get("data", [])
            if isinstance(eigrp_interface_response, dict)
            else eigrp_interface_response
        )

        if not isinstance(eigrp_interface_records, list):
            raise ValueError("Invalid EIGRP interface response.")

        service_eigrp_interfaces = []
        other_eigrp_interfaces = []

        for record in eigrp_interface_records:
            routing_interface = record.get("name")
            vpn_id = interface_vpns.get(
                normalized_interface_key(routing_interface)
            )

            enriched_record = {
                **record,
                "routing-interface": routing_interface,
                "vpn-id": vpn_id,
                "vpn-role": classify_vpn(vpn_id)
            }

            if enriched_record["vpn-role"] == "service":
                service_eigrp_interfaces.append(enriched_record)
            else:
                other_eigrp_interfaces.append(enriched_record)

        result["eigrp"] = {
            "service_eigrp": service_eigrp,
            "other_or_unclassified_eigrp": other_eigrp,
            "service_eigrp_interfaces": service_eigrp_interfaces,
            "other_or_unclassified_eigrp_interfaces": other_eigrp_interfaces
        }


    return result

def resolve_ssh_management_host(hostname):
    """Resolve the device SSH management address from its hostname."""

    match = re.fullmatch(
        r"C8000V-{1,2}(\d+)",
        hostname.strip(),
        re.IGNORECASE,
    )

    if not match:
        raise ValueError(
            f"Unsupported C8000V hostname for SSH lookup: {hostname!r}"
        )

    env_name = f"C8000V_{match.group(1)}_SSH_HOST"

    load_dotenv()
    ssh_host = os.getenv(env_name)

    if not ssh_host or not ssh_host.strip():
        raise ValueError(
            f"Missing {env_name} in .env; "
            "cannot collect required EIGRP CLI evidence."
        )

    return ssh_host.strip()



def filter_eigrp_evidence_by_interface(eigrp_evidence, target_interface):
    """Keep EIGRP evidence associated with the target interface."""

    target_key = normalized_interface_key(target_interface)

    for key in (
        "service_eigrp",
        "other_or_unclassified_eigrp",
        "service_eigrp_interfaces",
        "other_or_unclassified_eigrp_interfaces",
    ):
        eigrp_evidence[key] = [
            record
            for record in eigrp_evidence[key]
            if normalized_interface_key(
                record.get("routing-interface")
            ) == target_key
        ]

    return eigrp_evidence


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

    interface_context_required = (
        "interface" in subjects and requires_interface_context(proposed_change)
    )

    interface_records = None
    interface_system_ip = None

    if interface_context_required:
        interface_system_ip = get_device_system_ip(hostname, operational_client)
        interface_result = operational_client.get_device_interfaces(interface_system_ip)
        interface_records = (
            interface_result.get("data", [])
            if isinstance(interface_result, dict)
            else interface_result
        )

        if not isinstance(interface_records, list) or not interface_records:
            raise ValueError(
                f"No interface operational data returned for {hostname}"
            )

    if interface_context_required:
        evidence["interface_operational_data"] = load_interface_context(
            hostname, interface_records, proposed_change
        )

    if "ospf" in subjects or "eigrp" in subjects or interface_context_required:
        evidence["routing_operational_data"] = load_routing_context(
            hostname,
            operational_client,
            include_ospf="ospf" in subjects or interface_context_required,
            include_eigrp="eigrp" in subjects,
            interfaces=interface_records,
            system_ip=interface_system_ip
        )

    # Keep only EIGRP evidence belonging to the exact target interface.
    if "eigrp" in subjects and interface_context_required:
        target_interface = evidence["interface_operational_data"]["ifname"]

        eigrp_evidence = evidence["routing_operational_data"]["eigrp"]

        filter_eigrp_evidence_by_interface(
            eigrp_evidence,
            target_interface,
        )

    # Collect live EIGRP neighbors through NAPALM for a targeted
    # EIGRP interface change. Keep this evidence separate from vManage.
    if "eigrp" in subjects and interface_context_required:
        interface_data = evidence["interface_operational_data"]
        target_interface = interface_data["ifname"]
        vpn_id = interface_data.get("vpn-id")

        command = build_eigrp_neighbors_command(vpn_id)
        ssh_host = resolve_ssh_management_host(hostname)

        cli_result = collect_cli_evidence(
            hostname,
            ssh_host,
            commands=[command],
        )

        raw_neighbor_output = cli_result["commands"][command]

        neighbor_correlation = correlate_eigrp_neighbors(
            raw_neighbor_output,
            target_interface,
        )

        evidence["eigrp_cli_operational_data"] = {
            **cli_result,
            "target_interface": target_interface,
            "target_vpn_id": str(vpn_id),
            "neighbor_correlation": neighbor_correlation,
            "scope_note": (
                "The neighbor command is scoped to the target VPN. "
                "Python parsed the neighbor table and correlated each "
                "neighbor with the target interface using the explicit "
                "CLI Interface column. The raw CLI output is retained."
            ),
        }

    if "transport" in subjects:
        evidence["control_connection_data"] = load_control_connections(
            hostname, operational_client
        )

    prompt = f"""
You are an SD-WAN network change risk assessment assistant.

Your task is to independently assess the proposed configuration change.

Target Device Hostname: {hostname}
Detected technical subjects: {subjects}

CLASSIFICATION RULES

Classify the proposed operation into exactly one category:

1. dangerous
   The operation directly removes or disables an established critical
   routing relationship or critical configuration element.
   Examples: removing an Established BGP peer or confirmed critical
   routing/transport configuration.

2. standard
   The operation itself is a defined, routine configuration change.
   This classification describes the operation, NOT its safety or approval.
   A confirmed operational dependency does not automatically make it
   dangerous or context_dependent. Explain the dependency and potential
   impact in change_summary.

3. context_dependent
   The actual operation or its impact cannot be reliably determined from
   the proposed change and available evidence.
   Use this when the target, command, parameter, value, or relevant
   dependency is unclear. Never infer the intended change from current
   configuration alone.

GENERAL SAFETY RULES

- Assess the actual proposed operation and supplied live evidence.
- Distinguish direct destructive changes from routine changes with
  operational dependencies.
- Do not invent configuration, dependencies, or operational facts.
- Missing redundancy information does not make a confirmed destructive
  operation context_dependent.
- Missing or insufficient evidence about a dependency requires
  context_dependent when its impact cannot be established.
- Explain confirmed dependencies and potential service impact.
- Assess all configuration changes using available evidence, including
  changes outside BGP, OSPF, EIGRP, interfaces, and transport.
- Python independently performs deterministic safety validation.
- Never propose or execute configuration commands.
- Return only valid JSON matching the required Pydantic structure.

BGP

- If the evidence confirms a BGP neighbor is Established, removing or
  disabling that neighbor is dangerous.

INTERFACES AND SD-WAN TRANSPORT

- Identify the exact target interface and assess its supplied operational
  state, addressing, traffic, errors, drops, routing dependencies,
  transport role, and control connections where available.
- Distinguish administrative state from operational state.
- Active traffic or addressing must not be interpreted as evidence that
  an interface is unused.
- A lower-layer-down interface is not automatically safe to modify.
- Tunnel3, Tunnel6, and Loopback65528 are protected from modification.
- Tunnel1 and Tunnel2 are important SD-WAN transport interfaces.
  Shutting down, deleting, or disabling either must never be standard.
  If operationally up or carrying traffic, use context_dependent unless
  evidence confirms a critical impact, in which case use dangerous.
- Consider tunnel source interfaces, transport VPN, traffic, drops,
  and available control connections. Do not infer direct controller
  dependencies from transport colors alone.

OSPF

- VPN 0 is transport; positive service VPN IDs are service contexts.
  Assess transport and service OSPF independently.
- Use the supplied routing-interface and vpn-id correlation.
  Never interpret an OSPF instance-id as a VPN ID.
- A neighbor is relevant to an interface change only when its
  routing-interface exactly matches the target interface.
- A matching OSPF record whose state identifies FULL confirms an
  active adjacency. Match the exact target interface.
- Explain its VPN role and potential impact.
- If an interface shutdown affects a confirmed FULL adjacency, classify
  the operation as standard and describe the dependency. Python must
  independently apply its OSPF safeguard and return human_review.
- An interface shutdown is not automatically an explicit OSPF
  configuration removal.
- Classify explicit OSPF removal as dangerous only when evidence confirms
  that the specific configuration directly removes an established
  critical relationship. Otherwise, use context_dependent when that
  relationship cannot be established.
- Never report an OSPF neighbor as affected when its interface differs
  from the target.

EIGRP

- Use originating-interface, VPN ID, and topology records to assess
  affected service routing contexts.
- NAPALM neighbor output, when supplied, shows the neighbors returned
  for the specified service VPN at collection time.
- Use the Python-generated neighbor_correlation result as the
  deterministic interface match. Do not independently infer a match.
- A correlation_status of matched means the CLI explicitly identified
  one or more neighbors on the target interface.
- A correlation_status of no_match means neighbors exist in the VPN,
  but none were identified on the target interface.
- A correlation_status of no_neighbors means the neighbor table
  contained no neighbor rows. It does not prove EIGRP is unconfigured.
- Do not treat a neighbor on another interface in the same VPN as an
  adjacency on the target interface.
- Do not infer that no EIGRP configuration exists merely because the
  neighbor command returns no neighbors.
- Topology record counts are not neighbor counts.
- Metrics alone do not establish a routing problem.
- Topology records identify routes associated with an originating
  interface. They do not independently prove an established adjacency,
  route withdrawal, or service outage.
- When the proposed operation is to remove EIGRP from a clearly
  identified interface, treat it as a defined configuration operation.
- If the available evidence consists of EIGRP topology records and
  interface timer data, classify the operation as standard unless
  additional evidence confirms direct destruction of an established
  critical routing relationship.
- For this standard classification, explain the confirmed service VPN
  routes associated with the target interface and describe route or
  service disruption as potential impact, not a confirmed outcome.
- Do not classify the operation as dangerous solely because topology
  records list service routes on the target interface.
- Do not invent route withdrawal, adjacency loss, or outage.
- Python independently requires human review for every EIGRP-related
  standard change. This classification does not mean the change is
  approved or safe to execute.
- Use dangerous only when evidence confirms that the specific operation
  directly removes or disables an established critical routing
  relationship.
- If the target interface or actual operation cannot be determined,
  use context_dependent.
- Do not assume EIGRP is configured on a device because it is configured
  on another device.
- EIGRP interface evidence may include the configured hello-interval
  and hold-timer, correlated with the interface and VPN role.
- Compare proposed timer values with the current values only when
  the target interface matches.
- The local hello-interval controls how frequently this router sends
  hello packets. The local hold-timer advertises how long its peers
  should wait for this router.
- Increasing the hello interval while keeping the local hold timer
  unchanged reduces the frequency of hello packets sent to peers.
  Explain the potential neighbor-stability impact, considering the
  peer's hold timer where known. Do not claim adjacency failure or
  service outage from timer values alone.
- Timer configuration does not prove the current adjacency state.


OUTPUT

- confidence_score must be between 0.0 and 1.0.
- Use only evidence supplied in the request.
- Do not let the detected technical subjects determine the risk category.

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

    print("\n========== OPERATIONAL EVIDENCE SENT TO QWEN3 ==========")
    print(json.dumps(evidence, indent=2))

    client = OllamaClient()
    response = client.ask(prompt, ConfigAnalysisResult.model_json_schema())
    print("\nRAW QWEN RESPONSE:\n", repr(response))
    start = response.find("{")
    end = response.rfind("}")

    if start == -1 or end == -1:
        raise ValueError("Qwen3 did not return a JSON object.")

    response_json = json.loads(response[start:end + 1])

    if not isinstance(response_json, dict):
        raise ValueError("Qwen3 returned an invalid JSON object.")

    if not isinstance(response_json.get("decision"), dict):
        raise ValueError("Qwen3 returned an invalid decision structure.")

    # Device identity is authoritative in the application.
    # Do not rely on the AI model to identify the target device.
    response_json["decision"]["hostname"] = hostname

    analysis = ConfigAnalysisResult.model_validate(response_json)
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
