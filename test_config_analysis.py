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

    prompt = f'''You assess Cisco SD-WAN configuration changes using only supplied evidence.

DEVICE: {hostname}
DETECTED SUBJECTS: {subjects}

CLASSIFICATION
- dangerous: BGP configuration modification, or confirmed removal of
  an established critical routing relationship.
- standard: The operation is clear and identifiable; this does not
  mean safe, approved, or ready for execution.
- context_dependent: The target or essential facts cannot be established.

OSPF
- VPN 0 is transport; positive VPN IDs are service VPNs.
- Match neighbors using routing-interface and vpn-id, never instance-id.
- A FULL neighbor on the exact target interface confirms an active adjacency.
- Interface shutdown with that neighbor is standard; explain the dependency.
- Hello and Dead intervals generally must match on a link. A mismatch
  can prevent adjacency formation. Compare both ends when evidence exists.
- Explicit OSPF removal is dangerous only when evidence confirms removal
  of an established critical relationship.

BGP
- Any BGP configuration change, including timer changes, is dangerous
  under this assessment policy, regardless of neighbor state.
- Unrelated changes are not BGP changes merely because BGP is running.
- The negotiated Hold Time is the lower of the two advertised values;
  if either peer advertises zero, the negotiated Hold Time is zero.
- Keepalive behavior follows the negotiated Hold Time.
- Different configured values do not automatically prevent session setup.
- A very short negotiated Hold Time reduces tolerance to delays and
  packet loss and can increase session drops or flapping.
- After timer changes, operational values may require a session reset,
  depending on platform behavior. Check operational neighbor details.
- Never assume configured values are already active negotiated values.

EIGRP
- EIGRP classification override: removing EIGRP from a clearly
  identified interface is always standard, even when active neighbors
  and routes exist on that interface.
- Do not classify this operation as dangerous because of neighbors,
  topology entries, successor counts or route metrics.
- Explain the confirmed routing dependencies and describe disruption
  as a potential consequence, not an existing failure.
- Python independently applies human_review to this EIGRP change.
- Use Python neighbor_correlation as authoritative for target-interface
  peers. Neighbors elsewhere in the VPN are not target-interface peers.
- Topology identifies routes and originating interfaces; it does not
  prove adjacency failure or route withdrawal.
- Do not estimate or invent topology-entry, successor or neighbor counts.
  Report counts only when directly verified from the supplied records.
- Do not compare route metrics or describe them as consistent or abnormal
  unless the supplied values support that exact comparison.
- Do not claim EIGRP is stable, healthy or operating normally from
  topology records, neighbor presence or interface counters alone.
- Separate observed facts from possible consequences of the proposed change.
- Neighbor counts and metrics alone do not establish dangerous risk.
- Hello and Hold timers need not match between peers. The local Hello
  controls how often this router sends Hellos; its Hold Time tells peers
  how long to wait for this router.
- For timer changes, compare values on the target interface and consider
  peer Hold Time where available. Explain possible stability effects
  without predicting failure from timer values alone.

INTERFACES AND TRANSPORT
- Identify the exact target. Distinguish administrative from operational
  state; consider traffic, addressing, errors, drops and control connections.
- Tunnel3, Tunnel6 and Loopback65528 are protected: never standard.
- Tunnel1 and Tunnel2 shutdown, deletion or disabling are never standard.
- Do not infer controller dependencies from transport colors alone.

EVIDENCE
- Separate confirmed facts from possible consequences.
- Never invent dependencies, outages, failures, loops, congestion,
  configuration or routing behavior.
- Missing redundancy alone does not establish dangerous risk.
- If essential evidence is missing, use context_dependent.
- Do not propose or execute configuration commands.

OUTPUT SUMMARY
- For standard changes, change_summary must describe the requested
  operation and its target using the proposed change.
- Never return "no change" when a proposed change is provided.
- Describe it as a proposal, not as an operation already executed.

- Return the supplied hostname and confidence between 0.0 and 1.0.
- Return only JSON matching the supplied schema.

PROPOSED CHANGE:
{proposed_change}

AVAILABLE EVIDENCE:
{json.dumps(evidence, indent=2)}
'''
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
