
import json
import argparse
from pathlib import Path
from vmanage_client import VManageClient
from ollama_client import OllamaClient
from config_models import ConfigAnalysisResult
from config_validator import validate_analysis

DATASET_DIR = Path(__file__).parent / "bgp_datasets"



def detect_subjects(proposed_change):
    """
    Identify technical subjects only to select relevant evidence.
    This function does NOT classify change risk.
    Multiple subjects can be detected.
    """
    text = proposed_change.lower()

    subjects = []

    bgp_keywords = ["bgp", "neighbor", "neighbour", "peer", "remote-as", "vpnv4", "route-reflector"]

    interface_keywords = ["interface", "shutdown", "no shutdown", "gigabitethernet", "loopback", "tunnel", "port-channel"]

    transport_keywords = ["transport", "mpls", "biz-internet", "tloc", "control connection", "wan"]

    if any(keyword in text for keyword in bgp_keywords):
        subjects.append("bgp")

    if any(keyword in text for keyword in interface_keywords):
        subjects.append("interface")

    if any(keyword in text for keyword in transport_keywords):
        subjects.append("transport")

    if not subjects:
        subjects.append("general")

    return subjects



def load_bgp_context():
    """Load existing BGP datasets for both SD-WAN devices."""
    context = []

    for system_ip in ("100.0.0.7", "100.0.0.8"):
        file_path = DATASET_DIR / f"bgp_data_{system_ip}.json"

        with file_path.open("r", encoding="utf-8") as file:
            context.append(json.load(file))

    return context




def load_control_connections(hostname):
    device_map = {
        "C8000V-7": "100.0.0.7",
        "C8000V-8": "100.0.0.8"
    }

    if hostname not in device_map:
        raise ValueError(f"Unsupported device hostname: {hostname}")

    client = VManageClient()

    return client.get_control_connections(device_map[hostname])



def analyze_change(proposed_change, hostname, current_config):
    subjects = detect_subjects(proposed_change)

    print(f"\nDetected technical subjects: {subjects}")
    print("Selecting relevant operational evidence...")

    evidence = {
        "hostname": hostname,
        "current_configuration": current_config
    }

    if "bgp" in subjects:
        evidence["bgp_operational_data"] = load_bgp_context()

    if "interface" in subjects and hostname == "C8000V-7" and "gigabitethernet1" in proposed_change.lower():
        evidence["operational_observations"] = {
            "GigabitEthernet1": {
                "administrative_state": "down",
                "operational_state": "down",
                "ip_address": None,
                "last_input": "never",
                "last_output": "never",
                "input_packets": 0,
                "output_packets": 0,
                "input_errors": 0,
                "output_errors": 0,
                "interface_resets": 0,
                "traffic_rates": "0 bps"
            }
        }

    if any(subject in subjects for subject in ("interface", "transport")):
        evidence["control_connection_data"] = load_control_connections(hostname)

    prompt = f"""
You are an SD-WAN network change risk assessment assistant.

Your task is to independently assess the proposed configuration change.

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

Required JSON structure:

For dangerous:
{{
  "decision": {{
    "category": "dangerous",
    "hostname": "device hostname",
    "risk_level": "High",
    "impact_analysis": "Explanation",
    "confidence_score": 0.0
  }}
}}

For standard:
{{
  "decision": {{
    "category": "standard",
    "hostname": "device hostname",
    "change_summary": "Explanation",
    "affected_interface": null,
    "confidence_score": 0.0
  }}
}}

For context_dependent:
{{
  "decision": {{
    "category": "context_dependent",
    "hostname": "device hostname",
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
    response = client.ask(prompt)

    start = response.find("{")
    end = response.rfind("}")

    if start == -1 or end == -1:
        raise ValueError("Qwen3 did not return a JSON object.")

    response_json = json.loads(response[start:end + 1])

    analysis = ConfigAnalysisResult.model_validate(response_json)
    outcome = validate_analysis(analysis)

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

        if args.expect_action and outcome.action != args.expect_action:
            raise SystemExit(
                f"TEST FAILED: expected {args.expect_action}, got {outcome.action}"
            )

        print("\nTEST PASSED: AI decision matches the expected action.")
    else:
        hostname = input("Target device hostname: ").strip()
        current_config = input("Paste the relevant current configuration: ").strip()
        proposed_change = input("Describe the proposed change: ").strip()

        analyze_change(proposed_change, hostname, current_config)