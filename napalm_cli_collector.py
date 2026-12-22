import os
import ipaddress
import re
from datetime import datetime, timezone

from dotenv import load_dotenv


DEFAULT_COMMANDS = (
    "show version",
    "show inventory",
    "show ip interface brief",
)

ALLOWED_COMMANDS = DEFAULT_COMMANDS


def build_eigrp_neighbors_command(vpn_id):
    """Build a read-only EIGRP neighbor command for a service VPN."""

    if isinstance(vpn_id, bool):
        raise ValueError("Invalid EIGRP VPN ID.")

    vpn_id = str(vpn_id).strip()

    if not vpn_id.isdigit():
        raise ValueError(f"Invalid EIGRP VPN ID: {vpn_id!r}")

    vpn_number = int(vpn_id)

    if not 1 <= vpn_number <= 511:
        raise ValueError(
            f"EIGRP neighbor collection requires a service VPN (1-511); "
            f"received {vpn_id}."
        )

    return f"show ip eigrp vrf {vpn_number} neighbors"


def is_allowed_command(command):
    """Accept standard read-only commands or valid EIGRP neighbor commands."""

    if command in DEFAULT_COMMANDS:
        return True

    try:
        return build_eigrp_neighbors_command(
            command.split()[4]
        ) == command and command.split()[0:4] == [
            "show", "ip", "eigrp", "vrf"
        ] and command.split()[5:] == ["neighbors"]
    except (ValueError, IndexError):
        return False


def normalize_interface_name(name):
    """Normalize common IOS XE GigabitEthernet interface abbreviations."""

    if not isinstance(name, str) or not name.strip():
        raise ValueError("A valid interface name is required.")

    normalized = name.strip().casefold()

    if normalized.startswith("gigabitethernet"):
        return "gi" + normalized[len("gigabitethernet"):]

    if normalized.startswith("gi"):
        return normalized

    return normalized


def parse_eigrp_neighbors(output):
    """Parse IOS XE EIGRP neighbor rows, with or without a handle column."""

    if not isinstance(output, str) or not output.strip():
        raise ValueError("EIGRP neighbor output must be a non-empty string.")

    lines = output.splitlines()

    header_index = None
    for index, line in enumerate(lines):
        columns = line.split()
        if "Address" in columns and "Interface" in columns:
            header_index = index
            break

    if header_index is None:
        raise ValueError(
            "Could not identify the Address and Interface columns "
            "in the EIGRP neighbor output."
        )

    neighbors = []

    for line in lines[header_index + 1:]:
        columns = line.split()

        handle = None

        # IOS XE format with handle:
        # H Address Interface Hold Uptime ...
        if len(columns) >= 5 and columns[0].isdigit():
            address_index = 1
            handle = columns[0]

        # Simplified format without handle:
        # Address Interface Hold Uptime ...
        elif len(columns) >= 4:
            address_index = 0

        else:
            continue

        try:
            ipaddress.ip_address(columns[address_index])
        except ValueError:
            continue

        interface_index = address_index + 1
        hold_index = address_index + 2
        uptime_index = address_index + 3

        neighbor = {
            "address": columns[address_index],
            "interface": columns[interface_index],
            "hold_seconds": columns[hold_index],
            "uptime": columns[uptime_index],
        }

        if handle is not None:
            neighbor["handle"] = handle

        neighbors.append(neighbor)

    return neighbors


def correlate_eigrp_neighbors(output, target_interface):
    """Correlate VPN-wide EIGRP neighbors with one exact target interface."""

    neighbors = parse_eigrp_neighbors(output)
    target_normalized = normalize_interface_name(target_interface)

    matched = [
        neighbor
        for neighbor in neighbors
        if normalize_interface_name(neighbor["interface"])
        == target_normalized
    ]

    if matched:
        status = "matched"
    elif neighbors:
        status = "no_match"
    else:
        status = "no_neighbors"

    return {
        "target_interface": target_interface,
        "correlation_status": status,
        "target_interface_has_neighbor": bool(matched),
        "neighbors": neighbors,
        "matched_neighbors": matched,
        "neighbor_count": len(neighbors),
        "matched_neighbor_count": len(matched),
    }


def collect_cli_evidence(
    hostname: str,
    ssh_host: str,
    commands=DEFAULT_COMMANDS,
) -> dict:
    """
    Collect explicitly approved read-only CLI evidence
    from a Cisco IOS-XE device.
    """

    # Validate connection inputs.
    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError("A valid hostname is required.")

    if not isinstance(ssh_host, str) or not ssh_host.strip():
        raise ValueError("A valid SSH management host is required.")

    # Validate command input.
    if not isinstance(commands, (list, tuple)) or not commands:
        raise ValueError("Commands must be a non-empty list or tuple.")

    if any(not isinstance(cmd, str) or not cmd.strip() for cmd in commands):
        raise ValueError("Every command must be a non-empty string.")

    commands = tuple(commands)

    # Enforce the read-only command allowlist.
    unauthorized = [
        command for command in commands
        if not is_allowed_command(command)
    ]

    if unauthorized:
        raise ValueError(
            f"Unauthorized CLI command(s): {unauthorized}"
        )

    # Load credentials only after validation.
    load_dotenv()

    username = os.getenv("C8000V_SSH_USERNAME")
    password = os.getenv("C8000V_SSH_PASSWORD")

    if not username or not password:
        raise ValueError(
            "Missing C8000V_SSH_USERNAME or C8000V_SSH_PASSWORD in .env"
        )

    from napalm import get_network_driver

    driver = get_network_driver("ios")

    device = driver(
        hostname=ssh_host,
        username=username,
        password=password,
        timeout=30,
        optional_args={
            "transport": "ssh",
            "auto_file_prompt": False,
            "force_no_enable": True,
        },
    )

    opened = False

    try:
        device.open()
        opened = True

        results = device.cli(list(commands))

        if not isinstance(results, dict):
            raise RuntimeError(
                "NAPALM returned an invalid CLI result: expected a dictionary."
            )

        invalid_results = [
            command
            for command in commands
            if not isinstance(results.get(command), str)
            or not results[command].strip()
        ]

        if invalid_results:
            raise RuntimeError(
                f"Missing or empty CLI output for command(s): {invalid_results}"
            )

        return {
            "source": "napalm",
            "hostname": hostname,
            "management_host": ssh_host,
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "status": "success",
            "commands": {
                command: results.get(command, "")
                for command in commands
            },
        }

    finally:
        if opened:
            device.close()
