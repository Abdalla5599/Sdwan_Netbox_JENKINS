"""
Validation rules for AI-generated SD-WAN configuration assessments.

This module evaluates the AI classification and determines whether
the proposal can proceed to approval, needs human review, or must be blocked.
"""

import os
import re
from typing import Literal
from pydantic import BaseModel, Field
from config_models import (ConfigAnalysisResult, DangerousConfig, StandardChange, ContextDependentConfig,)

DEFAULT_CONFIDENCE_THRESHOLD = 0.95

class ValidationOutcome(BaseModel):
    """Summary of the validation decision."""

    action: Literal["ready_for_approval", "human_review", "blocked"]
    hostname: str
    category: str
    confidence_score: float
    threshold: float
    reason: str


def get_confidence_threshold() -> float:
    """Read the confidence limit from the environment, using 0.95 by default."""

    value = os.getenv("AI_CONFIDENCE_THRESHOLD", str(DEFAULT_CONFIDENCE_THRESHOLD),)

    try:
        threshold = float(value)
    except ValueError as exc:
        raise ValueError(
            "AI_CONFIDENCE_THRESHOLD must be a number between 0 and 1."
        ) from exc

    if not 0.0 <= threshold <= 1.0:
        raise ValueError(
            "AI_CONFIDENCE_THRESHOLD must be between 0 and 1."
        )

    return threshold



def targets_protected_transport(proposed_change: str) -> bool:
    """Detect destructive operations targeting Tunnel1 or Tunnel2."""

    target = r"\btunnel\s*[12]\b"
    operation = r"\b(?:shutdown|shut\s+down|disable|delete|remove)\b"

    clauses = re.split(r"[;\n]+", proposed_change.lower())

    for clause in clauses:
        clause = re.sub(r"\bno\s+shutdown\b", "", clause)

        if (
            re.search(operation + r".*" + target, clause)
            or re.search(target + r".*" + operation, clause)
        ):
            return True

    return False


def targets_other_protected_interface(proposed_change: str) -> bool:
    """Detect modification attempts targeting Tunnel3, Tunnel6 or Loopback65528."""

    target = r"\b(?:tunnel\s*[36]|loopback\s*65528)\b"
    operation = r"\b(?:shutdown|shut\s+down|disable|delete|remove|modify|change|configure|reset|clear)\b"

    clauses = re.split(r"[;\n]+", proposed_change.lower())

    return any(
        re.search(operation + r".*" + target, clause)
        or re.search(target + r".*" + operation, clause)
        for clause in clauses
    )


def targets_active_ospf_neighbor(proposed_change: str, routing_context: dict | None,) -> bool:
    """Detect destructive changes affecting a confirmed FULL OSPF neighbor."""

    if not isinstance(routing_context, dict):
        return False

    ospf_data = routing_context.get("ospf")
    if not isinstance(ospf_data, dict):
        return False

    neighbor_groups = ("transport_ospf", "service_ospf", "other_or_unclassified_ospf",)

    full_neighbors = [
        record
        for group in neighbor_groups
        for record in ospf_data.get(group, [])
        if isinstance(record, dict)
        and str(record.get("state", "")).lower().endswith("full")
    ]

    if not full_neighbors:
        return False

    destructive_operation = re.search(r"\b(?:remove|delete|disable|shutdown|shut\s+down|clear|reset|disrupt)\b", proposed_change, re.IGNORECASE,)

    if not destructive_operation:
        return False

    # Explicit OSPF destructive changes require review if any FULL neighbor exists.
    if re.search(r"\bospf\b", proposed_change, re.IGNORECASE):
        return True

    # Otherwise, identify the interface targeted by the proposal.
    interface_match = re.search(r"\b(?:gigabitethernet|gi)\s*[\d/]+", proposed_change, re.IGNORECASE,)

    if not interface_match:
        return False

    target_interface = interface_match.group(0).lower()
    target_interface = re.sub(r"\s+", "", target_interface)

    if target_interface.startswith("gi") and not target_interface.startswith("gigabitethernet"):
        target_interface = "gigabitethernet" + target_interface[2:]

    for neighbor in full_neighbors:
        neighbor_interface = str(neighbor.get("routing-interface", "")).lower()
        neighbor_interface = re.sub(r"\s+", "", neighbor_interface)

        if neighbor_interface == target_interface:
            return True

    return False




def targets_interface_shutdown_with_active_ospf_neighbor(proposed_change: str, routing_context: dict | None,) -> bool:
    """Detect interface shutdowns affecting a FULL OSPF neighbor on that interface."""

    if not isinstance(routing_context, dict):
        return False

    # Explicit OSPF configuration changes must retain the DangerousConfig policy.
    if re.search(r"\bospf\b", proposed_change, re.IGNORECASE):
        return False

    # This exception applies only to interface shutdown/disable operations.
    if not re.search(
        r"\b(?:shutdown|shut\s+down|disable)\b",
        proposed_change,
        re.IGNORECASE,
    ):
        return False

    interface_match = re.search(
        r"\b(?:gigabitethernet|gi)\s*[\d/]+",
        proposed_change,
        re.IGNORECASE,
    )

    if not interface_match:
        return False

    target_interface = re.sub(r"\s+", "", interface_match.group(0)).lower()

    if target_interface.startswith("gi") and not target_interface.startswith("gigabitethernet"):
        target_interface = "gigabitethernet" + target_interface[2:]

    ospf_data = routing_context.get("ospf")
    if not isinstance(ospf_data, dict):
        return False

    neighbor_groups = (
        "transport_ospf",
        "service_ospf",
        "other_or_unclassified_ospf",
    )

    for group in neighbor_groups:
        for neighbor in ospf_data.get(group, []):
            if not isinstance(neighbor, dict):
                continue

            state = str(neighbor.get("state", "")).lower()
            neighbor_interface = re.sub(
                r"\s+",
                "",
                str(neighbor.get("routing-interface", "")).lower(),
            )

            if (
                state.endswith("full")
                and neighbor_interface == target_interface
            ):
                return True

    return False


def requires_eigrp_human_review(proposed_change: str) -> bool:
    """Require human review for all EIGRP-related standard changes."""

    return bool(
        re.search(r"\beigrp\b", proposed_change, re.IGNORECASE)
    )



def requires_bgp_block(proposed_change: str) -> bool:
    """Block explicit modifications to BGP configuration."""

    operation = re.compile(
        r"\b(?:add|configure|change|modify|update|remove|delete|"
        r"reset|clear|set|replace|activate|deactivate|enable|disable|"
        r"shutdown)\b",
        re.IGNORECASE,
    )

    bgp_config_target = re.compile(
        r"\b(?:"
        r"bgp\s+(?:neighbor|peer|configuration|config|settings|timers?|"
        r"address[- ]family|vpnv4|route[- ]reflector)"
        r"|(?:neighbor|peer)\b.{0,80}\bremote-as\b"
        r"|remote-as|vpnv4|route[- ]reflector"
        r"|timers?\s+bgp|bgp\s+timers?"
        r")\b",
        re.IGNORECASE,
    )

    # Separate independent operations to avoid combining unrelated clauses.
    clauses = re.split(r"[;\n]", proposed_change)

    return any(
        operation.search(clause) and bgp_config_target.search(clause)
        for clause in clauses
    )

def validate_analysis(result: ConfigAnalysisResult, threshold: float | None = None, proposed_change: str = "", routing_context: dict | None = None,) -> ValidationOutcome:
    """Evaluate an AI assessment without deploying any configuration."""

    confidence_limit = (
        get_confidence_threshold() if threshold is None else threshold
    )

    if not 0.0 <= confidence_limit <= 1.0:
        raise ValueError("The confidence threshold must be between 0 and 1.")

    decision = result.decision

    if requires_bgp_block(proposed_change):
        return ValidationOutcome(
            action="blocked",
            hostname=decision.hostname,
            category="dangerous",
            confidence_score=decision.confidence_score,
            threshold=confidence_limit,
            reason=(
                "Deterministic safety rule: BGP configuration "
                "modifications are classified as dangerous and blocked."
            ),
        )


    if targets_other_protected_interface(proposed_change):
        return ValidationOutcome(
            action="human_review",
            hostname=decision.hostname,
            category="context_dependent",
            confidence_score=decision.confidence_score,
            threshold=confidence_limit,
            reason=(
                "Deterministic safety rule: modifications to Tunnel3, "
                "Tunnel6, or Loopback65528 require human review."
            ),
        )

    if targets_protected_transport(proposed_change):
        return ValidationOutcome(
            action="human_review",
            hostname=decision.hostname,
            category="context_dependent",
            confidence_score=decision.confidence_score,
            threshold=confidence_limit,
            reason=(
                "Deterministic safety rule: shutdown, deletion, or "
                "disabling of Tunnel1/Tunnel2 requires human review."
            ),
        )

    if targets_interface_shutdown_with_active_ospf_neighbor(
        proposed_change, routing_context
    ):
        return ValidationOutcome(
            action="human_review",
            hostname=decision.hostname,
            category="context_dependent",
            confidence_score=decision.confidence_score,
            threshold=confidence_limit,
            reason=(
                "Deterministic safety rule: the target interface has a "
                "confirmed FULL OSPF neighbor. Human review is required."
            ),
        )

    if isinstance(decision, DangerousConfig):
        return ValidationOutcome(
            action="blocked",
            hostname=decision.hostname,
            category=decision.category,
            confidence_score=decision.confidence_score,
            threshold=confidence_limit,
            reason=(
                f"{decision.risk_level} risk identified. "
                f"Change blocked: {decision.impact_analysis}"
            ),
        )

    if isinstance(decision, ContextDependentConfig):
        return ValidationOutcome(
            action="human_review",
            hostname=decision.hostname,
            category=decision.category,
            confidence_score=decision.confidence_score,
            threshold=confidence_limit,
            reason=(
                "Additional network context must be checked before "
                f"proceeding: {decision.context_summary}"
            ),
        )

    if isinstance(decision, StandardChange):

        # Check 1: Confirmed FULL OSPF neighbor
        if targets_active_ospf_neighbor(proposed_change, routing_context):
            return ValidationOutcome(
                action="human_review",
                hostname=decision.hostname,
                category="context_dependent",
                confidence_score=decision.confidence_score,
                threshold=confidence_limit,
                reason=(
                    "Deterministic safety rule: a confirmed FULL OSPF "
                    "neighbor may be affected. Human review is required."
                ),
            )

        # Check 2: All EIGRP-related standard changes require human review
        if requires_eigrp_human_review(proposed_change):
            return ValidationOutcome(
                action="human_review",
                hostname=decision.hostname,
                category="context_dependent",
                confidence_score=decision.confidence_score,
                threshold=confidence_limit,
                reason=(
                    "Deterministic safety rule: EIGRP-related changes "
                    "require human review, regardless of available evidence."
                ),
            )

        if decision.confidence_score < confidence_limit:
            return ValidationOutcome(
                action="human_review",
                hostname=decision.hostname,
                category=decision.category,
                confidence_score=decision.confidence_score,
                threshold=confidence_limit,
                reason="AI confidence is below the required threshold.",
            )

        return ValidationOutcome(
            action="ready_for_approval",
            hostname=decision.hostname,
            category=decision.category,
            confidence_score=decision.confidence_score,
            threshold=confidence_limit,
            reason=(
                "Standard change meets the confidence requirement. "
                "It can proceed to the approval stage."
            ),
        )

    raise TypeError("Unsupported configuration assessment type.")
