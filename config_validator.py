"""
Validation rules for AI-generated SD-WAN configuration assessments.

This module evaluates the AI classification and determines whether
the proposal can proceed to approval, needs human review, or must be blocked.
"""

import os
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


def validate_analysis(result: ConfigAnalysisResult, threshold: float | None = None,) -> ValidationOutcome:
    """Evaluate an AI assessment without deploying any configuration."""

    confidence_limit = (
        get_confidence_threshold() if threshold is None else threshold
    )

    if not 0.0 <= confidence_limit <= 1.0:
        raise ValueError("The confidence threshold must be between 0 and 1.")

    decision = result.decision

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
