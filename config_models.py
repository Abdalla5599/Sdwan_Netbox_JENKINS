"""
Data models for classifying and describing SD-WAN configuration changes.
These models define the structure expected from the local AI analysis.
They do not connect to devices or deploy configuration.
"""
from typing import Literal, Optional, Union
from pydantic import BaseModel, Field, ConfigDict

class DangerousConfig(BaseModel):
    """Represents an explicitly destructive operation affecting an established critical network relationship or configuration element."""
    model_config = ConfigDict(extra="forbid")

    category: Literal["dangerous"] = Field(
        description="Identifies an operation that explicitly removes or disables an established critical routing relationship or critical configuration element."
    )
    hostname: str = Field(description="Name of the network device being evaluated.")
    risk_level: Literal["High", "Critical"] = Field(description="Estimated severity of the possible service disruption.")
    impact_analysis: str = Field(description="Explanation of the network services or functions that could be affected.")
    confidence_score: float = Field(ge=0.0, le=1.0, description="AI confidence in this assessment, expressed between 0 and 1.")

class StandardChange(BaseModel):
    """Represents a routine configuration operation; this does not certify that it is safe or approved."""
    model_config = ConfigDict(extra="forbid")

    category: Literal["standard"] = Field(description="Identifies the nature of the configuration operation, not its final safety or approval status.")
    hostname: str = Field(description="Name of the network device being evaluated.")
    change_summary: str = Field(description="Short explanation of the requested configuration update.")
    affected_interface: Optional[str] = Field(default=None, description="Interface involved in the change, when applicable.")
    confidence_score: float = Field(ge=0.0, le=1.0, description="AI confidence in this assessment, expressed between 0 and 1.")


class ContextDependentConfig(BaseModel):
    """Represents a change whose risk depends on the network environment."""
    model_config = ConfigDict(extra="forbid")

    category: Literal["context_dependent"] = Field(description="Identifies a change that requires additional network context.")
    hostname: str = Field(description="Name of the network device being evaluated.")
    context_summary: str = Field(description="Why the change cannot be classified safely without more context.")
    conditions_to_check: list[str] = Field(description="Network conditions that must be checked before deciding.")
    potential_impact: str = Field(description="Possible consequences if the relevant conditions are not satisfied.")
    confidence_score: float = Field(ge=0.0, le=1.0, description="AI confidence in this assessment, expressed between 0 and 1.")


class ConfigAnalysisResult(BaseModel):
    """Contains the structured classification returned by the AI analysis."""
    model_config = ConfigDict(extra="forbid")

    decision: Union[DangerousConfig, StandardChange, ContextDependentConfig] = Field(
        description="The classification and supporting details for the proposed change.")
