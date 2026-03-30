from __future__ import annotations

from typing import Any, List, Optional

from pydantic import BaseModel, Field, field_validator

from guardrails import (
    MAX_ACTION_DESCRIPTION_CHARS,
    MAX_ANALYSIS_SUMMARY_CHARS,
    clamp_text,
    normalize_action_type,
    normalize_priority,
    normalize_severity,
    normalize_status,
    safe_optional_list,
)


class DetectionCandidate(BaseModel):
    event_type: str = Field(min_length=3, max_length=64)
    severity: str = Field(default="medium")
    description: str = Field(min_length=5, max_length=280)
    confidence: float = Field(ge=0.0, le=1.0)
    pattern_matched: str = Field(min_length=3, max_length=120)
    source_ip: str = Field(min_length=3, max_length=64)
    target_ip: Optional[str] = Field(default=None, max_length=64)
    username: Optional[str] = Field(default=None, max_length=120)

    @field_validator("severity", mode="before")
    @classmethod
    def validate_severity(cls, value: Any) -> str:
        return normalize_severity(value)


class DetectionEnvelope(BaseModel):
    detections: List[DetectionCandidate] = Field(default_factory=list, max_length=25)


class InvestigationDetailsSchema(BaseModel):
    timeline: str = Field(default="")
    scope: str = Field(default="")
    techniques: str = Field(default="")
    impact: str = Field(default="")
    attribution: str = Field(default="")


class InvestigationAnalysisSchema(BaseModel):
    analysis_summary: str = Field(min_length=15, max_length=MAX_ANALYSIS_SUMMARY_CHARS)
    threat_assessment: str = Field(default="medium")
    affected_assets: List[str] = Field(default_factory=list, max_length=10)
    attack_vector: str = Field(min_length=3, max_length=120)
    confidence_score: float = Field(ge=0.0, le=1.0)
    investigation_details: InvestigationDetailsSchema = Field(
        default_factory=InvestigationDetailsSchema
    )

    @field_validator("analysis_summary", mode="before")
    @classmethod
    def clamp_summary(cls, value: Any) -> str:
        return clamp_text(value, MAX_ANALYSIS_SUMMARY_CHARS)

    @field_validator("threat_assessment", mode="before")
    @classmethod
    def validate_assessment(cls, value: Any) -> str:
        return normalize_severity(value)

    @field_validator("affected_assets", mode="before")
    @classmethod
    def validate_assets(cls, value: Any) -> List[str]:
        return safe_optional_list(value)


class InvestigationEnvelope(BaseModel):
    investigation: InvestigationAnalysisSchema


class ResponseActionSchema(BaseModel):
    action_type: str = Field(default="containment")
    action_description: str = Field(min_length=8, max_length=MAX_ACTION_DESCRIPTION_CHARS)
    priority: str = Field(default="medium")
    status: str = Field(default="pending")
    assigned_to: str = Field(default="SOC Team", min_length=3, max_length=120)
    execution_result: Optional[str] = Field(default=None, max_length=240)

    @field_validator("action_type", mode="before")
    @classmethod
    def validate_action_type(cls, value: Any) -> str:
        return normalize_action_type(value)

    @field_validator("priority", mode="before")
    @classmethod
    def validate_priority(cls, value: Any) -> str:
        return normalize_priority(value)

    @field_validator("status", mode="before")
    @classmethod
    def validate_status(cls, value: Any) -> str:
        return normalize_status(value)

    @field_validator("action_description", mode="before")
    @classmethod
    def clamp_description(cls, value: Any) -> str:
        return clamp_text(value, MAX_ACTION_DESCRIPTION_CHARS)


class ResponseEnvelope(BaseModel):
    actions: List[ResponseActionSchema] = Field(default_factory=list, max_length=12)
