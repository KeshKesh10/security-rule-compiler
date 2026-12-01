from datetime import datetime
from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator


Operator = Literal[
    "eq",
    "neq",
    "contains",
    "startswith",
    "endswith",
    "in",
    "cidr",
    "gt",
    "gte",
    "lt",
    "lte",
]
ConditionValue = Union[str, int, float, bool, List[Union[str, int, float, bool]]]


class AstCondition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: str = Field(min_length=1)
    operator: Operator
    value: ConditionValue


class Threshold(BaseModel):
    model_config = ConfigDict(extra="forbid")

    count: int
    window_seconds: int
    operator: Literal["gt", "gte", "lt", "lte", "eq", "neq"] = "gte"


class DetectionRule(BaseModel):
    """Backend contract for the AST emitted by the DSL parser."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=2048)
    event_type: str
    conditions: List[AstCondition] = Field(min_length=1)
    threshold: Optional[Threshold] = None


class ValidationIssue(BaseModel):
    phase: str
    error_code: str
    code: str
    field: str
    message: str
    hint: str


class ValidationResponse(BaseModel):
    valid: bool
    errors: List[ValidationIssue]
    warnings: List[ValidationIssue] = Field(default_factory=list)


class LogEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    event_type: str
    fields: Dict[str, Any]
    is_malicious: bool

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_include_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamp must include a timezone.")
        return value


class SimulationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule: DetectionRule
    logs: Optional[List[LogEntry]] = None


class SimulationMetrics(BaseModel):
    total_logs: int
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    precision: float
    recall: float
    f1: float
    simulated: Literal[True] = True


class SimulationResponse(SimulationMetrics):
    warnings: List[ValidationIssue] = Field(default_factory=list)
