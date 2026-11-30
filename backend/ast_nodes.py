from dataclasses import asdict, dataclass
from typing import List, Optional, Union

ConditionValue = Union[str, int, float, bool, List[Union[str, int, float, bool]]]


@dataclass(frozen=True)
class AstCondition:
    field: str
    operator: str
    value: ConditionValue


@dataclass(frozen=True)
class Threshold:
    count: int
    window_seconds: int
    operator: str = "gte"


@dataclass(frozen=True)
class DetectionRule:
    name: str
    description: str
    event_type: str
    conditions: List[AstCondition]
    threshold: Optional[Threshold] = None

    def to_dict(self) -> dict:
        return asdict(self)
