import ipaddress
from typing import Dict, List, Set

from .models import DetectionRule, ValidationIssue


EVENT_FIELDS: Dict[str, Set[str]] = {
    "process_creation": {
        "Image",
        "CommandLine",
        "ParentImage",
        "User",
        "ProcessId",
    },
    "network_connection": {
        "SourceIp",
        "SourcePort",
        "DestinationIp",
        "DestinationPort",
        "Protocol",
        "Image",
        "User",
    },
    "authentication": {
        "TargetUserName",
        "SourceIp",
        "LogonType",
        "Status",
        "WorkstationName",
    },
    "file_access": {"TargetFilename", "Image", "User", "Accesses"},
}
IP_FIELDS = {"SourceIp", "DestinationIp"}
NUMERIC_FIELDS = {"SourcePort", "DestinationPort", "ProcessId", "LogonType"}
NUMERIC_OPERATORS = {"eq", "neq", "in", "gt", "gte", "lt", "lte"}
STRING_OPERATORS = {"eq", "neq", "in", "contains", "startswith", "endswith"}


def _issue(code: str, field: str, message: str) -> ValidationIssue:
    return ValidationIssue(code=code, field=field, message=message)


def validate_rule(rule: DetectionRule) -> List[ValidationIssue]:
    issues: List[ValidationIssue] = []
    supported_fields = EVENT_FIELDS.get(rule.event_type)
    if supported_fields is None:
        issues.append(
            _issue(
                "unsupported_event_type",
                "event_type",
                "Supported event types are: " + ", ".join(sorted(EVENT_FIELDS)),
            )
        )
    else:
        for index, condition in enumerate(rule.conditions):
            field_path = "conditions[{}].field".format(index)
            if condition.field not in supported_fields:
                issues.append(
                    _issue(
                        "unsupported_field",
                        field_path,
                        "Field is not supported for {} events.".format(rule.event_type),
                    )
                )
                continue
            _validate_operator_value(
                condition.field, condition.operator, condition.value, index, issues
            )
            if condition.field in IP_FIELDS:
                _validate_ip_condition(condition.operator, condition.value, index, issues)

        _validate_contradictions(rule, issues)

    if rule.threshold is not None:
        if rule.threshold.count <= 0:
            issues.append(
                _issue("invalid_threshold", "threshold.count", "Count must be positive.")
            )
        if not 1 <= rule.threshold.window_seconds <= 86400:
            issues.append(
                _issue(
                    "invalid_time_window",
                    "threshold.window_seconds",
                    "Window must be between 1 and 86400 seconds.",
                )
            )
    return issues


def _validate_operator_value(
    field: str,
    operator: str,
    value: object,
    index: int,
    issues: List[ValidationIssue],
) -> None:
    field_path = "conditions[{}].value".format(index)
    if operator == "cidr":
        if field not in IP_FIELDS:
            issues.append(
                _issue(
                    "unsupported_operator",
                    "conditions[{}].operator".format(index),
                    "CIDR matching is supported only for IP fields.",
                )
            )
        return
    allowed_operators = NUMERIC_OPERATORS if field in NUMERIC_FIELDS else STRING_OPERATORS
    if operator not in allowed_operators:
        issues.append(
            _issue(
                "unsupported_operator",
                "conditions[{}].operator".format(index),
                "Operator is not supported for field '{}'.".format(field),
            )
        )
        return
    values = value if isinstance(value, list) else [value]
    if operator == "in":
        if not isinstance(value, list) or not value:
            issues.append(
                _issue(
                    "invalid_operator_value",
                    field_path,
                    "The in operator requires a non-empty list.",
                )
            )
            return
    elif isinstance(value, list):
        issues.append(
            _issue(
                "invalid_operator_value",
                field_path,
                "Only the in operator accepts a list of values.",
            )
        )
        return
    if field in NUMERIC_FIELDS:
        if any(not isinstance(item, (int, float)) or isinstance(item, bool) for item in values):
            issues.append(
                _issue(
                    "invalid_operator_value",
                    field_path,
                    "Numeric fields require numeric values.",
                )
            )
    elif any(not isinstance(item, str) for item in values):
        issues.append(
            _issue(
                "invalid_operator_value",
                field_path,
                "This field requires string values.",
            )
        )


def _validate_ip_condition(
    operator: str,
    value: object,
    index: int,
    issues: List[ValidationIssue],
) -> None:
    field_path = "conditions[{}].value".format(index)
    if operator == "cidr":
        if not isinstance(value, str):
            issues.append(_issue("invalid_cidr", field_path, "CIDR must be a string."))
            return
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            issues.append(_issue("invalid_cidr", field_path, "Value must be a valid IP network."))
        return
    if operator in {"eq", "neq"}:
        if not isinstance(value, str):
            issues.append(_issue("invalid_ip", field_path, "IP address must be a string."))
            return
        try:
            ipaddress.ip_address(value)
        except ValueError:
            issues.append(_issue("invalid_ip", field_path, "Value must be a valid IP address."))
        return
    issues.append(
        _issue(
            "unsupported_ip_operator",
            "conditions[{}].operator".format(index),
            "IP fields support only eq, neq, and cidr operators.",
        )
    )


def _validate_contradictions(
    rule: DetectionRule, issues: List[ValidationIssue]
) -> None:
    equalities: Dict[str, List[object]] = {}
    inequalities: Dict[str, List[object]] = {}
    for condition in rule.conditions:
        if condition.operator == "eq":
            equalities.setdefault(condition.field, []).append(condition.value)
        elif condition.operator == "neq":
            inequalities.setdefault(condition.field, []).append(condition.value)

    for field, equalities_for_field in equalities.items():
        distinct_values = {repr(value) for value in equalities_for_field}
        if len(distinct_values) > 1:
            issues.append(
                _issue(
                    "contradictory_conditions",
                    "conditions",
                    "Multiple different equality values cannot all match field '{}'.".format(
                        field
                    ),
                )
            )
        forbidden = {repr(value) for value in inequalities.get(field, [])}
        if any(repr(value) in forbidden for value in equalities_for_field):
            issues.append(
                _issue(
                    "contradictory_conditions",
                    "conditions",
                    "Field '{}' is required to both equal and not equal the same value.".format(
                        field
                    ),
                )
            )
