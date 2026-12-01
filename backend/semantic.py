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
LAB_MANAGEMENT_NETWORK = ipaddress.IPv4Network("10.10.0.0/24")
NUMERIC_FIELDS = {"SourcePort", "DestinationPort", "ProcessId", "LogonType"}
NUMERIC_OPERATORS = {"eq", "neq", "in", "gt", "gte", "lt", "lte"}
STRING_OPERATORS = {"eq", "neq", "in", "contains", "startswith", "endswith"}


def _issue(code: str, field: str, message: str) -> ValidationIssue:
    hints = {
        "unsupported_event_type": "Choose a supported event type.",
        "unsupported_field": "Choose a field supported for this event type.",
        "invalid_threshold": "Use a positive count.",
        "invalid_time_window": "Choose a window between 1 second and 1 day.",
        "invalid_ip": "Supply a valid IPv4 or IPv6 address.",
        "invalid_cidr": "Supply a valid IPv4 or IPv6 network in CIDR notation.",
        "broad_condition": "Use a specific value or a narrower network.",
        "contradictory_conditions": "Remove or correct conflicting conditions.",
    }
    return ValidationIssue(
        phase="semantic",
        error_code=code,
        code=code,
        field=field,
        message=message,
        hint=hints.get(code, "Choose a supported operator and value for this field."),
    )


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
            _validate_broad_condition(condition.operator, condition.value, index, issues)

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


def management_warnings(rule: DetectionRule) -> List[ValidationIssue]:
    """Assess IP fields on a rule that has already passed semantic validation."""
    matching_fields = []
    for field in sorted(EVENT_FIELDS[rule.event_type] & IP_FIELDS):
        possible_addresses = set(LAB_MANAGEMENT_NETWORK)
        for condition in rule.conditions:
            if condition.field != field:
                continue
            if condition.operator == "cidr":
                values = condition.value if isinstance(condition.value, list) else [condition.value]
                networks = [ipaddress.ip_network(str(value), strict=False) for value in values]
                possible_addresses = {
                    address for address in possible_addresses
                    if any(address in network for network in networks)
                }
            elif condition.operator == "eq":
                possible_addresses.intersection_update({ipaddress.ip_address(str(condition.value))})
            elif condition.operator == "neq":
                possible_addresses.discard(ipaddress.ip_address(str(condition.value)))
        if possible_addresses:
            matching_fields.append(field)

    if not matching_fields:
        return []
    return [ValidationIssue(
        phase="semantic",
        error_code="protected_management_network",
        code="protected_management_network",
        field=", ".join(matching_fields),
        message="This rule may match the synthetic management network {} via {}.".format(
            LAB_MANAGEMENT_NETWORK, ", ".join(matching_fields)
        ),
        hint="Review the rule's IP scope before using it. This warning does not block compilation.",
    )]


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
        values = value if isinstance(value, list) else [value]
        if not values or any(not isinstance(item, str) for item in values):
            issues.append(_issue("invalid_cidr", field_path, "CIDR must be a string or a non-empty list of strings."))
            return
        try:
            for item in values:
                ipaddress.ip_network(item, strict=False)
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


def _validate_broad_condition(
    operator: str, value: object, index: int, issues: List[ValidationIssue]
) -> None:
    values = value if isinstance(value, list) else [value]
    networks = []
    for item in values:
        if operator == "cidr" and isinstance(item, str):
            try:
                network = ipaddress.ip_network(item, strict=False)
            except ValueError:
                continue
            networks.append(network)
            if network.prefixlen == 0:
                issues.append(
                    _issue("broad_condition", "conditions[{}].value".format(index),
                           "A network covering an entire IP address family is too broad.")
                )
                return
        if isinstance(item, str) and operator in {
            "eq", "in", "contains", "startswith", "endswith"
        }:
            if (item and not item.strip("*?")) or (
                not item and operator in {"contains", "startswith", "endswith"}
            ):
                issues.append(
                    _issue("broad_condition", "conditions[{}].value".format(index),
                           "An empty or wildcard-only pattern is too broad.")
                )
                return
    for version in (4, 6):
        same_version = [network for network in networks if network.version == version]
        if same_version and any(
            network.prefixlen == 0 for network in ipaddress.collapse_addresses(same_version)
        ):
            issues.append(
                _issue("broad_condition", "conditions[{}].value".format(index),
                       "The networks together cover an entire IP address family.")
            )
            return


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
