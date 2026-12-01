import ipaddress
import operator
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Sequence, Set

from .models import AstCondition, DetectionRule, LogEntry, SimulationMetrics


def sample_logs() -> List[LogEntry]:
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return [
        LogEntry(
            timestamp=base,
            event_type="network_connection",
            fields={"DestinationIp": "203.0.113.10", "DestinationPort": 443, "Protocol": "TCP"},
            is_malicious=True,
        ),
        LogEntry(
            timestamp=base + timedelta(seconds=20),
            event_type="network_connection",
            fields={"DestinationIp": "203.0.113.10", "DestinationPort": 443, "Protocol": "TCP"},
            is_malicious=True,
        ),
        LogEntry(
            timestamp=base + timedelta(minutes=5),
            event_type="network_connection",
            fields={"DestinationIp": "198.51.100.8", "DestinationPort": 443, "Protocol": "TCP"},
            is_malicious=False,
        ),
        LogEntry(
            timestamp=base + timedelta(minutes=6),
            event_type="process_creation",
            fields={"Image": "C:\\Windows\\notepad.exe", "User": "analyst"},
            is_malicious=False,
        ),
    ]


def simulate(rule: DetectionRule, logs: Sequence[LogEntry]) -> SimulationMetrics:
    matching = [index for index, log in enumerate(logs) if _matches_rule(rule, log)]
    predicted = set(matching)
    if rule.threshold is not None:
        predicted = set()
        window = rule.threshold.window_seconds
        ordered = sorted(matching, key=lambda index: logs[index].timestamp)
        comparison = {
            "gt": operator.gt,
            "gte": operator.ge,
            "lt": operator.lt,
            "lte": operator.le,
            "eq": operator.eq,
            "neq": operator.ne,
        }[rule.threshold.operator]
        for position, index in enumerate(ordered):
            current_time = logs[index].timestamp
            start = position
            while (
                start >= 0
                and (current_time - logs[ordered[start]].timestamp).total_seconds() <= window
            ):
                start -= 1
            events_in_window = position - start
            if comparison(events_in_window, rule.threshold.count):
                predicted.update(ordered[start + 1 : position + 1])

    return metrics_for_predictions(logs, predicted)


def metrics_for_predictions(logs: Sequence[LogEntry], predicted: Set[int]) -> SimulationMetrics:
    tp = sum(1 for i, log in enumerate(logs) if i in predicted and log.is_malicious)
    fp = sum(1 for i, log in enumerate(logs) if i in predicted and not log.is_malicious)
    fn = sum(1 for i, log in enumerate(logs) if i not in predicted and log.is_malicious)
    tn = sum(1 for i, log in enumerate(logs) if i not in predicted and not log.is_malicious)
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = _ratio(2 * precision * recall, precision + recall)
    return SimulationMetrics(
        total_logs=len(logs),
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        true_negatives=tn,
        precision=precision,
        recall=recall,
        f1=f1,
    )


def _matches_rule(rule: DetectionRule, log: LogEntry) -> bool:
    if log.event_type != rule.event_type:
        return False
    return all(_matches_condition(condition, log.fields) for condition in rule.conditions)


def _matches_condition(condition: AstCondition, fields: Mapping[str, Any]) -> bool:
    value = fields.get(condition.field)
    expected = condition.value
    operator = condition.operator
    if operator == "neq":
        return value != expected
    if operator == "eq":
        return value == expected
    if operator == "in":
        return value in expected if isinstance(expected, list) else False
    if operator == "cidr":
        try:
            address = ipaddress.ip_address(value)
            networks = expected if isinstance(expected, list) else [expected]
            return any(address in ipaddress.ip_network(network, strict=False) for network in networks)
        except (TypeError, ValueError):
            return False
    if isinstance(value, str) and isinstance(expected, str):
        value, expected = value.casefold(), expected.casefold()
        if operator == "contains":
            return expected in value
        if operator == "startswith":
            return value.startswith(expected)
        if operator == "endswith":
            return value.endswith(expected)
    if operator in {"gt", "gte", "lt", "lte"}:
        try:
            left, right = float(value), float(expected)
        except (TypeError, ValueError):
            return False
        return {
            "gt": left > right,
            "gte": left >= right,
            "lt": left < right,
            "lte": left <= right,
        }[operator]
    return False


def _ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0
