import json
from typing import Any, Dict, List
from uuid import NAMESPACE_URL, uuid5

import yaml

from .models import DetectionRule
from .semantic import EVENT_FIELDS, validate_rule


LOGSOURCES = {
    "process_creation": {"category": "process_creation", "product": "windows"},
    "network_connection": {"category": "network_connection", "product": "windows"},
    "authentication": {"category": "logon", "product": "windows"},
    "file_access": {"category": "file_access", "product": "windows"},
}
MODIFIERS = {
    "contains": "contains",
    "startswith": "startswith",
    "endswith": "endswith",
    "cidr": "cidr",
    "gt": "gt",
    "gte": "gte",
    "lt": "lt",
    "lte": "lte",
}


def compile_rule(rule: DetectionRule) -> str:
    errors = validate_rule(rule)
    if errors:
        raise ValueError("Rule must pass semantic validation before compilation.")
    if rule.event_type not in EVENT_FIELDS:
        raise ValueError("Rule event type cannot be represented in Sigma.")

    canonical = json.dumps(rule.model_dump(mode="json"), sort_keys=True)
    rule_id = str(uuid5(NAMESPACE_URL, canonical))
    selectors: Dict[str, Any] = {}
    terms: List[str] = []

    for index, condition in enumerate(rule.conditions):
        name = "selection_{}".format(index)
        key = condition.field
        if condition.operator in MODIFIERS:
            key += "|" + MODIFIERS[condition.operator]
        selectors[name] = {key: condition.value}
        terms.append(("not " if condition.operator == "neq" else "") + name)

    detection = dict(selectors)
    detection["condition"] = " and ".join(terms)
    document: Dict[str, Any] = {
        "title": rule.name,
        "id": rule_id,
        "logsource": LOGSOURCES[rule.event_type],
        "detection": detection,
    }

    documents: List[Dict[str, Any]] = [document]
    if rule.threshold is not None:
        correlation_id = str(uuid5(NAMESPACE_URL, canonical + ":correlation"))
        name = "rule_" + rule_id.replace("-", "")
        document["name"] = name
        documents.append(
            {
                "title": rule.name,
                "id": correlation_id,
                "status": "test",
                "description": rule.description,
                "correlation": {
                    "type": "event_count",
                    "rules": [name],
                    "group-by": [],
                    "timespan": _format_timespan(rule.threshold.window_seconds),
                    "condition": {rule.threshold.operator: rule.threshold.count},
                },
            }
        )
    else:
        document["status"] = "test"
        document["description"] = rule.description
    return yaml.safe_dump_all(documents, explicit_start=True, sort_keys=False)


def _format_timespan(seconds: int) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return "{}{}".format(seconds // size, unit)
    return "{}s".format(seconds)
