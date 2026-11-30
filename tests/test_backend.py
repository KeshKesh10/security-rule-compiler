from datetime import datetime, timedelta, timezone

import pytest
import yaml
from fastapi.testclient import TestClient

from backend.compiler import compile_rule
from backend.main import app
from backend.models import DetectionRule, LogEntry
from backend.semantic import validate_rule
from backend.simulator import simulate

client = TestClient(app)


def rule(**overrides):
    data = {
        "name": "Suspicious outbound connection",
        "description": "Detects connections to a known test network.",
        "event_type": "network_connection",
        "conditions": [
            {"field": "DestinationIp", "operator": "cidr", "value": "203.0.113.0/24"},
            {"field": "DestinationPort", "operator": "eq", "value": 443},
        ],
    }
    data.update(overrides)
    return DetectionRule.model_validate(data)


def test_semantic_validation_accepts_supported_ip_range():
    assert validate_rule(rule()) == []


@pytest.mark.parametrize(
    ("threshold", "expected_code"),
    [
        ({"count": 0, "window_seconds": 60}, "invalid_threshold"),
        ({"count": 3, "window_seconds": 0}, "invalid_time_window"),
        ({"count": 3, "window_seconds": 86401}, "invalid_time_window"),
    ],
)
def test_semantic_validation_rejects_bad_threshold_and_window(threshold, expected_code):
    errors = validate_rule(rule(threshold=threshold))
    assert expected_code in {error.code for error in errors}


@pytest.mark.parametrize(
    ("event_type", "condition", "expected_code"),
    [
        ("unknown", {"field": "Image", "operator": "eq", "value": "x"}, "unsupported_event_type"),
        (
            "network_connection",
            {"field": "ParentImage", "operator": "eq", "value": "x"},
            "unsupported_field",
        ),
        (
            "network_connection",
            {"field": "DestinationIp", "operator": "cidr", "value": "not-a-cidr"},
            "invalid_cidr",
        ),
        (
            "network_connection",
            {"field": "SourceIp", "operator": "eq", "value": "999.1.1.1"},
            "invalid_ip",
        ),
    ],
)
def test_semantic_validation_rejects_unsupported_or_invalid_conditions(
    event_type, condition, expected_code
):
    candidate = rule(event_type=event_type, conditions=[condition])
    assert expected_code in {error.code for error in validate_rule(candidate)}


def test_semantic_validation_rejects_contradictory_equalities():
    candidate = rule(
        conditions=[
            {"field": "DestinationPort", "operator": "eq", "value": 443},
            {"field": "DestinationPort", "operator": "eq", "value": 80},
        ]
    )
    assert "contradictory_conditions" in {
        error.code for error in validate_rule(candidate)
    }


def test_semantic_validation_rejects_mismatched_operator_values():
    candidate = rule(
        conditions=[
            {"field": "DestinationPort", "operator": "contains", "value": "44"}
        ]
    )
    assert "unsupported_operator" in {
        error.code for error in validate_rule(candidate)
    }


def test_semantic_validation_requires_lists_for_in_operator():
    candidate = rule(
        conditions=[
            {"field": "DestinationPort", "operator": "in", "value": 443}
        ]
    )
    assert "invalid_operator_value" in {
        error.code for error in validate_rule(candidate)
    }


def test_compiler_generates_deterministic_sigma_and_correlation():
    candidate = rule(threshold={"count": 3, "window_seconds": 300})
    output = compile_rule(candidate)
    documents = list(yaml.safe_load_all(output))
    assert len(documents) == 2
    assert documents[0]["detection"]["condition"] == "selection_0 and selection_1"
    assert documents[1]["correlation"]["timespan"] == "5m"
    assert documents[1]["correlation"]["group-by"] == []
    assert documents[1]["correlation"]["condition"] == {"gte": 3}
    assert compile_rule(candidate) == output


@pytest.mark.parametrize(
    ("comparison", "operator"),
    [(">", "gt"), (">=", "gte"), ("<", "lt"), ("<=", "lte"), ("=", "eq"), ("!=", "neq")],
)
def test_dsl_compilation_preserves_count_comparison(comparison, operator):
    response = client.post(
        "/api/rules/dsl/compile",
        json={"rule": "alert on network_connection count {} 5 within 60s".format(comparison)},
    )
    assert response.status_code == 200
    result = response.json()
    assert result["ast"]["threshold"]["operator"] == operator
    documents = list(yaml.safe_load_all(result["sigma"]))
    assert documents[1]["correlation"]["condition"] == {operator: 5}
    assert documents[1]["correlation"]["group-by"] == []


def test_dsl_compile_rejects_subsecond_windows_and_undefined_sources():
    for text in [
        "alert on network_connection count >= 2 within 60ms",
        "alert on network_connection count >= 2 within 60s from external_ip",
    ]:
        response = client.post("/api/rules/dsl/compile", json={"rule": text})
        assert response.status_code == 422
        assert response.json()["detail"]["errors"]


def test_compiler_refuses_semantically_invalid_rule():
    with pytest.raises(ValueError):
        compile_rule(rule(event_type="unsupported"))


def test_validate_api_returns_structured_semantic_errors():
    response = client.post(
        "/api/rules/validate",
        json=rule(event_type="unknown").model_dump(mode="json"),
    )
    assert response.status_code == 200
    assert response.json()["valid"] is False
    assert response.json()["errors"][0]["field"] == "event_type"


def test_compile_api_rejects_invalid_rule():
    response = client.post(
        "/api/rules/compile",
        json=rule(event_type="unknown").model_dump(mode="json"),
    )
    assert response.status_code == 422
    assert response.json()["detail"]["errors"]


def test_simulate_api_returns_labeled_metrics():
    response = client.post(
        "/api/rules/simulate",
        json={"rule": rule().model_dump(mode="json"), "logs": []},
    )
    assert response.status_code == 200
    assert response.json()["total_logs"] == 0
    assert response.json()["simulated"] is True


def test_simulator_applies_threshold_window_and_calculates_metrics():
    candidate = rule(
        conditions=[{"field": "DestinationPort", "operator": "eq", "value": 443}],
        threshold={"count": 2, "window_seconds": 60},
    )
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    logs = [
        LogEntry(
            timestamp=base + timedelta(seconds=offset),
            event_type="network_connection",
            fields={"DestinationPort": 443},
            is_malicious=malicious,
        )
        for offset, malicious in [(0, True), (20, True), (90, False)]
    ]
    result = simulate(candidate, logs)
    assert result.true_positives == 2
    assert result.false_positives == 0
    assert result.false_negatives == 0
    assert result.true_negatives == 1
    assert result.precision == result.recall == result.f1 == 1.0


def test_simulator_handles_zero_denominators():
    candidate = rule(
        conditions=[{"field": "DestinationPort", "operator": "eq", "value": 1}]
    )
    log = LogEntry(
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        event_type="network_connection",
        fields={"DestinationPort": 443},
        is_malicious=False,
    )
    result = simulate(candidate, [log])
    assert result.precision == result.recall == result.f1 == 0.0


@pytest.mark.parametrize(
    ("comparison", "expected_detected"),
    [("gt", 0), ("gte", 2), ("lt", 1), ("lte", 2), ("eq", 2), ("neq", 1)],
)
def test_simulator_uses_count_comparison(comparison, expected_detected):
    candidate = rule(
        conditions=[{"field": "DestinationPort", "operator": "eq", "value": 443}],
        threshold={"count": 2, "window_seconds": 60, "operator": comparison},
    )
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    logs = [
        LogEntry(
            timestamp=base + timedelta(seconds=offset),
            event_type="network_connection",
            fields={"DestinationPort": 443},
            is_malicious=True,
        )
        for offset in (0, 20)
    ]
    assert simulate(candidate, logs).true_positives == expected_detected
