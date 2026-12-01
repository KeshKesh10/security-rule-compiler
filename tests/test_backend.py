from datetime import datetime, timedelta, timezone

import pytest
import yaml
from fastapi.testclient import TestClient

from backend.compiler import compile_rule
from backend.main import app
from backend.models import DetectionRule, LogEntry
from backend.semantic import management_warnings, validate_rule
from backend.simulator import simulate

client = TestClient(app)


@pytest.mark.parametrize(
    ("origin", "allowed"),
    [
        ("http://localhost:5173", True),
        ("http://127.0.0.1:5174", True),
        ("http://localhost:5174", True),
        ("http://example.com:5174", False),
    ],
)
def test_frontend_cors_preflight(origin, allowed):
    response = client.options(
        "/api/rules/generate",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert response.status_code == (200 if allowed else 400)
    assert response.headers.get("access-control-allow-origin") == (origin if allowed else None)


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
    ("conditions", "expected_fields"),
    [
        ([{"field": "Protocol", "operator": "eq", "value": "TCP"}], "DestinationIp, SourceIp"),
        ([{"field": "SourceIp", "operator": "cidr", "value": "10.10.0.0/25"}], "DestinationIp, SourceIp"),
        ([{"field": "SourceIp", "operator": "eq", "value": "10.10.0.7"}], "DestinationIp, SourceIp"),
        ([{"field": "SourceIp", "operator": "cidr", "value": "203.0.113.0/24"}], "DestinationIp"),
        ([
            {"field": "SourceIp", "operator": "cidr", "value": ["10.11.0.0/16", "2001:db8::/32"]},
            {"field": "DestinationIp", "operator": "eq", "value": "203.0.113.7"},
        ], None),
        ([
            {"field": "SourceIp", "operator": "cidr", "value": "10.10.0.7/32"},
            {"field": "SourceIp", "operator": "neq", "value": "10.10.0.7"},
            {"field": "DestinationIp", "operator": "eq", "value": "2001:db8::1"},
        ], None),
    ],
)
def test_management_warning_respects_ip_scope(conditions, expected_fields):
    candidate = rule(conditions=conditions)
    assert validate_rule(candidate) == []
    warnings = management_warnings(candidate)
    if expected_fields is None:
        assert warnings == []
    else:
        assert len(warnings) == 1
        assert warnings[0].error_code == "protected_management_network"
        assert warnings[0].field == expected_fields
        assert "10.10.0.0/24" in warnings[0].message


def test_management_warning_ignores_events_without_ip_fields():
    candidate = rule(
        event_type="process_creation",
        conditions=[{"field": "Image", "operator": "neq", "value": ""}],
    )
    assert management_warnings(candidate) == []


def test_management_warning_is_non_blocking_across_api_routes():
    dsl = "alert on network_connection count >= 2 within 5m from internal_ip"
    validation = client.post("/api/rules/dsl/validate", json={"rule": dsl}).json()
    assert validation["valid"] and not validation["errors"]
    assert validation["warnings"][0]["error_code"] == "protected_management_network"
    compiled = client.post("/api/rules/dsl/compile", json={"rule": dsl})
    assert compiled.status_code == 200 and compiled.json()["sigma"]
    assert compiled.json()["warnings"] == validation["warnings"]

    ast = validation["ast"]
    structured = client.post("/api/rules/validate", json=ast)
    assert structured.status_code == 200 and structured.json()["valid"]
    assert structured.json()["warnings"] == validation["warnings"]
    compiled_ast = client.post("/api/rules/compile", json=ast)
    assert compiled_ast.status_code == 200 and compiled_ast.json()["sigma"]
    assert compiled_ast.json()["warnings"] == validation["warnings"]
    simulation = client.post("/api/rules/simulate", json={"rule": ast, "logs": []})
    assert simulation.status_code == 200
    assert simulation.json()["warnings"] == validation["warnings"]


def test_invalid_rules_are_still_rejected_with_management_policy():
    candidate = rule(conditions=[{"field": "SourceIp", "operator": "cidr", "value": "0.0.0.0/0"}])
    response = client.post("/api/rules/validate", json=candidate.model_dump(mode="json"))
    assert not response.json()["valid"]
    assert response.json()["warnings"] == []
    assert response.json()["errors"][0]["error_code"] == "broad_condition"
    assert client.post("/api/rules/compile", json=candidate.model_dump(mode="json")).status_code == 422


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


@pytest.mark.parametrize(
    ("condition", "expected_code"),
    [
        ({"field": "Protocol", "operator": "in", "value": ["*", "TCP"]}, "broad_condition"),
        ({"field": "SourceIp", "operator": "cidr", "value": ["0.0.0.0/1", "128.0.0.0/1"]}, "broad_condition"),
        ({"field": "SourceIp", "operator": "cidr", "value": []}, "invalid_cidr"),
        ({"field": "SourceIp", "operator": "cidr", "value": ["invalid"]}, "invalid_cidr"),
    ],
)
def test_safety_validation_handles_condition_lists(condition, expected_code):
    assert expected_code in {
        error.code for error in validate_rule(rule(conditions=[condition]))
    }


def test_compiler_generates_deterministic_sigma_and_correlation():
    candidate = rule(threshold={"count": 3, "window_seconds": 300})
    output = compile_rule(candidate)
    documents = list(yaml.safe_load_all(output))
    assert len(documents) == 2
    assert documents[0]["detection"]["condition"] == "selection_0 and selection_1"
    assert documents[1]["correlation"]["timespan"] == "5m"
    assert documents[1]["correlation"]["group-by"] == []
    assert documents[1]["correlation"]["rules"] == [documents[0]["name"]]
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
        "alert on network_connection count >= 2 within 60s from nowhere",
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


@pytest.mark.parametrize("value", ["0.0.0.0/0", "::/0", ["0.0.0.0/1", "128.0.0.0/1"]])
def test_semantic_validation_rejects_universal_networks(value):
    candidate = rule(conditions=[{"field": "DestinationIp", "operator": "cidr", "value": value}])
    assert "broad_condition" in {error.code for error in validate_rule(candidate)}


@pytest.mark.parametrize("operator,value", [("eq", "*"), ("contains", ""), ("in", ["TCP", "*"])])
def test_semantic_validation_rejects_universal_string_patterns(operator, value):
    candidate = rule(conditions=[{"field": "Protocol", "operator": operator, "value": value}])
    assert "broad_condition" in {error.code for error in validate_rule(candidate)}


@pytest.mark.parametrize(
    ("source", "address", "matches"),
    [
        ("internal_ip", "10.1.2.3", True),
        ("internal_ip", "172.31.2.3", True),
        ("internal_ip", "192.168.1.2", True),
        ("internal_ip", "198.51.100.1", False),
        ("external_ip", "10.1.2.3", False),
        ("external_ip", "198.51.100.1", True),
        ("external_ip", "2001:db8::1", False),
    ],
)
def test_lab_source_policy_compiles_and_matches(source, address, matches):
    response = client.post(
        "/api/rules/dsl/compile",
        json={"rule": "alert on network_connection count >= 1 within 60s from " + source},
    )
    assert response.status_code == 200
    candidate = DetectionRule.model_validate(response.json()["ast"])
    log = LogEntry(
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        event_type="network_connection",
        fields={"Protocol": "TCP", "SourceIp": address},
        is_malicious=True,
    )
    assert (simulate(candidate, [log]).true_positives == 1) == matches
    assert "SourceIp|cidr" in response.json()["sigma"]


def test_diagnostics_include_required_fields_for_syntax_semantic_and_input():
    responses = [
        client.post("/api/rules/dsl/validate", json={"rule": "invalid"}).json()["errors"][0],
        client.post("/api/rules/validate", json=rule(event_type="unknown").model_dump()).json()["errors"][0],
        client.post("/api/rules/compile", json={}).json()["detail"]["errors"][0],
    ]
    for issue in responses:
        assert all(issue[field] for field in ("phase", "error_code", "message", "hint"))
