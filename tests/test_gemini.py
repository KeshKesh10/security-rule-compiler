import json

import pytest
from fastapi.testclient import TestClient
from google.genai import errors, types

from backend import gemini
from backend.main import app


VALID_DSL = "alert on network_connection count >= 2 within 5m"
VALID_AST = {
    "name": "Network detection",
    "event_type": "network_connection",
    "conditions": [{"field": "Protocol", "operator": "eq", "value": "TCP"}],
    "threshold": {"count": 2, "window_seconds": 300, "operator": "gte"},
}


@pytest.mark.parametrize("mode", ["free_text", "schema", "verified"])
@pytest.mark.parametrize("prompt", [
    "Block the source IP after two failed logins.",
    "Delete a user account after a failed login.",
    "Detect a network event and send an email notification.",
])
def test_common_response_actions_are_rejected_before_model_call(monkeypatch, mode, prompt):
    def unexpected_call(*args, **kwargs):
        pytest.fail("Unsupported action should not call Gemini")

    monkeypatch.setattr(gemini, "_model_response", unexpected_call)
    response = TestClient(app).post("/api/rules/generate", json={"prompt": prompt, "mode": mode})
    assert response.status_code == 200
    result = response.json()
    assert not result["verified"] and result["ast"] is None and result["sigma"] is None
    assert result["attempts"] == [] and result["repair_attempts"] == 0
    assert result["errors"][0]["error_code"] == "unsupported_action"


def test_detection_only_request_still_calls_model(monkeypatch):
    monkeypatch.setattr(
        gemini, "_model_response",
        lambda prompt, *, structured: (VALID_DSL, False, 4, 2),
    )
    result = gemini.generate_rule(gemini.GenerationRequest(
        prompt="Detect two TCP connections from a source IP within five minutes."
    ))
    assert result.verified and len(result.attempts) == 1


@pytest.mark.parametrize(
    ("mode", "output", "syntax_valid"),
    [
        ("free_text", " UNSUPPORTED ", False),
        ("verified", "unsupported", False),
        ("schema", json.dumps({"status": "unsupported", "rule": None}), True),
    ],
)
def test_explicit_unsupported_stops_without_a_rule(monkeypatch, mode, output, syntax_valid):
    calls = []

    def fake_response(prompt, *, structured):
        calls.append(prompt)
        return output, False, 3, 1

    monkeypatch.setattr(gemini, "_model_response", fake_response)
    result = gemini.generate_rule(gemini.GenerationRequest(prompt="Detect", mode=mode))
    assert len(calls) == 1
    assert not result.verified and result.ast is None and result.sigma is None
    assert result.repair_attempts == 0
    assert result.attempts[0].syntax_valid is syntax_valid
    assert result.attempts[0].errors[0].error_code == "unsupported_request"


def test_unsupported_response_stops_a_repair_in_progress(monkeypatch):
    outputs = iter(["invalid", "UNSUPPORTED", VALID_DSL])
    calls = []

    def fake_response(prompt, *, structured):
        calls.append(prompt)
        return next(outputs), False, 3, 1

    monkeypatch.setattr(gemini, "_model_response", fake_response)
    result = gemini.generate_rule(gemini.GenerationRequest(prompt="Detect"))
    assert len(calls) == 2 and result.repair_attempts == 1
    assert not result.verified and result.sigma is None
    assert result.attempts[-1].errors[0].error_code == "unsupported_request"


def test_generate_api_returns_unsupported_diagnostic_without_retry(monkeypatch):
    calls = []

    def fake_response(prompt, *, structured):
        calls.append(prompt)
        return "UNSUPPORTED", False, 3, 1

    monkeypatch.setattr(gemini, "_model_response", fake_response)
    response = TestClient(app).post("/api/rules/generate", json={"prompt": "Detect"})
    assert response.status_code == 200 and len(calls) == 1
    result = response.json()
    assert not result["verified"] and result["sigma"] is None
    assert result["attempts"][0]["errors"][0]["error_code"] == "unsupported_request"


@pytest.mark.parametrize(
    "output",
    [
        {"status": "supported", "rule": None},
        {"status": "unsupported", "rule": VALID_AST},
    ],
)
def test_schema_does_not_compile_missing_or_contradictory_response(monkeypatch, output):
    monkeypatch.setattr(
        gemini, "_model_response",
        lambda prompt, *, structured: (json.dumps(output), False, 3, 1),
    )
    result = gemini.generate_rule(gemini.GenerationRequest(prompt="Detect", mode="schema"))
    assert not result.verified and result.ast is None and result.sigma is None


def test_verified_generation_repairs_using_structured_diagnostics(monkeypatch):
    prompts = []
    outputs = iter(["not a rule", VALID_DSL])

    def fake_response(prompt, *, structured):
        prompts.append(prompt)
        assert not structured
        return next(outputs), False, 10, 4

    monkeypatch.setattr(gemini, "_model_response", fake_response)
    result = gemini.generate_rule(gemini.GenerationRequest(prompt="Detect network events"))
    assert result.verified
    assert result.sigma and result.ast
    assert result.repair_attempts == 1
    assert result.attempts[0].errors[0].phase == "syntax"
    assert "syntax_error" in prompts[1]


def test_repair_stops_after_three_attempts_and_never_compiles_invalid_rule(monkeypatch):
    calls = []

    def fake_response(prompt, *, structured):
        calls.append(prompt)
        return "invalid", False, 3, 1

    monkeypatch.setattr(gemini, "_model_response", fake_response)
    result = gemini.generate_rule(gemini.GenerationRequest(prompt="Unsupported request"))
    assert len(calls) == 4
    assert result.repair_attempts == 3
    assert not result.verified
    assert result.ast is None and result.sigma is None


def test_schema_generation_validates_semantics_before_compiling(monkeypatch):
    invalid = dict(VALID_AST, conditions=[{"field": "SourceIp", "operator": "cidr", "value": "0.0.0.0/0"}])
    monkeypatch.setattr(
        gemini, "_model_response",
        lambda prompt, *, structured: (json.dumps({"status": "supported", "rule": invalid}), False, 3, 2),
    )
    result = gemini.generate_rule(gemini.GenerationRequest(prompt="Detect", mode="schema"))
    assert result.attempts[0].syntax_valid
    assert not result.verified and result.sigma is None
    assert result.attempts[0].errors[0].error_code == "broad_condition"


def test_schema_generation_rejects_wrong_field_casing(monkeypatch):
    invalid = dict(VALID_AST, conditions=[{"field": "protocol", "operator": "eq", "value": "TCP"}])
    monkeypatch.setattr(
        gemini, "_model_response",
        lambda prompt, *, structured: (json.dumps({"status": "supported", "rule": invalid}), False, 3, 2),
    )
    result = gemini.generate_rule(gemini.GenerationRequest(prompt="Detect", mode="schema"))
    assert not result.verified and result.sigma is None
    assert result.attempts[0].errors[0].error_code == "unsupported_field"


@pytest.mark.parametrize("mode,output", [
    ("free_text", VALID_DSL),
    ("schema", json.dumps({"status": "supported", "rule": VALID_AST})),
])
def test_generation_modes_verify_before_returning_sigma(monkeypatch, mode, output):
    monkeypatch.setattr(
        gemini, "_model_response",
        lambda prompt, *, structured: (output, False, 4, 2),
    )
    result = gemini.generate_rule(gemini.GenerationRequest(prompt="Detect", mode=mode))
    assert result.verified and result.sigma and result.ast
    assert result.repair_attempts == 0
    assert result.warnings[0].error_code == "protected_management_network"


def test_generate_api_returns_non_blocking_management_warning(monkeypatch):
    monkeypatch.setattr(
        gemini, "_model_response",
        lambda prompt, *, structured: (VALID_DSL, False, 4, 2),
    )
    response = TestClient(app).post("/api/rules/generate", json={"prompt": "Detect"})
    assert response.status_code == 200
    assert response.json()["verified"] and response.json()["sigma"]
    assert response.json()["warnings"][0]["error_code"] == "protected_management_network"


def test_vertex_schema_cache_and_token_usage(monkeypatch, tmp_path):
    for key, value in {
        "GEMINI_PROVIDER": "vertex",
        "GOOGLE_CLOUD_PROJECT": "test-project",
        "GOOGLE_CLOUD_LOCATION": "us-central1",
        "GEMINI_MODEL": "test-model",
        "GEMINI_CACHE_DIR": str(tmp_path),
    }.items():
        monkeypatch.setenv(key, value)
    response = types.GenerateContentResponse.model_validate({
        "candidates": [{"content": {"parts": [{"text": json.dumps({"status": "supported", "rule": VALID_AST})}], "role": "model"}}],
        "usage_metadata": {"prompt_token_count": 12, "candidates_token_count": 7},
    })
    calls = []

    class FakeClient:
        def __init__(self, **kwargs):
            assert kwargs["vertexai"] is True
            self.models = self

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def generate_content(self, **kwargs):
            calls.append(kwargs)
            return response

    monkeypatch.setattr(gemini.genai, "Client", FakeClient)
    first = gemini._model_response("Detect", structured=True)
    second = gemini._model_response("Detect", structured=True)
    assert len(calls) == 1
    assert calls[0]["config"].response_json_schema == gemini.SchemaGenerationResponse.model_json_schema()
    assert '"field": "Protocol"' in calls[0]["config"].system_instruction
    assert "field names are case-sensitive" in calls[0]["config"].system_instruction
    assert calls[0]["config"].temperature == 0.1
    assert first[1:] == (False, 12, 7)
    assert second[1:] == (True, 12, 7)
    assert len(list(tmp_path.glob("*.json"))) == 1
    assert len((tmp_path / "usage.jsonl").read_text().splitlines()) == 2


def test_gemini_api_key_selects_developer_api_and_separate_cache(monkeypatch, tmp_path):
    for key, value in {
        "GEMINI_PROVIDER": "gemini",
        "GEMINI_API_KEY": "test-only-key",
        "GOOGLE_CLOUD_PROJECT": "test-project",
        "GOOGLE_CLOUD_LOCATION": "us-central1",
        "GEMINI_MODEL": "test-model",
        "GEMINI_CACHE_DIR": str(tmp_path),
    }.items():
        monkeypatch.setenv(key, value)
    calls = []

    class FakeClient:
        def __init__(self, **kwargs):
            calls.append(kwargs)
            self.models = self

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def generate_content(self, **kwargs):
            return types.GenerateContentResponse.model_validate({
                "candidates": [{"content": {"parts": [{"text": VALID_DSL}], "role": "model"}}]
            })

    monkeypatch.setattr(gemini.genai, "Client", FakeClient)
    gemini._model_response("Detect", structured=False)
    gemini._model_response("Detect", structured=False)
    monkeypatch.setenv("GEMINI_PROVIDER", "vertex")
    gemini._model_response("Detect", structured=False)
    assert calls == [
        {"vertexai": False, "api_key": "test-only-key"},
        {"vertexai": True, "project": "test-project", "location": "us-central1"},
    ]
    assert len(list(tmp_path.glob("*.json"))) == 2
    assert "test-only-key" not in (tmp_path / "usage.jsonl").read_text()


@pytest.mark.parametrize(
    ("provider", "key", "message"),
    [("gemini", "", "GEMINI_API_KEY"), ("other", "key", "GEMINI_PROVIDER")],
)
def test_gemini_configuration_errors_are_explicit(monkeypatch, provider, key, message):
    monkeypatch.setenv("GEMINI_PROVIDER", provider)
    monkeypatch.setenv("GEMINI_API_KEY", key)
    monkeypatch.setenv("GEMINI_MODEL", "test-model")
    with pytest.raises(gemini.GeminiConfigurationError, match=message):
        gemini._model_response("Detect", structured=False)


@pytest.mark.parametrize(
    ("status_code", "message"),
    [(503, "Vertex AI request failed"), (429, "capacity or quota exhausted (429)")],
)
def test_vertex_failure_is_returned_as_service_error(monkeypatch, tmp_path, status_code, message):
    for key, value in {
        "GEMINI_PROVIDER": "vertex",
        "GOOGLE_CLOUD_PROJECT": "test-project",
        "GOOGLE_CLOUD_LOCATION": "us-central1",
        "GEMINI_MODEL": "test-model",
        "GEMINI_CACHE_DIR": str(tmp_path),
    }.items():
        monkeypatch.setenv(key, value)

    class FailedClient:
        def __init__(self, **kwargs):
            self.models = self

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def generate_content(self, **kwargs):
            raise errors.APIError(status_code, {"error": {"message": "unavailable"}})

    monkeypatch.setattr(gemini.genai, "Client", FailedClient)
    response = TestClient(app).post("/api/rules/generate", json={"prompt": "Detect"})
    assert response.status_code == 503
    assert message in response.json()["detail"]["message"]
