import importlib.util
import json
import os
from pathlib import Path

import pytest

from backend import gemini
from backend.compiler import compile_rule
from backend.models import DetectionRule, LogEntry
from backend.parser import parse_rule
from evaluation import evaluate
from evaluation.evaluate import load_benchmark, run_benchmark
from evaluation.replay import replay_sigma


ROOT = Path(__file__).resolve().parents[1]


def test_benchmark_has_30_verified_references_and_required_balance():
    cases = load_benchmark(ROOT / "evaluation/benchmark.json")
    assert len(cases) == 30
    assert sum(case["valid"] for case in cases) == 18
    assert sum(not case["valid"] for case in cases) == 12


def test_benchmark_compares_modes_and_tracks_repairs_without_live_calls(monkeypatch, capsys):
    dsl = "alert on network_connection count >= 2 within 5m"
    ast = DetectionRule.model_validate(parse_rule(dsl).to_dict())

    def fake_response(prompt, *, structured):
        unsupported = "unsupported" in prompt.lower()
        if structured:
            output = json.dumps({
                "status": "unsupported" if unsupported else "supported",
                "rule": None if unsupported else ast.model_dump(mode="json"),
            })
        else:
            output = "UNSUPPORTED" if unsupported else dsl
        return output, False, 4, 2

    monkeypatch.setattr(gemini, "_model_response", fake_response)
    cases = [
        {"id": "valid", "valid": True, "prompt": "Detect network events", "expected_dsl": dsl},
        {"id": "invalid", "valid": False, "prompt": "unsupported request"},
    ]
    report = run_benchmark(cases)
    assert len(report["results"]) == 6
    for mode in ("free_text", "schema", "verified"):
        assert report["summary"][mode]["task_accuracy"] == 1
    assert report["summary"]["schema"]["initial_syntax_pass_rate"] == 1
    assert report["summary"]["schema"]["initial_semantic_catch_denominator"] == 0
    assert report["summary"]["schema"]["initial_semantic_error_catch_rate"] is None
    assert report["summary"]["verified"]["repair_success_by_retry"]["1"]["attempted"] == 0
    assert "Completed 6/6: invalid (verified)" in capsys.readouterr().err


def test_benchmark_accounts_for_input_rejection_and_isolates_mode_caches(monkeypatch, tmp_path):
    seen = []
    dsl = "alert on network_connection count >= 2 within 5m"

    def fake_response(prompt, *, structured):
        seen.append(os.environ["GEMINI_CACHE_DIR"])
        usage = Path(os.environ["GEMINI_CACHE_DIR"]) / "usage.jsonl"
        usage.parent.mkdir(parents=True, exist_ok=True)
        with usage.open("a") as handle:
            handle.write(json.dumps({"cached": False, "prompt_tokens": 4, "completion_tokens": 2}) + "\n")
        return (json.dumps({"status": "supported", "rule": DetectionRule.model_validate(
            parse_rule(dsl).to_dict()
        ).model_dump(mode="json")}) if structured else dsl), False, 4, 2

    monkeypatch.setenv("GEMINI_CACHE_DIR", "original")
    monkeypatch.setattr(gemini, "_model_response", fake_response)
    prior_usage = tmp_path / "free_text" / "usage.jsonl"
    prior_usage.parent.mkdir()
    prior_usage.write_text(
        json.dumps({"cached": False, "prompt_tokens": 7, "completion_tokens": 5}) + "\n"
        + json.dumps({"cached": True, "prompt_tokens": 7, "completion_tokens": 5}) + "\n"
    )
    cases = [
        {"id": "valid", "valid": True, "prompt": "Detect network events", "expected_dsl": dsl},
        {"id": "invalid", "valid": False, "prompt": "Block the source IP"},
    ]
    report = run_benchmark(cases, cache_root=tmp_path)
    assert seen == [str(tmp_path / mode) for mode in evaluate.MODES]
    for mode in evaluate.MODES:
        summary = report["summary"][mode]
        assert summary["input_rejections"] == 1
        assert summary["initial_syntax_denominator"] == 1
        assert summary["initial_syntax_pass_rate"] == summary["task_accuracy"] == 1
        assert summary["recorded_model_calls"] == (2 if mode == "free_text" else 1)
        assert summary["recorded_token_totals"] == (
            {"prompt_tokens": 11, "completion_tokens": 7}
            if mode == "free_text" else {"prompt_tokens": 4, "completion_tokens": 2}
        )
    assert os.environ["GEMINI_CACHE_DIR"] == "original"


def test_benchmark_retries_rate_limits_and_stops_after_three_retries(monkeypatch):
    calls = []
    delays = []

    def failed_request(request):
        calls.append(request)
        raise gemini.GeminiRateLimitError("quota exhausted")

    monkeypatch.setattr(evaluate, "generate_rule", failed_request)
    monkeypatch.setattr(evaluate.time, "sleep", delays.append)
    with pytest.raises(gemini.GeminiRateLimitError):
        evaluate._generate_with_retries(gemini.GenerationRequest(prompt="Detect"))
    assert len(calls) == 4
    assert delays == [15, 30, 60]


def test_benchmark_continues_when_rate_limit_clears(monkeypatch):
    delays = []
    result = gemini.GenerationResult(
        mode="free_text", verified=False, ast=None, sigma=None, attempts=[], repair_attempts=0
    )
    responses = iter([gemini.GeminiRateLimitError("quota exhausted"), result])

    def request_once(request):
        response = next(responses)
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(evaluate, "generate_rule", request_once)
    monkeypatch.setattr(evaluate.time, "sleep", delays.append)
    assert evaluate._generate_with_retries(gemini.GenerationRequest(prompt="Detect")) is result
    assert delays == [15]


def test_benchmark_does_not_retry_other_service_errors(monkeypatch):
    delays = []

    def failed_request(request):
        raise gemini.GeminiServiceError("service error")

    monkeypatch.setattr(evaluate, "generate_rule", failed_request)
    monkeypatch.setattr(evaluate.time, "sleep", delays.append)
    with pytest.raises(gemini.GeminiServiceError, match="service error"):
        evaluate._generate_with_retries(gemini.GenerationRequest(prompt="Detect"))
    assert delays == []


@pytest.mark.skipif(importlib.util.find_spec("sigma") is None, reason="optional pySigma evaluation dependency")
def test_compiled_sigma_replay_measures_labeled_events():
    rule = DetectionRule.model_validate(
        parse_rule("alert on network_connection count >= 2 within 5m").to_dict()
    )
    with (ROOT / "evaluation/network_logs.json").open() as handle:
        logs = [LogEntry.model_validate(row) for row in json.load(handle)]
    result = replay_sigma(compile_rule(rule), logs)
    assert (result.true_positives, result.false_positives, result.false_negatives, result.true_negatives) == (10, 7, 3, 9)
    assert result.precision == pytest.approx(10 / 17)
    assert result.recall == pytest.approx(10 / 13)

    rule.threshold.operator = "gt"
    assert replay_sigma(compile_rule(rule), logs).false_negatives == 7


@pytest.mark.skipif(importlib.util.find_spec("sigma") is None, reason="optional pySigma evaluation dependency")
@pytest.mark.parametrize(
    ("source", "expected"),
    [("internal_ip", (0, 1, 1, 0)), ("external_ip", (1, 0, 0, 1))],
)
def test_compiled_sigma_replay_respects_lab_source_categories(source, expected):
    rule = DetectionRule.model_validate(
        parse_rule("alert on network_connection count >= 1 within 5m from " + source).to_dict()
    )
    logs = [
        LogEntry.model_validate({
            "timestamp": "2026-01-01T00:00:00Z",
            "event_type": "network_connection",
            "fields": {"Protocol": "TCP", "SourceIp": address},
            "is_malicious": malicious,
        })
        for address, malicious in [("198.51.100.10", True), ("10.0.0.8", False)]
    ]
    result = replay_sigma(compile_rule(rule), logs)
    assert (result.true_positives, result.false_positives, result.false_negatives, result.true_negatives) == expected
