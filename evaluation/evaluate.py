import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from backend.gemini import GeminiRateLimitError, GenerationRequest, GenerationResult, generate_rule
from backend.models import DetectionRule, LogEntry
from backend.parser import parse_rule
from backend.semantic import validate_rule
from evaluation.replay import replay_sigma


DATA_DIR = Path(__file__).parent
MODES = ("free_text", "schema", "verified")


def _generate_with_retries(request: GenerationRequest) -> GenerationResult:
    for delay in (15, 30, 60):
        try:
            return generate_rule(request)
        except GeminiRateLimitError:
            print("Model capacity or quota limit; retrying in {} seconds.".format(delay), file=sys.stderr, flush=True)
            time.sleep(delay)
    return generate_rule(request)


def _signature(rule: DetectionRule) -> Dict[str, Any]:
    data = rule.model_dump(mode="json", exclude={"name", "description"})
    data["conditions"] = sorted(data["conditions"], key=lambda item: json.dumps(item, sort_keys=True))
    return data


def load_benchmark(path: Path) -> List[Dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        cases = json.load(handle)
    identifiers = set()
    for case in cases:
        if case["id"] in identifiers:
            raise ValueError("Duplicate benchmark ID: {}".format(case["id"]))
        identifiers.add(case["id"])
        if case["valid"]:
            rule = DetectionRule.model_validate(parse_rule(case["expected_dsl"]).to_dict())
            issues = validate_rule(rule)
            if issues:
                raise ValueError("Invalid benchmark reference {}: {}".format(case["id"], issues))
    return cases


def run_benchmark(cases: Sequence[Dict[str, Any]], cache_root: Optional[Path] = None) -> Dict[str, Any]:
    results = []
    previous_cache = os.environ.get("GEMINI_CACHE_DIR")
    try:
        for case in cases:
            for mode in MODES:
                if cache_root is not None:
                    os.environ["GEMINI_CACHE_DIR"] = str(cache_root / mode)
                result = _generate_with_retries(GenerationRequest(prompt=case["prompt"], mode=mode))
                expected = None
                if case["valid"]:
                    expected = DetectionRule.model_validate(parse_rule(case["expected_dsl"]).to_dict())
                accurate = (
                    bool(result.verified and result.ast and expected and _signature(result.ast) == _signature(expected))
                    if case["valid"] else not result.verified
                )
                replay = None
                if case.get("logs") and result.sigma:
                    with (DATA_DIR / case["logs"]).open(encoding="utf-8") as handle:
                        logs = [LogEntry.model_validate(item) for item in json.load(handle)]
                    replay = replay_sigma(result.sigma, logs).model_dump(mode="json")
                results.append({
                    "id": case["id"],
                    "expected_valid": case["valid"],
                    "mode": mode,
                    "task_accurate": accurate,
                    "result": result.model_dump(mode="json"),
                    "sigma_replay": replay,
                })
                print(
                    "Completed {}/{}: {} ({})".format(len(results), len(cases) * len(MODES), case["id"], mode),
                    file=sys.stderr, flush=True,
                )
    finally:
        if previous_cache is None:
            os.environ.pop("GEMINI_CACHE_DIR", None)
        else:
            os.environ["GEMINI_CACHE_DIR"] = previous_cache
    summary = summarize(results)
    if cache_root is not None:
        for mode in MODES:
            usage_file = cache_root / mode / "usage.jsonl"
            usage = []
            if usage_file.exists():
                with usage_file.open(encoding="utf-8") as handle:
                    usage = [json.loads(line) for line in handle if line.strip()]
            elif any(item["result"]["attempts"] for item in results if item["mode"] == mode):
                raise RuntimeError("Missing usage log for {} mode: {}".format(mode, usage_file))
            uncached = [item for item in usage if not item["cached"]]
            summary[mode]["recorded_model_calls"] = len(uncached)
            summary[mode]["recorded_token_totals"] = {
                field: (
                    sum(item[field] for item in uncached)
                    if all(item[field] is not None for item in uncached) else None
                )
                for field in ("prompt_tokens", "completion_tokens")
            }
    return {
        "provider": os.environ.get("GEMINI_PROVIDER", "vertex").strip().lower(),
        "model": os.environ.get("GEMINI_MODEL", "").strip(),
        "cases": len(cases),
        "summary": summary,
        "results": results,
    }


def _rate(numerator: int, denominator: int) -> Optional[float]:
    return numerator / denominator if denominator else None


def summarize(results: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    summary = {}
    for mode in MODES:
        group = [item for item in results if item["mode"] == mode]
        initial = [item["result"]["attempts"][0] for item in group if item["result"]["attempts"]]
        negatives = [
            item["result"]["attempts"][0]
            for item in group if not item["expected_valid"]
            and item["result"]["attempts"]
            and item["result"]["attempts"][0]["syntax_valid"]
            and not any(
                error["error_code"] == "unsupported_request"
                for error in item["result"]["attempts"][0]["errors"]
            )
        ]
        attempts = [attempt for item in group for attempt in item["result"]["attempts"]]
        token_totals = {}
        for field in ("prompt_tokens", "completion_tokens"):
            token_totals[field] = (
                sum(attempt[field] for attempt in attempts if not attempt["cached"])
                if all(attempt[field] is not None for attempt in attempts if not attempt["cached"])
                else None
            )
        summary[mode] = {
            "cases": len(group),
            "initial_syntax_pass_rate": _rate(sum(item["syntax_valid"] for item in initial), len(initial)),
            "initial_syntax_denominator": len(initial),
            "input_rejections": sum(
                any(error["error_code"] == "unsupported_action" for error in item["result"].get("errors", []))
                for item in group
            ),
            "initial_semantic_error_catch_rate": _rate(
                sum(not item["semantic_valid"] for item in negatives), len(negatives)
            ),
            "initial_semantic_catch_denominator": len(negatives),
            "task_accuracy": _rate(sum(item["task_accurate"] for item in group), len(group)),
            "compile_rate": _rate(sum(bool(item["result"]["sigma"]) for item in group), len(group)),
            "repair_success_by_retry": {
                str(retry): {
                    "attempted": sum(
                        item["expected_valid"] and len(item["result"]["attempts"]) > retry
                        for item in group
                    ),
                    "succeeded": sum(
                        item["expected_valid"] and item["task_accurate"]
                        and len(item["result"]["attempts"]) > retry
                        and item["result"]["attempts"][retry]["semantic_valid"]
                        for item in group
                    ),
                }
                for retry in (1, 2, 3)
            },
            "uncached_token_totals": token_totals,
            "cache_hits": sum(attempt["cached"] for attempt in attempts),
        }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the same labeled benchmark for all generation modes.")
    parser.add_argument("--benchmark", type=Path, default=DATA_DIR / "benchmark.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, help="Separate cache directory per mode; start with an empty directory for a fresh comparison.")
    args = parser.parse_args()
    report = run_benchmark(load_benchmark(args.benchmark), cache_root=args.cache_root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
