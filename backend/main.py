from typing import Dict, List

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from .compiler import compile_rule
from .lexer import LexerError
from .models import (
    DetectionRule,
    SimulationMetrics,
    SimulationRequest,
    ValidationResponse,
)
from .parser import ParseError, parse_rule
from .semantic import validate_rule
from .simulator import sample_logs, simulate

app = FastAPI(title="Security Rule Compiler API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.post("/api/rules/dsl/validate")
def validate_dsl(request: Dict[str, str]):
    rule_text = request.get("rule", "")
    try:
        ast_rule = parse_rule(rule_text)
    except (LexerError, ParseError) as error:
        return {
            "valid": False,
            "ast": None,
            "sigma": None,
            "errors": [{"code": "syntax_error", "field": "rule", "message": str(error)}],
        }

    backend_rule = DetectionRule.model_validate(ast_rule.to_dict())
    errors = validate_rule(backend_rule)
    return {
        "valid": not errors,
        "ast": ast_rule.to_dict(),
        "sigma": None,
        "errors": [error.model_dump() for error in errors],
    }


@app.post("/api/rules/dsl/compile")
def compile_dsl(request: Dict[str, str]):
    rule_text = request.get("rule", "")
    try:
        ast_rule = parse_rule(rule_text)
    except (LexerError, ParseError) as error:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "DSL syntax error.",
                "errors": [{"code": "syntax_error", "field": "rule", "message": str(error)}],
            },
        )

    backend_rule = DetectionRule.model_validate(ast_rule.to_dict())
    errors = validate_rule(backend_rule)
    if errors:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Rule failed semantic validation.",
                "errors": [error.model_dump() for error in errors],
            },
        )
    return {"ast": ast_rule.to_dict(), "sigma": compile_rule(backend_rule)}


@app.post("/api/rules/validate", response_model=ValidationResponse)
def validate(rule: DetectionRule) -> ValidationResponse:
    errors = validate_rule(rule)
    return ValidationResponse(valid=not errors, errors=errors)


@app.post("/api/rules/compile")
def compile_detection_rule(rule: DetectionRule) -> Dict[str, str]:
    errors = validate_rule(rule)
    if errors:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Rule failed semantic validation.",
                "errors": [error.model_dump() for error in errors],
            },
        )
    return {"sigma": compile_rule(rule)}


@app.post("/api/rules/simulate", response_model=SimulationMetrics)
def simulate_detection_rule(request: SimulationRequest) -> SimulationMetrics:
    errors = validate_rule(request.rule)
    if errors:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Rule failed semantic validation.",
                "errors": [error.model_dump() for error in errors],
            },
        )
    logs = request.logs if request.logs is not None else sample_logs()
    return simulate(request.rule, logs)


@app.get("/api/logs/sample")
def get_sample_logs() -> List[Dict[str, object]]:
    return [log.model_dump(mode="json") for log in sample_logs()]
