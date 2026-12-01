from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .compiler import compile_rule
from .gemini import (
    GeminiConfigurationError,
    GeminiServiceError,
    GenerationRequest,
    GenerationResult,
    generate_rule,
)
from .lexer import LexerError
from .models import (
    DetectionRule,
    SimulationRequest,
    SimulationResponse,
    ValidationIssue,
    ValidationResponse,
)
from .parser import ParseError, parse_rule
from .semantic import management_warnings, validate_rule
from .simulator import sample_logs, simulate

app = FastAPI(title="Security Rule Compiler API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


def syntax_issue(error: Exception) -> dict:
    return ValidationIssue(
        phase="syntax",
        error_code="syntax_error",
        code="syntax_error",
        field="rule",
        message=str(error),
        hint="Check the supported DSL grammar and the indicated position.",
    ).model_dump()


@app.exception_handler(RequestValidationError)
async def request_validation_error(request, error: RequestValidationError):
    issues = [
        ValidationIssue(
            phase="input",
            error_code=str(item["type"]),
            code=str(item["type"]),
            field=".".join(str(part) for part in item["loc"]),
            message=item["msg"],
            hint="Provide a value matching the API schema.",
        ).model_dump()
        for item in error.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": {"message": "Invalid request.", "errors": issues}})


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
            "errors": [syntax_issue(error)],
            "warnings": [],
        }

    backend_rule = DetectionRule.model_validate(ast_rule.to_dict())
    errors = validate_rule(backend_rule)
    return {
        "valid": not errors,
        "ast": ast_rule.to_dict(),
        "sigma": None,
        "errors": [error.model_dump() for error in errors],
        "warnings": [warning.model_dump() for warning in management_warnings(backend_rule)] if not errors else [],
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
                "errors": [syntax_issue(error)],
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
    return {
        "ast": ast_rule.to_dict(),
        "sigma": compile_rule(backend_rule),
        "warnings": [warning.model_dump() for warning in management_warnings(backend_rule)],
    }


@app.post("/api/rules/validate", response_model=ValidationResponse)
def validate(rule: DetectionRule) -> ValidationResponse:
    errors = validate_rule(rule)
    return ValidationResponse(
        valid=not errors, errors=errors,
        warnings=management_warnings(rule) if not errors else [],
    )


@app.post("/api/rules/generate", response_model=GenerationResult)
def generate_detection_rule(request: GenerationRequest) -> GenerationResult:
    try:
        return generate_rule(request)
    except (GeminiConfigurationError, GeminiServiceError, OSError) as error:
        raise HTTPException(status_code=503, detail={"message": str(error)}) from error


@app.post("/api/rules/compile")
def compile_detection_rule(rule: DetectionRule) -> Dict[str, Any]:
    errors = validate_rule(rule)
    if errors:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Rule failed semantic validation.",
                "errors": [error.model_dump() for error in errors],
            },
        )
    return {
        "sigma": compile_rule(rule),
        "warnings": [warning.model_dump() for warning in management_warnings(rule)],
    }


@app.post("/api/rules/simulate", response_model=SimulationResponse)
def simulate_detection_rule(request: SimulationRequest) -> SimulationResponse:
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
    return SimulationResponse(
        **simulate(request.rule, logs).model_dump(),
        warnings=management_warnings(request.rule),
    )


@app.get("/api/logs/sample")
def get_sample_logs() -> List[Dict[str, object]]:
    return [log.model_dump(mode="json") for log in sample_logs()]
