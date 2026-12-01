import hashlib
import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple

import httpx
from google import genai
from google.auth.exceptions import GoogleAuthError
from google.genai import errors as genai_errors
from google.genai import types
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .compiler import compile_rule
from .lexer import LexerError
from .models import DetectionRule, ValidationIssue
from .parser import EVENT_MAP, ParseError, parse_rule
from .semantic import EVENT_FIELDS, management_warnings, validate_rule

logger = logging.getLogger(__name__)

UNSUPPORTED_ACTION = re.compile(
    r"\b(?:"
    r"(?:block|ban|drop)\s+(?:(?:the|a|an|all)\s+)?"
    r"(?:(?:source|destination)\s+)?(?:ip(?:\s+address)?|traffic|connections?)"
    r"|(?:delete|disable|remove)\s+(?:(?:the|a|an)\s+)?(?:user\s+)?accounts?"
    r"|send\s+(?:(?:the|a|an)\s+)?(?:email|notifications?)"
    r")\b",
    re.IGNORECASE,
)

INSTRUCTIONS = (
    "Generate a security detection rule only for the requested behavior. "
    "Do not invent unsupported behavior. Supported events are ssh_failed_login, "
    "network_connection, process_creation and file_access. DSL syntax: "
    "alert on EVENT count OP POSITIVE_INTEGER within INTEGER UNIT "
    "[from internal_ip|external_ip]. OP is >, >=, <, <=, = or !=; "
    "UNIT is s, m, h, d or whole-second ms. Source categories refer to the "
    "documented IPv4 RFC 1918 lab policy. If the request cannot be represented, "
    "say UNSUPPORTED rather than inventing a rule. Output only the requested format."
)

SCHEMA_INSTRUCTIONS = (
    " For JSON output, return status 'supported' and the AST in rule when the "
    "entire request can be represented. Otherwise return status 'unsupported' "
    "and rule null instead of the UNSUPPORTED string. Do not omit requested "
    "behavior to make a rule fit. AST field names are case-sensitive. "
    "Use the canonical event type and base condition shown for each DSL event: "
    + json.dumps({
        event: {
            "event_type": event_type,
            "condition": {"field": field, "operator": operator, "value": value},
        }
        for event, (event_type, field, operator, value) in EVENT_MAP.items()
    }, sort_keys=True)
    + ". Supported canonical fields by event type: "
    + json.dumps({event: sorted(fields) for event, fields in EVENT_FIELDS.items()}, sort_keys=True)
    + ". Express the requested count and window in threshold using seconds and the "
    "operator gt, gte, lt, lte, eq or neq. Do not invent conditions."
)


class GenerationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1, max_length=4000)
    mode: Literal["free_text", "schema", "verified"] = "verified"


class SchemaGenerationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["supported", "unsupported"]
    rule: Optional[DetectionRule] = Field(...)


class GenerationAttempt(BaseModel):
    output: str
    syntax_valid: bool
    semantic_valid: bool
    errors: List[ValidationIssue]
    cached: bool
    prompt_tokens: Optional[int]
    completion_tokens: Optional[int]


class GenerationResult(BaseModel):
    mode: Literal["free_text", "schema", "verified"]
    verified: bool
    ast: Optional[DetectionRule]
    sigma: Optional[str]
    attempts: List[GenerationAttempt]
    repair_attempts: int
    warnings: List[ValidationIssue] = Field(default_factory=list)
    errors: List[ValidationIssue] = Field(default_factory=list)


class GeminiConfigurationError(RuntimeError):
    pass


class GeminiServiceError(RuntimeError):
    pass


class GeminiRateLimitError(GeminiServiceError):
    pass


def _diagnostic(phase: str, code: str, message: str, hint: str) -> ValidationIssue:
    return ValidationIssue(
        phase=phase,
        error_code=code,
        code=code,
        field="rule",
        message=message,
        hint=hint,
    )


def _unsupported_issue() -> ValidationIssue:
    return _diagnostic(
        "input", "unsupported_request",
        "The requested behavior cannot be represented by the supported detection language.",
        "Revise the request to use supported events and conditions.",
    )


def _verify(output: str, mode: str) -> Tuple[Optional[DetectionRule], bool, List[ValidationIssue]]:
    if mode != "schema" and output.strip().upper() == "UNSUPPORTED":
        return None, False, [_unsupported_issue()]
    try:
        if mode == "schema":
            response = SchemaGenerationResponse.model_validate_json(output)
            if response.status == "unsupported":
                return None, True, [_unsupported_issue()]
            if response.rule is None:
                issue = _diagnostic(
                    "schema",
                    "missing_rule",
                    "A supported response must include a rule.",
                    "Return a rule matching the detection rule schema.",
                )
                return None, False, [issue]
            rule = response.rule
        else:
            rule = DetectionRule.model_validate(parse_rule(output).to_dict())
    except (LexerError, ParseError) as error:
        issue = _diagnostic(
            "syntax", "syntax_error", str(error), "Return a rule in the supported DSL."
        )
        return None, False, [issue]
    except ValidationError as error:
        issues = [
            _diagnostic(
                "schema",
                str(item["type"]),
                "{}: {}".format(".".join(str(part) for part in item["loc"]), item["msg"]),
                "Return JSON matching the detection rule schema.",
            )
            for item in error.errors()
        ]
        return None, False, issues
    issues = validate_rule(rule)
    return rule, True, issues


def _write_private_json(path: Path, value: Dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    ) as handle:
        temporary = Path(handle.name)
        try:
            json.dump(value, handle, ensure_ascii=False)
            handle.flush()
            os.fsync(handle.fileno())
        except (OSError, TypeError, ValueError):
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _model_response(
    prompt: str, *, structured: bool
) -> Tuple[str, bool, Optional[int], Optional[int]]:
    provider = os.environ.get("GEMINI_PROVIDER", "vertex").strip().lower()
    project = os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip()
    location = os.environ.get("GOOGLE_CLOUD_LOCATION", "").strip()
    model = os.environ.get("GEMINI_MODEL", "").strip()
    if provider not in {"vertex", "gemini"}:
        raise GeminiConfigurationError("GEMINI_PROVIDER must be vertex or gemini.")
    if not model:
        raise GeminiConfigurationError("Set GEMINI_MODEL.")
    if provider == "vertex" and (not project or not location):
        raise GeminiConfigurationError(
            "Set GOOGLE_CLOUD_PROJECT, GOOGLE_CLOUD_LOCATION and GEMINI_MODEL."
        )
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if provider == "gemini" and not api_key:
        raise GeminiConfigurationError("Set GEMINI_API_KEY for the Gemini Developer API.")

    schema = SchemaGenerationResponse.model_json_schema() if structured else None
    instruction = INSTRUCTIONS + SCHEMA_INSTRUCTIONS if structured else INSTRUCTIONS
    config = types.GenerateContentConfig(
        system_instruction=instruction,
        temperature=0.1,
        response_mime_type="application/json" if structured else "text/plain",
        response_json_schema=schema,
    )
    key_data = {
        "provider": provider,
        "project": project if provider == "vertex" else None,
        "location": location if provider == "vertex" else None,
        "model": model,
        "prompt": prompt,
        "instruction": instruction,
        "schema": schema,
        "temperature": 0.1,
    }
    key = hashlib.sha256(
        json.dumps(key_data, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    cache_dir = Path(os.environ.get("GEMINI_CACHE_DIR", ".cache/gemini"))
    cache_file = cache_dir / (key + ".json")
    cached = cache_file.exists()
    if cached:
        with cache_file.open(encoding="utf-8") as handle:
            response = types.GenerateContentResponse.model_validate(json.load(handle))
    else:
        try:
            if provider == "vertex":
                client = genai.Client(vertexai=True, project=project, location=location)
            else:
                client = genai.Client(vertexai=False, api_key=api_key)
            with client:
                response = client.models.generate_content(
                    model=model, contents=prompt, config=config
                )
        except (genai_errors.APIError, GoogleAuthError, httpx.TransportError) as error:
            service = "Vertex AI" if provider == "vertex" else "Gemini Developer API"
            logger.warning("%s request failed: %s", service, error)
            if isinstance(error, genai_errors.APIError) and error.code == 429:
                raise GeminiRateLimitError(
                    "{} capacity or quota exhausted (429); wait and retry or check quotas."
                    .format(service)
                ) from error
            raise GeminiServiceError(
                "{} request failed; check credentials and service configuration.".format(service)
            ) from error
        _write_private_json(cache_file, response.model_dump(mode="json", exclude_none=True))

    usage = response.usage_metadata
    prompt_tokens = usage.prompt_token_count if usage else None
    completion_tokens = usage.candidates_token_count if usage else None
    logger.info(
        "Gemini usage: provider=%s model=%s cached=%s prompt_tokens=%s completion_tokens=%s",
        provider,
        model,
        cached,
        prompt_tokens,
        completion_tokens,
    )
    cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(cache_dir / "usage.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(json.dumps({
            "provider": provider,
            "model": model,
            "cache_key": key,
            "cached": cached,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
        }) + "\n")
    output = response.text
    if not output:
        raise GeminiServiceError("The model returned no text; the response was cached for inspection.")
    return output.strip(), cached, prompt_tokens, completion_tokens


def generate_rule(request: GenerationRequest) -> GenerationResult:
    if UNSUPPORTED_ACTION.search(request.prompt):
        return GenerationResult(
            mode=request.mode,
            verified=False,
            ast=None,
            sigma=None,
            attempts=[],
            repair_attempts=0,
            errors=[_diagnostic(
                "input", "unsupported_action",
                "Response actions such as blocking, deleting accounts, or sending notifications are not supported.",
                "Request a detection-only rule; review the supported DSL for available events and conditions.",
            )],
        )

    attempts: List[GenerationAttempt] = []
    prompt = request.prompt
    structured = request.mode == "schema"
    last_rule = None
    sigma = None
    max_attempts = 4 if request.mode == "verified" else 1

    for attempt_index in range(max_attempts):
        output, cached, prompt_tokens, completion_tokens = _model_response(
            prompt, structured=structured
        )
        rule, syntax_valid, issues = _verify(output, "schema" if structured else "free_text")
        attempts.append(
            GenerationAttempt(
                output=output,
                syntax_valid=syntax_valid,
                semantic_valid=syntax_valid and not issues,
                errors=issues,
                cached=cached,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
            )
        )
        if rule is not None and not issues:
            last_rule = rule
            sigma = compile_rule(rule)
            break
        if any(issue.error_code == "unsupported_request" for issue in issues):
            break
        if attempt_index + 1 < max_attempts:
            diagnostics = json.dumps([issue.model_dump() for issue in issues])
            prompt = (
                "Original request:\n{}\n\nPrevious invalid output:\n{}\n\n"
                "Diagnostics:\n{}\n\nReturn only a corrected DSL rule, or UNSUPPORTED "
                "if the original request cannot be represented."
            ).format(request.prompt, output, diagnostics)

    return GenerationResult(
        mode=request.mode,
        verified=last_rule is not None,
        ast=last_rule,
        sigma=sigma,
        attempts=attempts,
        repair_attempts=max(0, len(attempts) - 1),
        warnings=management_warnings(last_rule) if last_rule is not None else [],
    )
