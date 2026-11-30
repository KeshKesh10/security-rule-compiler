# Security Detection Rule Compiler

Backend foundation for the CS415 security detection rule compiler. It accepts a
validated AST contract from the DSL parser, applies semantic checks, compiles
supported rules to Sigma YAML, and evaluates rules against labeled sample logs.
Simulation output is synthetic and is not evidence of real-world detection
performance.

## Team responsibilities

- Rakesh Barker: backend, semantic validation, Sigma compilation, simulation,
  and API.
- Owynn Brown: DSL grammar, lexer, parser, AST, and React frontend.

## Setup

Requires Python 3.9 or newer.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Run the API and tests from the repository root:

```sh
uvicorn backend.main:app --reload
pytest
```

The interactive API schema is available at `http://127.0.0.1:8000/docs`.

## Parser/backend AST contract

The parser should pass its AST as JSON with this shape:

```json
{
  "name": "Suspicious outbound connection",
  "description": "Detects connections to a test network.",
  "event_type": "network_connection",
  "conditions": [
    {"field": "DestinationIp", "operator": "cidr", "value": "203.0.113.0/24"},
    {"field": "DestinationPort", "operator": "eq", "value": 443}
  ],
  "threshold": {"count": 3, "window_seconds": 300}
}
```

`threshold` is optional. Conditions are ANDed. Supported event types and
fields are defined in `backend/semantic.py`; operators are `eq`, `neq`,
`contains`, `startswith`, `endswith`, `in`, `cidr`, `gt`, `gte`, `lt`, and
`lte`. IP fields accept only `eq`, `neq`, or `cidr`. Threshold windows are
limited to 1–86400 seconds.

## API

- `POST /api/rules/validate`: returns `valid` and structured semantic errors.
- `POST /api/rules/compile`: validates first, then returns deterministic Sigma
  YAML. Threshold rules return a two-document YAML stream (base rule and
  correlation rule).
- `POST /api/rules/simulate`: accepts a rule and optional labeled `logs`;
  omitted logs use the deterministic sample dataset.
- `GET /api/logs/sample`: returns the sample labeled logs.

Example validation request:

```sh
curl -X POST http://127.0.0.1:8000/api/rules/validate \
  -H 'Content-Type: application/json' \
  -d '{"name":"Test","event_type":"network_connection","conditions":[{"field":"DestinationPort","operator":"eq","value":443}]}'
```

## Integration boundary and limitations

The repository did not contain the DSL, parser, or AST implementation when
this backend was added. No replacement parser is included. Owynn should map
parser output to the JSON contract above; once the grammar and parser are
available, Gemini DSL generation and its parser-driven repair loop can be
connected and tested end to end. Gemini credentials and generation are not
configured in this version.

The Sigma output uses a limited Windows log-source mapping and supports only
the fields/operators listed above. Correlation counts are not grouped by a
field. The simulator operates only on caller-supplied or bundled synthetic
logs and must not be interpreted as production monitoring.
