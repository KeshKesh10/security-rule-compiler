# Security Detection Rule Compiler

CS415 security detection rule compiler. It parses a small DSL or generates a
rule with Vertex AI, validates a canonical AST, compiles supported rules to
Sigma YAML, and evaluates rules against labeled sample logs.
Simulation output is synthetic and is not evidence of real-world detection
performance. See [the technical report](TECHNICAL_REPORT.md).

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

To start the frontend in a second terminal:

```sh
cd frontend
npm ci
npm run dev
```

Open `http://localhost:5173`. Run frontend tests with `npm test` and create a
production build with `npm run build`. The frontend defaults to the API on
port 8000. If the API is on another port, set `VITE_API_URL` when starting
the frontend, for example `VITE_API_URL=http://127.0.0.1:8001 npm run dev`.
Restart the frontend after changing this setting.
Local frontend origins on ports 5173 and 5174 are allowed by the API; for a
second frontend instance, use `npm run dev -- --port 5174`.
Use `localhost` or `127.0.0.1` in the browser: LAN IP addresses are not
included in the API's default CORS allowlist.

For example, with the API running on port 8001, start a separate local
frontend from the repository root with:

```sh
VITE_API_URL=http://127.0.0.1:8001 npm --prefix frontend run dev -- --port 5174
```

Open `http://127.0.0.1:5174`, enter a DSL rule and select **Compile Sigma**,
then select **Run simulation**. The simulation uses four synthetic sample logs;
generated rules should be reviewed for intent before use.

### Demo walkthrough

1. Validate each input and expand **Generated AST**:
   - `alert on network_connection count >= 2 within 5m`
   - `alert on process_creation count > 3 within 1m`
   - `alert on ssh_failed_login count = 2 within 10m`
2. Compile the first rule to Sigma YAML and run the sample simulation.
3. Validate `alert on network_connection count >= 2 within 0m` to show a
   semantic diagnostic and confirm it cannot be compiled.
4. Optionally request a Gemini draft and review its request, DSL, and Sigma
   before choosing **Use this rule**. Gemini requests may incur charges.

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
  "threshold": {"count": 3, "window_seconds": 300, "operator": "gte"}
}
```

`threshold` is optional. Conditions are ANDed. Supported event types and
fields are defined in `backend/semantic.py`; operators are `eq`, `neq`,
`contains`, `startswith`, `endswith`, `in`, `cidr`, `gt`, `gte`, `lt`, and
`lte`. IP fields accept only `eq`, `neq`, or `cidr`. Threshold windows are
limited to 1–86400 seconds. The threshold `operator` can be `gt`, `gte`,
`lt`, `lte`, `eq`, or `neq`; it defaults to `gte` for existing API clients.

## API

- `POST /api/rules/validate`: returns `valid` and structured semantic errors.
- `POST /api/rules/compile`: validates first, then returns deterministic Sigma
  YAML. Threshold rules return a two-document YAML stream (base rule and
  correlation rule).
- `POST /api/rules/simulate`: accepts a rule and optional labeled `logs`;
  omitted logs use the deterministic sample dataset.
- `POST /api/rules/generate`: accepts `{"prompt": "...", "mode": "verified"}`;
  modes are `free_text`, `schema`, and `verified`. All successful outputs are
  semantically checked before compilation; `verified` allows up to three
  additional repair attempts. An explicit unsupported response stops repairs
  and returns an `unsupported_request` diagnostic without a rule. Schema mode
  asks for a JSON response with `status` and a nullable `rule`, so the model can
  explicitly decline instead of being forced to produce an AST. A narrow
  preflight check rejects some explicit response-action phrases before calling
  Gemini; these responses contain `errors` and no `attempts`. The frontend's
  Gemini form uses `verified` mode and displays validation diagnostics or a
  review of the request, proposed DSL, and Sigma preview. Choose "Use this rule"
  to place the draft in the editor and display its AST and output, or discard it.
- `GET /api/logs/sample`: returns the sample labeled logs.

Validation, compilation, generation and simulation responses include a
`warnings` list for valid rules. Warnings are non-blocking and separate from
validation errors; the frontend displays them alongside the rule.

Example validation request:

```sh
curl -X POST http://127.0.0.1:8000/api/rules/validate \
  -H 'Content-Type: application/json' \
  -d '{"name":"Test","event_type":"network_connection","conditions":[{"field":"DestinationPort","operator":"eq","value":443}]}'
```

## Gemini configuration

For a Google AI Studio key, open the ignored local `.env`, set
`GEMINI_PROVIDER=gemini`, and put the key after `GEMINI_API_KEY=`.
Do not paste the key into chat or commit it. This selects the **Gemini
Developer API**, not Vertex AI, and does not by itself satisfy a Vertex-specific
grading requirement.

For Vertex AI, set `GEMINI_PROVIDER=vertex` and set the project, region and
model in the ignored local `.env`, using
[`config/.env.example`](config/.env.example) as a template. Install Google
Cloud application default credentials separately (for example with
`gcloud auth application-default login`), enable Vertex AI, and grant the
appropriate project permissions. The app does not load `.env` automatically;
in a shell, export the trusted local file before starting the API:

```sh
set -a
source .env
set +a
uvicorn backend.main:app
```

The `API_HOST` and `API_PORT` entries are examples, not automatically consumed
by the application; pass `--host` and `--port` to Uvicorn if needed.
Requests can incur cloud charges. Responses are cached locally in
`.cache/gemini/`, with token usage in `usage.jsonl`; both may contain sensitive
information. Do not send confidential prompts or commit cache files. The cache
location can be changed with `GEMINI_CACHE_DIR`, which should remain private
and outside version control.

## Evaluation

The benchmark has 30 labeled prompts: 18 supported and 12 unsupported.
Running all three modes can make up to 180 model calls before cache hits.
After approving the cost and configuring the desired provider, use Python 3.11
or newer. Use Vertex for the Vertex-specific evaluation:

```sh
set -a
source .env
set +a
python3.11 -m venv .venv-eval
source .venv-eval/bin/activate
python -m pip install -r evaluation/requirements.txt
python -m evaluation.evaluate --cache-root .cache/evaluation/my-run \
  --output .cache/evaluation/my-run/results.json
```

Keep the evaluation environment and output outside version control; the output
contains prompts and model responses and identifies the provider and model.
Use a new empty cache root for each fresh run. The cache root separates modes,
preventing free-text and verified mode from sharing responses; resume that
root only with the same provider, model, and benchmark. Syntax pass rate
uses only cases that reached the model; a valid schema-mode unsupported
envelope counts as syntactically valid. Semantic catch rate uses initially
parseable rule responses to unsupported prompts, excluding explicit unsupported
responses, and reports its denominator; it is not a measure of detecting all
unsupported requests. Accuracy compares the generated canonical AST to each reference, or
requires rejection for unsupported requests. Repair results report attempts and
correct successes per retry on supported prompts. Token totals count uncached
calls, and are null when an uncached response lacks usage data. Cached calls
retain their original token counts in the per-attempt records.
When `--cache-root` is used, recorded token totals and completed model
responses are also summed from the per-mode usage logs, including successful
calls from earlier interrupted runs in that cache root. Missing token metadata
makes the corresponding total null. These are token counts, not billed costs;
failed requests are not included and may lack usage data.

If a run stops on a 429 capacity or quota error, no final report is written.
The benchmark retries a rate-limited request up to three times, waiting 15, 30
and 60 seconds; persistent errors stop the run. Progress is printed per case
and mode. If it stops, wait and retry the same command; successful responses
remain cached and can be reused. The report's per-run uncached token totals
exclude requests charged during an earlier interrupted run. Recorded totals
include logged uncached requests in the selected mode-specific cache root.

The included 29-event synthetic dataset is replayed against compiled Sigma
for one benchmark case. Run the replay and mock-based generation tests without
calling Vertex using `pytest tests/test_evaluation.py tests/test_gemini.py`.
It contains labeled attack and benign scenarios, including benign TCP bursts
and attacks outside the reference rule. It is not representative production
data. See the [technical report](TECHNICAL_REPORT.md) for live results.

## Limitations

`internal_ip` means the RFC 1918 IPv4 ranges in this synthetic lab;
`external_ip` is their IPv4 complement, including reserved and non-public
addresses. Neither category covers IPv6. The fictional management network is
`10.10.0.0/24`. Valid rules receive a non-blocking warning when any supported
source or destination IP field could match this range, including when that
field is unconstrained. IP conditions on the same field are considered
together; a field restricted to disjoint addresses does not trigger a warning.
Events without supported IP fields cannot be assessed by this policy. The
range is a fixed lab example, not protection for a real network; no traffic
is blocked. Python callers using `compile_rule` directly must call
`management_warnings` on a validated rule to obtain warnings.

The broad-rule checks reject wildcard-only patterns and CIDRs covering an
entire IP family, but do not establish that every accepted rule is selective.
The DSL's `ssh_failed_login` maps to authentication events with `Status` equal
to `failure`; it does not verify SSH specifically. Process and file DSL
events use nonempty field conditions rather than more specific filters.
There are no response actions, so the system cannot block or delete resources.

Validation checks supported syntax and safety constraints, not whether an LLM
faithfully followed the user's intent. A syntactically valid but unrelated rule
can pass. The phrase-based preflight check is deliberately limited: it can
miss other wordings or reject a detection-only request mentioning an action.
The frontend requires a person to confirm a generated draft, but this
is not proof of intent equivalence and does not apply to direct API clients.
The latest benchmark rejected its 12 unsupported prompts in all three modes,
but that small fixed set does not establish accuracy on other requests.

The Sigma output uses a limited Windows log-source mapping and supports only
the fields/operators listed above. Correlation counts are not grouped by a
field (`group-by: []`). The simulator evaluates observed event windows and
labels the matching events in each qualifying window; it does not detect
empty windows. It operates only on caller-supplied or bundled synthetic logs
and must not be interpreted as production monitoring. Sigma correlation
support depends on the consuming tool and backend.

## Detection DSL

The parser is a dependency-free recursive-descent implementation in
`backend/lexer.py` and `backend/parser.py`. It produces
`backend/ast_nodes.py` dataclasses and maps that AST to Rakesh's Pydantic
backend contract.

```ebnf
rule       ::= "alert" "on" event_id "count" comparison integer "within" time_window ["from" source] EOF
comparison ::= ">" | ">=" | "<" | "<=" | "=" | "==" | "!="
event_id   ::= "ssh_failed_login" | "network_connection" | "process_creation" | "file_access"
time_window ::= integer ("ms" | "s" | "m" | "h" | "d")
source     ::= "internal_ip" | "external_ip"
integer    ::= digit+
```

Supported examples:

```text
alert on ssh_failed_login count > 5 within 60s
alert on ssh_failed_login count >= 10 within 5m
alert on network_connection count < 3 within 2h
```

Millisecond windows must be exact whole seconds: `2000ms` is accepted, but
`60ms` is rejected. Source clauses use the lab policy described above and
are rejected by semantic validation for event types without `SourceIp`. The parser also rejects
unknown events, unsupported operators, malformed input, and trailing tokens.
Semantic validation remains in `backend/semantic.py`.

Parser AST example:

```json
{
  "name": "Detect ssh failed login",
  "description": "DSL-generated detection rule.",
  "event_type": "authentication",
  "conditions": [
    {"field": "Status", "operator": "eq", "value": "failure"}
  ],
  "threshold": {"count": 5, "window_seconds": 60, "operator": "gt"}
}
```

Run the language tests with `pytest tests/test_language.py`.

## DSL API integration

- `POST /api/rules/dsl/validate` with `{"rule": "..."}`
- `POST /api/rules/dsl/compile` with `{"rule": "..."}`

Validation returns `valid`, `ast`, `sigma`, and structured `errors`. Compile
returns `ast` and generated Sigma YAML or a structured 422 response. The AST
JSON contract remains the interface used by Rakesh's semantic analyzer and
Sigma compiler.
