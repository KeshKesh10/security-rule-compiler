# Security Detection Rule Compiler

Our CS415 project checks security detection rules and compiles them to Sigma
YAML. Users can write a rule in our domain-specific language (DSL) or ask
Gemini to draft one. The parser creates an abstract syntax tree (AST), which
the backend checks before compilation.

- **Rakesh:** backend, validation, Sigma compilation, simulation, and Gemini.
- **Owynn:** frontend, DSL grammar, lexer, parser, and AST.

## What you need

- Python 3.9 or newer
- Node.js 20 or newer and npm
- Two terminals, starting in the project root
- Optional: Gemini credentials for generating rules from descriptions

The commands below are for macOS or Linux. Gemini is not needed for manual
rules or simulation.

## Run the app

**Terminal 1: backend**

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

The backend runs at `http://127.0.0.1:8000`; its API documentation is at
`http://127.0.0.1:8000/docs`.

**Terminal 2: frontend (Vite)**

```sh
cd frontend
npm ci
npm run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

Open `http://127.0.0.1:5173`. Vite runs the frontend; there is no separate
frontend server. Keep both terminals open and press **Ctrl+C** in each to stop.
After the first setup, activate `.venv` and run Uvicorn in Terminal 1; run
`npm run dev -- --host 127.0.0.1 --port 5173 --strictPort` in `frontend` in
Terminal 2.

If those ports are in use, run Uvicorn with `--port 8001` and start Vite from
`frontend` with:

```sh
VITE_API_URL=http://127.0.0.1:8001 npm run dev -- --host 127.0.0.1 --port 5174 --strictPort
```

Then open `http://127.0.0.1:5174`. Restart Vite after changing `VITE_API_URL`.
Use `localhost` or `127.0.0.1`; LAN addresses are not in the API's CORS
allowlist.

## Live test examples

Enter each example separately in **Rule Editor**. These do not require Gemini.

**Accepted:**

```text
alert on network_connection count >= 2 within 5m
```

Click **Validate**, open **Generated AST**, and click **Compile Sigma**. The
rule looks for at least two TCP network connections within five minutes. Click
**Run simulation** to test it against four synthetic sample logs.

**Rejected by validation:**

```text
alert on network_connection count >= 2 within 0m
```

Click **Validate**. The rule parses, but the diagnostic says the window must
be between 1 and 86400 seconds. It cannot be compiled.

**Rejected by the parser:**

```text
alert on network_connection count >= within 5m
```

Click **Validate**. The parser reports that the count after `>=` is missing.

## Gemini example

After completing the setup below, enter this in **Gemini Rule Generation**:

```text
Alert when there are at least two TCP network connections within five minutes.
```

Click **Generate rule**, review the proposed DSL and Sigma preview, and choose
**Use this rule** or **Discard**. Gemini can produce an incorrect rule;
validation does not confirm that it matches your intent. Requests may incur
charges. Do not enter confidential data.

### Optional Gemini setup

If you do not have a `.env` file, copy the example from the project root:

```sh
cp config/.env.example .env
```

Do not overwrite an existing `.env` or commit credentials.

- **Vertex AI:** Set `GEMINI_PROVIDER=vertex`, `GOOGLE_CLOUD_PROJECT`,
  `GOOGLE_CLOUD_LOCATION`, and `GEMINI_MODEL` in `.env`. Enable Vertex AI,
  grant access, and configure application default credentials, for example
  with `gcloud auth application-default login`.
- **Google AI Studio:** Set `GEMINI_PROVIDER=gemini` and `GEMINI_API_KEY` in
  `.env`. This uses the Gemini Developer API, not Vertex AI.

The backend does not load `.env` automatically. Before starting it, activate
`.venv` and load your trusted local file:

```sh
source .venv/bin/activate
set -a
source .env
set +a
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Responses and token usage are cached locally and may contain sensitive data;
do not commit the cache.

## Tests and evaluation

From the project root, with `.venv` activated:

```sh
python -m pytest
npm --prefix frontend test
npm --prefix frontend run build
```

The Sigma replay tests require Python 3.11+ and
`evaluation/requirements.txt`. To run the live benchmark, configure Vertex,
then use a Python 3.11+ environment:

```sh
python3.11 -m venv .venv-eval
source .venv-eval/bin/activate
python -m pip install -r evaluation/requirements.txt
set -a
source .env
set +a
python -m evaluation.evaluate --cache-root .cache/evaluation/my-run \
  --output .cache/evaluation/my-run/results.json
```

The benchmark has 30 prompts across three modes and can make up to 180 model
calls before cache hits. It may incur charges. Use a new empty cache root for
a fresh comparison; resume the same root only with the same provider, model,
and benchmark. The output and cache can contain prompts and responses.

## DSL grammar

```ebnf
rule        ::= "alert" "on" event_id "count" comparison integer "within" time_window ["from" source] EOF
comparison  ::= ">" | ">=" | "<" | "<=" | "=" | "==" | "!="
event_id    ::= "ssh_failed_login" | "network_connection" | "process_creation" | "file_access"
time_window ::= integer ("ms" | "s" | "m" | "h" | "d")
source      ::= "internal_ip" | "external_ip"
integer     ::= digit+
```

Counts must be positive and windows must be 1–86400 seconds. Millisecond
windows must be whole seconds. Source categories use the synthetic IPv4 lab
policy and are only valid for events with a supported source-IP field.

## Limitations

- The app creates detection rules; it does not block traffic or perform
  response actions. Some unsupported-action wording may still be missed.
- The fictional management network `10.10.0.0/24` produces a non-blocking
  warning, not network protection. Broad-rule checks are limited.
- `ssh_failed_login` matches authentication failures, not specifically SSH.
  Sigma mappings assume Windows logs and correlations are not grouped.
- The frontend sample and 29-event replay use synthetic logs. They do not
  establish real-world detection performance.

See the [technical report](TECHNICAL_REPORT.md) for the architecture,
evaluation results, and further limitations.

## AI tool disclosure

We used generative AI assistance to help inspect and modify code, tests, and
documentation, and to identify potential issues. Our team is responsible for
reviewing, testing, and validating the work we submit. The optional Gemini
feature is separate from the AI assistance used during development.
