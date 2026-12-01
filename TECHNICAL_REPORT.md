# Technical report

## Architecture

Our frontend sends rules and verified-mode Gemini requests to the FastAPI
backend. A lexer and recursive-descent parser turn DSL rules into an AST, which
is mapped to the Pydantic `DetectionRule` format. The semantic analyzer checks
events, fields, operators, addresses, thresholds, windows, contradictions, and
selected broad conditions. The compiler checks the rule again before producing
Sigma YAML: a base rule and, for thresholds, a separate event-count correlation
rule. The simulator calculates event-level metrics on labeled logs. For the
separate evaluation replay, we use pySigma to evaluate the compiled output.

Vertex AI via `google-genai` has three modes: free-text DSL, schema-constrained
AST JSON, and DSL with up to three repair attempts after an initial failure.
Both generation formats are parsed or validated into the same Pydantic AST and
sent through the same semantic checks. An explicit `UNSUPPORTED` response
terminates DSL repair rather than being treated as invalid syntax. Schema mode
uses a response envelope that permits an explicit unsupported result without an
AST. These changes do not guarantee that the model will recognize every
unsupported request. Repair prompts include structured diagnostics. Each
returned response is cached locally, and available token counts and cache hits
are logged. An optional Gemini Developer API provider uses an AI Studio key;
it is separate from Vertex AI. See the [README](README.md) for setup.

A narrow phrase-based preflight rejects some explicit requests to block IPs or
traffic, delete accounts, or send notifications, before any model call. It
returns a structured diagnostic with no model attempt. It can miss other
wordings and may reject detection-only descriptions that mention these phrases;
it is not a general natural-language intent verifier.

## Design and limitations

The DSL deliberately supports a small set of event types, count comparisons,
whole-second windows and optional synthetic IPv4 source categories. This keeps
parsing and Sigma generation manageable but cannot represent arbitrary
security requests or response actions. Source classification uses RFC 1918
as internal and its IPv4 complement as external, not global routability. There
is a fictional protected-management range, `10.10.0.0/24`. For valid rules,
the analyzer warns when a supported source or destination IP field could
include that range, including when the field is unconstrained. The warning
does not block compilation, generation or simulation. Events without supported
IP fields cannot be assessed against this policy; it does not protect a real
network or block traffic. Wildcard-only values and whole-family CIDRs are
rejected, but other broad detections can still pass.

The `ssh_failed_login` event maps to an authentication failure, not a verified
SSH-specific log source. Process and file events have minimal conditions.
Sigma field mappings assume Windows logs. Correlations are ungrouped; consumers
must support Sigma correlations and their semantics. Neither the AST simulator
nor the replay detects empty windows. These tools and the synthetic data are
not production security controls.

Generation may produce a valid rule that does not match the user's requested
intent; syntax and semantic checks cannot establish intent equivalence. The
frontend asks the user to compare the original request with the proposed DSL
and Sigma preview, then explicitly use or discard the draft. This is a human
review safeguard, not automatic intent verification, and direct API callers
do not go through it. The repair loop may exhaust its attempts, and cloud authentication, service errors,
schema support or missing token metadata can prevent an experiment. Cached
model responses and benchmark reports may contain sensitive inputs.

## Evaluation and observed results

The benchmark contains 30 prompts, with 18 labeled supported and 12 labeled
unsupported, and runs each through all three conditions. It calculates initial
syntax pass rate, semantic catch rate for parseable unsupported responses,
task accuracy, retry attempts and successes, and uncached token usage.
The replay dataset contains 29 hand-labeled synthetic events: 13 malicious
and 16 benign. It includes TCP bursts, isolated TCP events, UDP events and
benign process events. The reference rule detects at least two TCP connections
in five minutes, not all kinds of malicious events. Compiled-Sigma replay
produced TP=10, FP=7, FN=3 and TN=9: precision 0.588, recall 0.769 and
F1 0.667. The AST simulator produced the same counts on these logs. The data
and labels are illustrative, not evidence of real-world performance.

In a desktop frontend test, the AST simulator evaluated the same threshold
rule against its separate four-event sample and returned TP=2, FP=1, FN=0 and
TN=1 (precision 0.667, recall 1.000). These are different sample logs from the
Sigma replay, so the results should not be treated as a direct comparison.

On November 30, 2026, a live Vertex request for a TCP network count produced a
verified DSL rule and Sigma output. A schema-mode request also produced a
verified AST and Sigma output after the schema instructions were clarified.
An earlier schema response used an unsupported field capitalization and was
rejected by semantic validation.

A fresh live Vertex benchmark on December 1, 2026 used `gemini-3.5-flash` for
all 30 prompts in each mode, after the preflight and unsupported-response
changes. Separate initially empty caches prevented cross-mode reuse. Three
response-action prompts were rejected by preflight in each mode and never
reached the model, so syntax rates use the remaining 27 cases.

| Mode | Initial syntax pass | Initial semantic catches | Task accuracy | Compile rate | Recorded responses |
| --- | --- | --- | --- | --- | --- |
| Free text | 19/27 (70.4%) | 1/1 | 30/30 (100%) | 18/30 (60.0%) | 27 |
| Schema | 27/27 (100%) | 1/1 | 29/30 (96.7%) | 17/30 (56.7%) | 27 |
| Verified | 19/27 (70.4%) | 1/1 | 30/30 (100%) | 18/30 (60.0%) | 28 |

Semantic catches count only initially parseable responses to unsupported
requests; their differing denominators make the rates unsuitable for direct
comparison. Task accuracy requires an exact canonical AST match for supported
requests or rejection for unsupported requests. All three modes rejected all
12 unsupported benchmark prompts; schema mode also rejected one supported
external-IP request. The semantic-catch denominator of one is too small to
support a general safety conclusion. These results apply to the fixed prompt
set and do not guarantee intent fidelity on other requests.

No supported benchmark case required repair. One unsupported process/IP request
generated an invalid field; a live repair returned `UNSUPPORTED`. In a separate
controlled test, an invalid zero-minute rule was deliberately seeded rather
than generated by Gemini. Given its diagnostic, a live Vertex repair produced
the expected valid five-minute rule on the first retry. This demonstrates that
case, not natural repair convergence across retries 1–3.

The fresh benchmark recorded zero cache hits. Prompt/completion token counts
were 3,943/290 for free text, 32,590/1,726 for schema, and 4,202/294 for
verified, including its repair call. These are recorded model token counts, not
billed costs; failed requests are not included and can lack usage metadata.
The earlier resumed benchmark used shared caches and interrupted runs, so its
token counts are not directly comparable with these totals.

## AI-tool usage disclosure

We used generative AI assistance during development to help inspect and modify
code, tests, and documentation, and to identify potential issues. Our team is
responsible for reviewing, testing, and validating the work we submit.

The application's Gemini integration is a separate project feature. We tested
its output and report the results and limitations above; generated rules still
need human review because validation cannot confirm the user's intent.
