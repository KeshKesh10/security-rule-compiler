# Technical report

## Architecture

The React frontend sends DSL and verified-mode Gemini requests to the FastAPI
backend. A lexer and
recursive-descent parser produce an AST that is mapped to the Pydantic
`DetectionRule` contract. The semantic analyzer checks supported events,
fields, operators, addresses, thresholds, windows, contradictions and selected
broad conditions. The compiler validates again before producing Sigma YAML:
a base rule and, for thresholds, a separate event-count correlation rule.
The simulator calculates event-level metrics on labeled logs. The separate
evaluation replay uses pySigma to evaluate the compiled output.

Vertex AI via `google-genai` has three modes: free-text DSL, schema-constrained
AST JSON, and DSL with up to three repair attempts after an initial failure.
Both generation formats are parsed or validated into the same Pydantic AST and
sent through the same semantic checks. Repair prompts include structured
diagnostics. Every returned response is cached locally; available token counts
and cache hits are logged. An optional Gemini Developer API provider uses an
AI Studio key; it is separate from Vertex AI. See the [README](README.md) for
setup and commands.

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
repair loop may exhaust its attempts, and cloud authentication, service errors,
schema support or missing token metadata can prevent an experiment. Cached
model responses and benchmark reports may contain sensitive inputs.

## Evaluation and observed results

The benchmark contains 30 prompts, with 18 labeled supported and 12 labeled
unsupported, and runs each through all three conditions. It calculates initial
syntax pass rate, semantic catch rate for parseable unsupported responses,
task accuracy, retry attempts and successes, and uncached token usage.
The supplied replay dataset contains four synthetic labeled events. A local
replay of the reference network rule produced TP=2, FP=0, FN=0 and TN=2,
giving precision=1 and recall=1 on this tiny dataset. This result is not
evidence of real-world performance.

In a desktop frontend test, the AST simulator evaluated the same threshold
rule against its separate four-event sample and returned TP=2, FP=1, FN=0 and
TN=1 (precision 0.667, recall 1.000). These are different sample logs from the
Sigma replay, so the results should not be treated as a direct comparison.

On November 30, 2026, a live Vertex request for a TCP network count produced a
verified DSL rule and Sigma output. A schema-mode request also produced a
verified AST and Sigma output after the schema instructions were clarified.
An earlier schema response used an unsupported field capitalization and was
rejected by semantic validation. The verified-mode example needed no repair;
the repair loop has been tested with mocks, but a successful live repair has
not yet been demonstrated.

A resumed live Vertex benchmark using `gemini-3.5-flash` completed all 90
case/mode combinations before the management-warning policy was added:

| Mode | Initial syntax pass | Initial semantic catches | Task accuracy | Compile rate |
| --- | --- | --- | --- | --- |
| Free text | 20/30 (66.7%) | 1/2 (50%) | 29/30 (96.7%) | 19/30 (63.3%) |
| Schema | 30/30 (100%) | 2/12 (16.7%) | 19/30 (63.3%) | 28/30 (93.3%) |
| Verified | 20/30 (66.7%) | 1/2 (50%) | 27/30 (90%) | 21/30 (70%) |

Semantic catches count only initially parseable responses to unsupported
requests; their differing denominators make the rates unsuitable for direct
comparison. Task accuracy requires an exact canonical AST match for supported
requests or rejection for unsupported requests. Schema mode rejected only
2 of the 12 unsupported requests, while verified mode rejected 9. In verified
mode, 11 unsupported cases triggered repair and 2 of those produced an
accepted rule despite the unsupported request. Verification therefore does not
guarantee that the user's intent is supported.

No supported case required a repair, so the benchmark did not demonstrate a
successful live repair of a supported request. The final run reported 25, 24
and 51 cache hits for free-text, schema and verified modes respectively;
verified includes repair attempts. Reported uncached prompt/completion tokens
were 733/30, 6329/474 and 1997/69, respectively. These exclude calls from
earlier interrupted runs and responses cached during incomplete attempts, so
they are neither total experiment cost nor directly comparable mode costs.

## AI-tool usage disclosure

Generative AI assistance was used during development to help inspect and
modify code, tests and documentation, and to identify potential issues.
The team is responsible for reviewing, testing and validating all submitted
work. The Gemini integration is also an experimental feature of the project;
its output is validated as described above.
