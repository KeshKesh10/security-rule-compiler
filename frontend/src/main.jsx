import { StrictMode, useState } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";
import { compileDsl, generateRule, getSampleLogs, simulateRule, validateDsl } from "./api";

const EXAMPLE = "alert on network_connection count >= 2 within 5m";

function ErrorList({ errors }) {
  if (!errors?.length) return null;

  return (
    <div className="feedback feedback-error" role="alert">
      {errors.map((error, index) => (
        <p key={index}>
          <strong>{error.field || error.code}:</strong> {error.message}
        </p>
      ))}
    </div>
  );
}

function WarningList({ warnings }) {
  if (!warnings?.length) return null;

  return (
    <div className="feedback feedback-warning" role="status">
      {warnings.map((warning, index) => (
        <p key={index}>
          <strong>Warning:</strong> {warning.message} {warning.hint}
        </p>
      ))}
    </div>
  );
}

function Metric({ label, value }) {
  return (
    <div className="metric">
      <p className="metric-label">{label}</p>
      <p className="metric-value">{value}</p>
    </div>
  );
}

function App() {
  const [rule, setRule] = useState(EXAMPLE);
  const [prompt, setPrompt] = useState("");
  const [pendingGeneration, setPendingGeneration] = useState(null);
  const [validation, setValidation] = useState(null);
  const [sigma, setSigma] = useState("");
  const [ast, setAst] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [sampleLogs, setSampleLogs] = useState([]);
  const [loading, setLoading] = useState("");
  const [requestError, setRequestError] = useState("");

  function clearResults() {
    setPendingGeneration(null);
    setValidation(null);
    setSigma("");
    setAst(null);
    setMetrics(null);
    setRequestError("");
  }

  async function generate() {
    setLoading("generate");
    clearResults();
    const requestPrompt = prompt.trim();

    try {
      const result = await generateRule(requestPrompt);
      const attempts = result.attempts || [];
      const lastAttempt = attempts[attempts.length - 1];

      if (!result.verified || !result.ast || !result.sigma || !lastAttempt?.output) {
        const errors = result.errors?.length ? result.errors : lastAttempt?.errors || [];
        setValidation({ valid: false, errors });
        setRequestError("Generation did not produce a verified rule.");
        return;
      }

      setPendingGeneration({
        prompt: requestPrompt,
        rule: lastAttempt.output,
        ast: result.ast,
        sigma: result.sigma,
        warnings: result.warnings,
      });
    } catch (error) {
      setRequestError(error.message);
    } finally {
      setLoading("");
    }
  }

  async function validate() {
    setLoading("validate");
    setRequestError("");
    setPendingGeneration(null);

    try {
      const result = await validateDsl(rule);
      setValidation(result);
      setAst(result.valid ? result.ast : null);
      setMetrics(null);
      if (!result.valid) {
        setSigma("");
      }
    } catch (error) {
      setRequestError(error.message);
      setValidation(null);
      setAst(null);
      setSigma("");
      setMetrics(null);
    } finally {
      setLoading("");
    }
  }

  async function compile() {
    setLoading("compile");
    setRequestError("");
    setPendingGeneration(null);

    try {
      const result = await compileDsl(rule);
      setSigma(result.sigma || "");
      setAst(result.ast || null);
      setValidation({ valid: true, errors: [], warnings: result.warnings });
    } catch (error) {
      setRequestError(error.message);
      setSigma("");
      setAst(null);
      setMetrics(null);
      setValidation(null);

      try {
        const result = await validateDsl(rule);
        setValidation(result);
      } catch (_) {
        // Keep the original compilation error if validation also fails.
      }
    } finally {
      setLoading("");
    }
  }

  async function loadSampleLogs() {
    setLoading("logs");
    setRequestError("");

    try {
      const logs = await getSampleLogs();
      setSampleLogs(logs);
    } catch (error) {
      setRequestError(error.message);
    } finally {
      setLoading("");
    }
  }

  async function runSimulation() {
    if (!ast) {
      setRequestError("Compile a valid rule before running the sample simulation.");
      return;
    }
    setLoading("simulate");
    setRequestError("");

    try {
      const result = await simulateRule(ast);
      setMetrics(result);
    } catch (error) {
      setRequestError(error.message);
      setMetrics(null);
    } finally {
      setLoading("");
    }
  }

  async function copyYaml() {
    if (sigma) {
      await navigator.clipboard.writeText(sigma);
    }
  }

  function updateRule(value) {
    setRule(value);
    clearResults();
  }

  function useGeneratedRule() {
    setRule(pendingGeneration.rule);
    setAst(pendingGeneration.ast);
    setSigma(pendingGeneration.sigma);
    setValidation({ valid: true, errors: [], warnings: pendingGeneration.warnings });
    setRequestError("");
    setPendingGeneration(null);
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <h1>Security Detection Rule Compiler</h1>
          <p>Enter a detection rule, validate it, and compile it to Sigma YAML.</p>
        </div>
      </header>

      <main className="workspace">
        <div className="workspace-grid">
          <div className="input-column">
            <section className="panel rule-panel" aria-labelledby="rule-heading">
              <h2 id="rule-heading">Rule Editor</h2>
              <label className="field-label" htmlFor="rule-input">
                Detection rule (DSL)
              </label>
              <textarea
                id="rule-input"
                value={rule}
                onChange={(event) => updateRule(event.target.value)}
                disabled={Boolean(loading)}
                rows={5}
                className="input-field code-input"
                aria-label="Detection rule"
                spellCheck={false}
              />
              <div className="action-row">
                <button disabled={loading} onClick={compile} className="button button-primary">
                  {loading === "compile" ? "Compiling..." : "Compile Sigma"}
                </button>
                <button disabled={loading} onClick={validate} className="button button-secondary">
                  {loading === "validate" ? "Validating..." : "Validate"}
                </button>
              </div>

              <section className="validation-results" aria-labelledby="validation-heading">
                <h3 id="validation-heading">Validation Results</h3>
                <div className="feedback-stack" aria-live="polite">
                  {validation && (
                    <div className={`feedback ${validation.valid ? "feedback-success" : "feedback-error"}`}>
                      {validation.valid
                        ? "Validation successful. Rule is supported and ready for compilation."
                        : "Validation failed."}
                    </div>
                  )}
                  {!validation && !requestError && <p className="empty-message">No validation results yet.</p>}
                  <ErrorList errors={validation?.errors} />
                  <WarningList warnings={validation?.warnings} />
                  {requestError && <ErrorList errors={[{ field: "Request", message: requestError }]} />}
                </div>
                {ast && (
                  <details className="ast-details">
                    <summary>Generated AST</summary>
                    <pre>{JSON.stringify(ast, null, 2)}</pre>
                  </details>
                )}
              </section>
            </section>

            <section className="panel generate-panel" aria-labelledby="generate-heading">
              <h2 id="generate-heading">Gemini Rule Generation</h2>
              <label className="field-label" htmlFor="generation-request">
                Detection description
              </label>
              <textarea
                id="generation-request"
                value={prompt}
                onChange={(event) => {
                  setPrompt(event.target.value);
                  setPendingGeneration(null);
                }}
                disabled={Boolean(loading)}
                rows={3}
                maxLength={4000}
                className="input-field prompt-input"
                aria-label="Generation request"
                placeholder="For example, detect repeated network connections"
              />
              <div className="generate-footer">
                <button
                  disabled={Boolean(loading) || !prompt.trim()}
                  onClick={generate}
                  className="button button-secondary"
                >
                  {loading === "generate" ? "Generating..." : "Generate rule"}
                </button>
                <p>Requests may incur charges. Review generated rules; validation cannot confirm intent.</p>
              </div>
              {pendingGeneration && (
                <section className="generation-review" aria-labelledby="review-heading">
                  <h3 id="review-heading">Review generated rule</h3>
                  <p className="review-note">
                    Confirm the rule matches your request. The compiler creates detection
                    rules; it cannot block traffic or perform other actions.
                  </p>
                  <p className="review-label">Your request</p>
                  <p className="review-request">{pendingGeneration.prompt}</p>
                  <p className="review-label">Proposed DSL</p>
                  <pre className="review-code">{pendingGeneration.rule}</pre>
                  <details className="ast-details">
                    <summary>Preview Sigma YAML</summary>
                    <pre>{pendingGeneration.sigma}</pre>
                  </details>
                  <WarningList warnings={pendingGeneration.warnings} />
                  <div className="action-row">
                    <button disabled={Boolean(loading)} onClick={useGeneratedRule} className="button button-primary">
                      Use this rule
                    </button>
                    <button disabled={Boolean(loading)} onClick={() => setPendingGeneration(null)} className="button button-secondary">
                      Discard
                    </button>
                  </div>
                </section>
              )}
            </section>
          </div>

          <section className="panel output-panel" aria-labelledby="output-heading">
            <div className="panel-heading">
              <div>
                <h2 id="output-heading">Sigma YAML Output</h2>
              </div>
              {sigma && <button onClick={copyYaml} className="copy-button">Copy YAML</button>}
            </div>
            <div className="output-window">
              <div className="output-bar">
                <span>rule.yml</span>
                <span>{sigma ? "Compiled" : "Awaiting compilation"}</span>
              </div>
              <pre className={sigma ? "output-code" : "output-code output-empty"}>
                {sigma || "Compile a rule to display Sigma YAML."}
              </pre>
            </div>
            <p className="output-caption">Review the compiled rule before using it.</p>
          </section>
        </div>

        <section className="panel simulation-panel" aria-labelledby="simulation-heading">
          <h2 id="simulation-heading">Simulation Results</h2>
          <p className="section-description">Run the rule against bundled synthetic logs.</p>
          <div className="action-row">
            <button disabled={loading} onClick={runSimulation} className="button button-primary">
              {loading === "simulate" ? "Running..." : "Run simulation"}
            </button>
            <button disabled={loading} onClick={loadSampleLogs} className="button button-secondary">
              {loading === "logs" ? "Loading..." : "Load sample logs"}
            </button>
          </div>
          {sampleLogs.length > 0 && <p className="sample-note">Loaded {sampleLogs.length} labeled sample entries.</p>}
          <div className="metrics-section">
            {metrics ? (
              <div className="metrics-grid">
                <Metric label="True positives" value={metrics.true_positives} />
                <Metric label="False positives" value={metrics.false_positives} />
                <Metric label="False negatives" value={metrics.false_negatives} />
                <Metric label="True negatives" value={metrics.true_negatives} />
                <Metric label="Precision" value={metrics.precision.toFixed(3)} />
                <Metric label="Recall" value={metrics.recall.toFixed(3)} />
                <Metric label="F1 score" value={metrics.f1.toFixed(3)} />
                <Metric label="Total logs" value={metrics.total_logs} />
              </div>
            ) : <p className="empty-message">Run a simulation to display metrics.</p>}
          </div>
        </section>
        <footer className="footer-note">Simulation results are based on synthetic sample data.</footer>
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")).render(<StrictMode><App /></StrictMode>);
