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
        <p key={index}><strong>{error.field || error.code}:</strong> {error.message}</p>
      ))}
    </div>
  );
}

function WarningList({ warnings }) {
  if (!warnings?.length) return null;
  return (
    <div className="feedback feedback-warning" role="status">
      {warnings.map((warning, index) => (
        <p key={index}><strong>Warning:</strong> {warning.message} {warning.hint}</p>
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
  const [validation, setValidation] = useState(null);
  const [sigma, setSigma] = useState("");
  const [ast, setAst] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [sampleLogs, setSampleLogs] = useState([]);
  const [loading, setLoading] = useState("");
  const [requestError, setRequestError] = useState("");

  async function generate() {
    setLoading("generate"); setRequestError("");
    setValidation(null); setSigma(""); setAst(null); setMetrics(null);
    try {
      const result = await generateRule(prompt.trim());
      const lastAttempt = result.attempts?.slice(-1)[0];
      if (!result.verified || !result.ast || !result.sigma || !lastAttempt?.output) {
        setValidation({ valid: false, errors: lastAttempt?.errors || [] });
        setRequestError("Generation did not produce a verified rule.");
        return;
      }
      setRule(lastAttempt.output);
      setAst(result.ast);
      setSigma(result.sigma);
      setValidation({ valid: true, errors: [], warnings: result.warnings });
    } catch (error) {
      setRequestError(error.message);
    } finally { setLoading(""); }
  }

  async function validate() {
    setLoading("validate"); setRequestError("");
    try {
      const result = await validateDsl(rule);
      setValidation(result);
      setAst(result.valid ? result.ast : null);
      setMetrics(null);
      if (!result.valid) setSigma("");
    } catch (error) {
      setRequestError(error.message); setValidation(null); setAst(null);
      setSigma(""); setMetrics(null);
    }
    finally { setLoading(""); }
  }

  async function compile() {
    setLoading("compile"); setRequestError("");
    try {
      const result = await compileDsl(rule);
      setSigma(result.sigma || ""); setAst(result.ast || null);
      setValidation({ valid: true, errors: [], warnings: result.warnings });
    } catch (error) {
      setRequestError(error.message);
      setSigma(""); setAst(null); setMetrics(null); setValidation(null);
      try {
        const result = await validateDsl(rule);
        setValidation(result);
      } catch (_) { /* validation is handled by the compile error */ }
    } finally { setLoading(""); }
  }

  async function loadSampleLogs() {
    setLoading("logs"); setRequestError("");
    try { setSampleLogs(await getSampleLogs()); }
    catch (error) { setRequestError(error.message); }
    finally { setLoading(""); }
  }

  async function runSimulation() {
    if (!ast) {
      setRequestError("Compile a valid rule before running the sample simulation.");
      return;
    }
    setLoading("simulate"); setRequestError("");
    try { setMetrics(await simulateRule(ast)); }
    catch (error) { setRequestError(error.message); setMetrics(null); }
    finally { setLoading(""); }
  }

  async function copyYaml() {
    if (sigma) await navigator.clipboard.writeText(sigma);
  }

  function updateRule(value) {
    setRule(value);
    setValidation(null);
    setSigma("");
    setAst(null);
    setMetrics(null);
    setRequestError("");
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <span className="brand-mark" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none">
                <path d="M12 3 19 6v5c0 4.2-2.7 7.7-7 10-4.3-2.3-7-5.8-7-10V6l7-3Z" stroke="currentColor" strokeWidth="1.5" />
                <path d="m9 12 2 2 4-4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </span>
            <span className="brand-name">Security Rule Compiler</span>
          </div>
          <span className="topbar-label">Detection workspace <span aria-hidden="true">/</span> Sigma</span>
        </div>
      </header>

      <main className="workspace">
        <div className="page-intro">
          <div>
            <p className="eyebrow">Detection workspace</p>
            <h1>Build a detection rule.</h1>
            <p className="page-description">Write a rule, check it, and turn it into Sigma YAML.</p>
          </div>
          <div className="workflow-note" aria-label="Workflow">
            <span>01 <b>Write</b></span><i aria-hidden="true" />
            <span>02 <b>Compile</b></span><i aria-hidden="true" />
            <span>03 <b>Test</b></span>
          </div>
        </div>

        <div className="workspace-grid">
          <div className="input-column">
            <section className="panel rule-panel" aria-labelledby="rule-heading">
              <div className="panel-heading">
                <div>
                  <p className="section-kicker">01 / INPUT</p>
                  <h2 id="rule-heading">Detection rule editor</h2>
                  <p className="section-description">Enter a rule using the supported detection language.</p>
                </div>
                <span className="format-tag">DSL</span>
              </div>
              <label className="field-label" htmlFor="rule-input">Rule</label>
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

              <div className="feedback-stack" aria-live="polite">
                {validation && (
                  <div className={`feedback ${validation.valid ? "feedback-success" : "feedback-error"}`}>
                    {validation.valid ? "Validation successful. Rule is supported and ready for compilation." : "Validation failed."}
                  </div>
                )}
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

            <section className="panel generate-panel" aria-labelledby="generate-heading">
              <div className="panel-heading">
                <div>
                  <p className="section-kicker">OPTIONAL / GEMINI</p>
                  <h2 id="generate-heading">Start with a description</h2>
                  <p className="section-description">Generate a draft, then review it in the editor.</p>
                </div>
              </div>
              <label className="field-label" htmlFor="generation-request">What would you like to detect?</label>
              <textarea
                id="generation-request"
                value={prompt}
                onChange={(event) => setPrompt(event.target.value)}
                disabled={Boolean(loading)}
                rows={3}
                maxLength={4000}
                className="input-field prompt-input"
                aria-label="Generation request"
                placeholder="For example, detect repeated network connections"
              />
              <div className="generate-footer">
                <button disabled={Boolean(loading) || !prompt.trim()} onClick={generate} className="button button-secondary">
                  {loading === "generate" ? "Generating..." : "Generate rule"}
                </button>
                <p>Requests may incur charges. Review the result; validation cannot confirm your intent.</p>
              </div>
            </section>
          </div>

          <section className="panel output-panel" aria-labelledby="output-heading">
            <div className="panel-heading">
              <div>
                <p className="section-kicker">02 / OUTPUT</p>
                <h2 id="output-heading">Compiled Sigma YAML</h2>
                <p className="section-description">Your compiled rule appears here after validation.</p>
              </div>
              {sigma && <button onClick={copyYaml} className="copy-button">Copy YAML</button>}
            </div>
            <div className="output-window">
              <div className="output-bar">
                <span>rule.yml</span>
                <span>{sigma ? "Compiled" : "Awaiting compilation"}</span>
              </div>
              <pre className={sigma ? "output-code" : "output-code output-empty"}>{sigma || "Validated output will appear here."}</pre>
            </div>
            <p className="output-caption">Output is validated before compilation. Review the rule before using it.</p>
          </section>
        </div>

        <section className="panel simulation-panel" aria-labelledby="simulation-heading">
          <div className="simulation-intro">
            <div>
              <p className="section-kicker">03 / TEST</p>
              <h2 id="simulation-heading">Log simulation</h2>
              <p className="section-description">Run the rule against bundled, labeled sample logs.</p>
              <div className="action-row">
                <button disabled={loading} onClick={runSimulation} className="button button-primary">
                  {loading === "simulate" ? "Running..." : "Run simulation"}
                </button>
                <button disabled={loading} onClick={loadSampleLogs} className="button button-secondary">
                  {loading === "logs" ? "Loading..." : "Load sample logs"}
                </button>
              </div>
              {sampleLogs.length > 0 && <p className="sample-note">Loaded {sampleLogs.length} labeled sample entries.</p>}
            </div>
            <div className="sample-badge"><span aria-hidden="true" /> Synthetic data</div>
          </div>
          <div className="metrics-section">
            <div className="metrics-heading">
              <h3>Detection performance</h3>
              <span>Sample results</span>
            </div>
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
            ) : <p className="metrics-empty">Run a simulation to display backend-calculated metrics.</p>}
          </div>
        </section>
        <footer className="footer-note">Security Rule Compiler <span aria-hidden="true">·</span> Results are based on synthetic sample data.</footer>
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")).render(<StrictMode><App /></StrictMode>);
