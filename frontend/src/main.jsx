import { StrictMode, useState } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";
import { compileDsl, getSampleLogs, simulateRule, validateDsl } from "./api";

const EXAMPLE = "alert on network_connection count >= 2 within 5m";

function ErrorList({ errors }) {
  if (!errors?.length) return null;
  return (
    <div className="rounded-lg border border-red-900/70 bg-red-950/40 p-3 text-sm text-red-200">
      {errors.map((error, index) => (
        <p key={index}><span className="font-semibold">{error.field || error.code}:</span> {error.message}</p>
      ))}
    </div>
  );
}

function Metric({ label, value }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
      <p className="text-xs uppercase tracking-wider text-slate-500">{label}</p>
      <p className="mt-1 text-2xl font-semibold text-slate-100">{value}</p>
    </div>
  );
}

function App() {
  const [rule, setRule] = useState(EXAMPLE);
  const [validation, setValidation] = useState(null);
  const [sigma, setSigma] = useState("");
  const [ast, setAst] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [sampleLogs, setSampleLogs] = useState([]);
  const [loading, setLoading] = useState("");
  const [requestError, setRequestError] = useState("");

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
      setValidation({ valid: true, errors: [] });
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
    <main className="min-h-screen bg-[#07111f] text-slate-200">
      <header className="border-b border-slate-800 bg-slate-950/80 px-6 py-4">
        <h1 className="text-lg font-semibold text-white">Security Detection Rule Compiler</h1>
      </header>

      <div className="mx-auto grid max-w-7xl gap-5 p-5 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h2 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-400">Detection rule editor</h2>
          <textarea
            value={rule}
            onChange={(event) => updateRule(event.target.value)}
            disabled={Boolean(loading)}
            rows={6}
            className="w-full resize-y rounded-lg border border-slate-700 bg-slate-950 p-4 font-mono text-sm text-cyan-100 outline-none focus:border-cyan-600"
            aria-label="Detection rule"
          />
          <div className="mt-3 flex gap-2">
            <button disabled={loading} onClick={validate} className="rounded-md border border-slate-700 px-4 py-2 text-sm hover:bg-slate-800 disabled:opacity-50">
              {loading === "validate" ? "Validating..." : "Validate"}
            </button>
            <button disabled={loading} onClick={compile} className="rounded-md bg-cyan-700 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-600 disabled:opacity-50">
              {loading === "compile" ? "Compiling..." : "Compile Sigma"}
            </button>
          </div>

          {validation && (
            <div className={`mt-4 rounded-lg border p-3 text-sm ${validation.valid ? "border-emerald-900 bg-emerald-950/40 text-emerald-200" : "border-red-900 bg-red-950/40 text-red-200"}`}>
              {validation.valid ? "Validation successful. Rule is supported and ready for compilation." : "Validation failed."}
            </div>
          )}
          <div className="mt-3"><ErrorList errors={validation?.errors} /></div>
          {requestError && <div className="mt-3"><ErrorList errors={[{ field: "Request", message: requestError }]} /></div>}

          {ast && (
            <details className="mt-4 rounded-lg border border-slate-800 p-3">
              <summary className="cursor-pointer text-sm text-slate-300">Generated AST</summary>
              <pre className="mt-3 overflow-auto text-xs text-slate-400">{JSON.stringify(ast, null, 2)}</pre>
            </details>
          )}
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400">Compiled Sigma YAML</h2>
            {sigma && <button onClick={copyYaml} className="text-xs text-cyan-400 hover:text-cyan-300">Copy YAML</button>}
          </div>
          <pre className="min-h-52 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-5 text-slate-300">
            {sigma || "Validated output will appear here."}
          </pre>
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h2 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-400">Log simulation</h2>
          <div className="flex gap-2">
            <button disabled={loading} onClick={loadSampleLogs} className="rounded-md border border-slate-700 px-4 py-2 text-sm hover:bg-slate-800">
              {loading === "logs" ? "Loading..." : "Load sample logs"}
            </button>
            <button disabled={loading} onClick={runSimulation} className="rounded-md border border-cyan-800 px-4 py-2 text-sm text-cyan-300 hover:bg-cyan-950">
              {loading === "simulate" ? "Running..." : "Run simulation"}
            </button>
          </div>
          {sampleLogs.length > 0 && <p className="mt-3 text-sm text-slate-400">Loaded {sampleLogs.length} labeled sample entries.</p>}
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h2 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-400">Detection performance</h2>
          {metrics ? (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <Metric label="True positives" value={metrics.true_positives} />
              <Metric label="False positives" value={metrics.false_positives} />
              <Metric label="False negatives" value={metrics.false_negatives} />
              <Metric label="True negatives" value={metrics.true_negatives} />
              <Metric label="Precision" value={metrics.precision.toFixed(3)} />
              <Metric label="Recall" value={metrics.recall.toFixed(3)} />
              <Metric label="F1 score" value={metrics.f1.toFixed(3)} />
              <Metric label="Total logs" value={metrics.total_logs} />
            </div>
          ) : <p className="text-sm text-slate-500">Run a simulation to display backend-calculated metrics.</p>}
        </section>
      </div>
    </main>
  );
}

createRoot(document.getElementById("root")).render(<StrictMode><App /></StrictMode>);
