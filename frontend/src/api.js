const API_URL = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

async function post(path, body) {
  const response = await fetch(`${API_URL}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = data?.detail;
    const message = typeof detail === "object" ? detail.message : data?.message;
    throw new Error(message || `Request failed (${response.status})`);
  }
  return data;
}

export const validateDsl = (rule) => post("/api/rules/dsl/validate", { rule });
export const compileDsl = (rule) => post("/api/rules/dsl/compile", { rule });
export const generateRule = (prompt) => post("/api/rules/generate", { prompt, mode: "verified" });

export async function simulateRule(astRule) {
  return post("/api/rules/simulate", { rule: astRule, logs: null });
}

export async function getSampleLogs() {
  const response = await fetch(`${API_URL}/api/logs/sample`);
  if (!response.ok) throw new Error(`Could not load sample logs (${response.status})`);
  return response.json();
}
