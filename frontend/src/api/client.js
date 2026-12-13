const RAW_BASE = process.env.REACT_APP_API_BASE_URL || "http://localhost:8000";

// The console is a client of the public API, so it carries its own scoped key.
// This key is visible in the browser by construction; it can only call the routes
// the console uses and is rate limited like any other client. See SECURITY_REVIEW.md.
export const API_KEY = process.env.REACT_APP_API_KEY || "";

export const API_BASE = RAW_BASE.replace(/\/+$/, "");

export class ApiError extends Error {
  constructor(message, { status, url, kind } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.url = url;
    this.kind = kind || "unknown";
  }
}

export async function apiFetch(path, { method = "GET", body, timeoutMs = 30000, allowStatus = [] } = {}) {
  const url = `${API_BASE}${path}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response;
  try {
    const headers = {};
    if (body) headers["Content-Type"] = "application/json";
    if (API_KEY) headers["X-API-Key"] = API_KEY;
    response = await fetch(url, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
  } catch (error) {
    clearTimeout(timer);
    if (error.name === "AbortError") {
      throw new ApiError(`The API did not answer within ${Math.round(timeoutMs / 1000)}s.`, { url, kind: "timeout" });
    }
    throw new ApiError(`Could not reach the API at ${API_BASE}.`, { url, kind: "network" });
  }
  clearTimeout(timer);
  if (!response.ok && !allowStatus.includes(response.status)) {
    let detail = "";
    try {
      const payload = await response.json();
      detail = typeof payload.detail === "string" ? payload.detail : JSON.stringify(payload.detail || payload);
    } catch (error) {
      detail = "";
    }
    throw new ApiError(detail || `The API returned HTTP ${response.status}.`, { url, status: response.status, kind: "http" });
  }
  return response.json();
}

export const getHealth = () => apiFetch("/health", { timeoutMs: 10000 });
export const getMeta = () => apiFetch("/api/meta");
export const analyze = (text, source = "console") =>
  apiFetch("/api/guard/analyze", { method: "POST", body: { text, source } });
export const getEvents = (limit = 40, decision = null) =>
  apiFetch(`/api/events?limit=${limit}${decision ? `&decision=${decision}` : ""}`);
export const getEventStats = () => apiFetch("/api/events/stats");
export const getBenchmark = () => apiFetch("/api/benchmark", { timeoutMs: 60000 });

// 403 and 202 are decisions, not failures: the body carries the trace either way.
export const runPipeline = (payload) =>
  apiFetch("/api/pipeline/run", { method: "POST", body: payload, timeoutMs: 45000, allowStatus: [202, 403] });
export const getPipelineRuns = (limit = 10) => apiFetch(`/api/pipeline/runs?limit=${limit}`);
export const getPipelineStats = () => apiFetch("/api/pipeline/stats");
export const runBenchmark = () => apiFetch("/api/benchmark/run", { method: "POST", timeoutMs: 90000 });
