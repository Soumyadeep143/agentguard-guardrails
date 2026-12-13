import React, { useEffect, useState } from "react";
import "./App.css";
import { API_BASE, getHealth, getMeta } from "./api/client";
import AnalyzePanel from "./components/AnalyzePanel";
import AuditLog from "./components/AuditLog";
import BenchmarkPanel from "./components/BenchmarkPanel";
import PipelinePanel from "./components/PipelinePanel";

const TABS = [
  ["analyze", "Inspect"],
  ["pipeline", "Pipeline"],
  ["audit", "Audit log"],
  ["benchmark", "Measured performance"],
];

const readHash = () => {
  const value = (window.location.hash || "").replace("#", "");
  return TABS.some(([key]) => key === value) ? value : "analyze";
};

export default function App() {
  const [tab, setTab] = useState(readHash);
  const [health, setHealth] = useState({ status: "loading" });
  const [meta, setMeta] = useState(null);
  const [refreshToken, setRefreshToken] = useState(0);

  useEffect(() => {
    let cancelled = false;
    let timer = null;
    // A free-tier API sleeps, so the first health call can time out. Retry quickly while
    // the console believes the API is down, then settle into a slow poll.
    const schedule = (delay) => {
      if (!cancelled) timer = setTimeout(load, delay);
    };
    const load = async () => {
      try {
        const [healthData, metaData] = await Promise.all([getHealth(), getMeta()]);
        if (!cancelled) {
          setHealth({ status: "ok", data: healthData });
          setMeta(metaData);
          schedule(45000);
        }
      } catch (error) {
        if (!cancelled) {
          setHealth({ status: "error", error });
          schedule(5000);
        }
      }
    };
    load();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, []);

  useEffect(() => {
    if (window.location.hash.replace("#", "") !== tab) window.location.hash = tab;
  }, [tab]);

  useEffect(() => {
    const onHashChange = () => setTab(readHash());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const online = health.status === "ok" && health.data && health.data.status === "ok";
  const degraded = health.status === "ok" && health.data && health.data.status !== "ok";

  return (
    <div className="app">
      <header className="header">
        <div className="brand">
          <span className="brand__mark" aria-hidden="true" />
          <div>
            <h1>AgentGuard</h1>
            <p>Prompt-injection detection · rules, heuristics and a trained classifier</p>
          </div>
        </div>

        <dl className="header__facts">
          <div>
            <dt>rules</dt>
            <dd>{meta ? meta.rules : "—"}</dd>
          </div>
          <div>
            <dt>detector</dt>
            <dd>
              {meta ? meta.detector_version : "—"}
              {meta && meta.rules_version ? <span className="muted"> · rules {meta.rules_version}</span> : null}
            </dd>
          </div>
          <div>
            <dt>thresholds</dt>
            <dd>{meta ? `${meta.thresholds.review} / ${meta.thresholds.block}` : "—"}</dd>
          </div>
        </dl>

        <span className={`pill ${online ? "pill--ok" : degraded ? "pill--warn" : "pill--danger"}`} title={API_BASE}>
          <span className={`dot ${online ? "dot--ok" : degraded ? "dot--warn" : "dot--danger"}`} />
          {online ? "API online" : degraded ? "API degraded" : health.status === "loading" ? "Connecting" : "API unreachable"}
        </span>
      </header>

      {health.status === "error" ? (
        <div className="banner" role="alert">
          <span>
            The guard API is unreachable at {API_BASE}. The console stays up, but nothing can be inspected until it
            answers. Free Render instances sleep: the first request after a pause can take up to a minute.
          </span>
        </div>
      ) : null}

      <nav className="tabs" role="tablist">
        {TABS.map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={tab === key}
            className={`tabs__item ${tab === key ? "tabs__item--active" : ""}`}
            onClick={() => setTab(key)}
          >
            {label}
          </button>
        ))}
        <span className="tabs__spacer" />
        <a className="tabs__link" href={`${API_BASE}/docs`} target="_blank" rel="noreferrer">
          API docs
        </a>
      </nav>

      <main className="main">
        {tab === "analyze" ? <AnalyzePanel onAnalyzed={() => setRefreshToken((value) => value + 1)} /> : null}
        {tab === "pipeline" ? <PipelinePanel /> : null}
        {tab === "audit" ? <AuditLog refreshToken={refreshToken} /> : null}
        {tab === "benchmark" ? <BenchmarkPanel /> : null}
      </main>

      <footer className="footer">
        <span>Every block and hold is logged with its payload, signals, score and timestamp.</span>
        <span className="footer__right">{meta ? `${meta.classifier.training_rows} training rows · CV ROC AUC ${meta.classifier.cross_validation.roc_auc}` : ""}</span>
      </footer>
    </div>
  );
}
