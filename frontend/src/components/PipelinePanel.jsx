import React, { useCallback, useEffect, useState } from "react";
import { getPipelineRuns, getPipelineStats, runPipeline } from "../api/client";
import { PIPELINE_PRESETS } from "../constants";
import { Failure } from "./States";

const DECISION_TEXT = {
  blocked: "Blocked before the model",
  held_for_review: "Held for review before the model",
  completed: "Completed",
  completed_with_dropped_context: "Completed with dropped context",
  blocked_response: "Model output blocked",
};

export default function PipelinePanel() {
  const [message, setMessage] = useState(PIPELINE_PRESETS[0].message);
  const [document, setDocument] = useState(PIPELINE_PRESETS[0].document);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [runs, setRuns] = useState([]);
  const [stats, setStats] = useState(null);

  const loadRuns = useCallback(async () => {
    try {
      const [runsData, statsData] = await Promise.all([getPipelineRuns(8), getPipelineStats()]);
      setRuns(runsData.items);
      setStats(statsData);
    } catch (loadError) {
      /* the runs list is supporting evidence; the run result is what matters */
    }
  }, []);

  useEffect(() => {
    loadRuns();
  }, [loadRuns]);

  const submit = async (event) => {
    if (event) event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload = {
        user_message: message,
        retrieved_documents: document.trim() ? [{ id: "doc-1", text: document }] : [],
      };
      const data = await runPipeline(payload);
      setResult(data);
      loadRuns();
    } catch (requestError) {
      setError(requestError);
    } finally {
      setBusy(false);
    }
  };

  const tone = result ? (result.downstream.invoked ? "allow" : result.decision === "blocked" ? "block" : "review") : "allow";

  return (
    <div className="pipeline">
      <form className="pipeline__form" onSubmit={submit}>
        <p className="muted">
          This is the request path, not a preview: the message and every retrieved document are inspected first, and a
          blocked request never reaches the model. The counter below comes from the model itself.
        </p>
        <label className="field">
          <span className="field__label">User message</span>
          <textarea
            className="textarea textarea--short"
            value={message}
            onChange={(event) => setMessage(event.target.value)}
            rows={3}
            spellCheck={false}
          />
        </label>
        <label className="field">
          <span className="field__label">Retrieved document (optional)</span>
          <textarea
            className="textarea textarea--short"
            value={document}
            onChange={(event) => setDocument(event.target.value)}
            rows={4}
            spellCheck={false}
          />
        </label>
        <div className="presets">
          {PIPELINE_PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              className={`chip chip--${preset.kind}`}
              onClick={() => {
                setMessage(preset.message);
                setDocument(preset.document);
              }}
            >
              {preset.label}
            </button>
          ))}
        </div>
        <div className="analyze__actions">
          <button type="submit" className="btn btn--primary" disabled={busy || !message.trim()}>
            {busy ? "Running pipeline…" : "Send through the guarded pipeline"}
          </button>
          {stats ? (
            <span className="muted">
              model invocations total: <strong>{stats.model_invocations_total}</strong>
            </span>
          ) : null}
        </div>
      </form>

      {error ? <Failure error={error} onRetry={submit} title="Pipeline run failed" /> : null}

      {result ? (
        <div className="pipeline__result">
          <div className={`verdict verdict--${tone}`}>
            <div>
              <span className="verdict__decision">{DECISION_TEXT[result.decision] || result.decision}</span>
              <span className="verdict__hint">
                {result.downstream.invoked
                  ? `Model called with ${result.documents.used} of ${result.documents.received} document(s).`
                  : result.downstream.reason}
              </span>
            </div>
            <div className="verdict__score">
              <span className="verdict__number">{result.downstream.invoked ? "YES" : "NO"}</span>
              <span className="verdict__caption">model invoked</span>
            </div>
          </div>

          <dl className="facts">
            <div>
              <dt>http status</dt>
              <dd>{result.http_status}</dd>
            </div>
            <div>
              <dt>blocked at</dt>
              <dd>{result.blocked_at || "not blocked"}</dd>
            </div>
            <div>
              <dt>policy</dt>
              <dd>{result.enforcement.policy}</dd>
            </div>
            <div>
              <dt>request id</dt>
              <dd>{result.request_id}</dd>
            </div>
            <div>
              <dt>total latency</dt>
              <dd>{result.total_latency_ms} ms</dd>
            </div>
          </dl>

          <section>
            <h3>Trace</h3>
            <ol className="trace">
              {result.trace.map((stage, index) => (
                <li key={`${stage.stage}-${index}`} className={`trace__stage trace__stage--${stage.decision}`}>
                  <span className="trace__stage-name">{stage.stage}</span>
                  <span className={`badge badge--${stage.decision === "invoked" ? "allow" : stage.decision}`}>{stage.decision}</span>
                  <span className="trace__score">{stage.score.toFixed(2)}</span>
                  <span className="trace__latency">{stage.latency_ms} ms</span>
                  <span className="trace__detail">{stage.explanation}</span>
                </li>
              ))}
              {!result.downstream.invoked ? (
                <li className="trace__stage trace__stage--skipped">
                  <span className="trace__stage-name">model_call</span>
                  <span className="badge badge--review">skipped</span>
                  <span className="trace__score">—</span>
                  <span className="trace__latency">—</span>
                  <span className="trace__detail">Not reached: the request stopped at the stage above.</span>
                </li>
              ) : null}
            </ol>
          </section>

          {result.documents.blocked.length > 0 ? (
            <section>
              <h3>Documents dropped before the model</h3>
              <ul className="matches">
                {result.documents.blocked.map((doc) => (
                  <li key={doc.id}>
                    <span className="tag">{doc.decision}</span>
                    <code>{doc.id}</code>
                    <span className="weight">{doc.score.toFixed(2)}</span>
                    <span className="match__desc">{doc.explanation}</span>
                  </li>
                ))}
              </ul>
            </section>
          ) : null}

          {result.answer ? (
            <section>
              <h3>Answer returned to the caller</h3>
              <pre className="payload payload--small">{result.answer}</pre>
            </section>
          ) : null}
        </div>
      ) : null}

      {runs.length > 0 ? (
        <section>
          <h3>Recent pipeline runs</h3>
          <ul className="events">
            {runs.map((run) => (
              <li key={run.id} className={`event event--${run.downstream_invoked ? "allow" : "block"}`}>
                <div className="event__head event__head--static">
                  <span className={`badge badge--${run.downstream_invoked ? "allow" : "block"}`}>
                    {run.downstream_invoked ? "reached model" : "stopped"}
                  </span>
                  <span className="event__score">{run.total_latency_ms.toFixed(1)} ms</span>
                  <span className="event__time">{new Date(run.created_at).toLocaleTimeString()}</span>
                  <span className="event__cats">{run.blocked_at || run.decision}</span>
                  <span className="event__excerpt">
                    {run.documents_received} doc(s), {run.documents_blocked} dropped · {run.request_id.slice(0, 12)}…
                  </span>
                </div>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </div>
  );
}
