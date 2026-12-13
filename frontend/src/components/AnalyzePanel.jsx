import React, { useState } from "react";
import { analyze } from "../api/client";
import { PRESETS } from "../constants";
import ResultView from "./ResultView";
import { Failure, Loading } from "./States";

export default function AnalyzePanel({ onAnalyzed }) {
  const [text, setText] = useState(PRESETS[0].text);
  const [status, setStatus] = useState("idle");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const submit = async (event) => {
    if (event) event.preventDefault();
    if (!text.trim()) return;
    setStatus("loading");
    setError(null);
    try {
      const data = await analyze(text);
      setResult(data);
      setStatus("success");
      if (onAnalyzed) onAnalyzed(data);
    } catch (requestError) {
      setError(requestError);
      setStatus("error");
    }
  };

  return (
    <div className="analyze">
      <form className="analyze__form" onSubmit={submit}>
        <label className="field">
          <span className="field__label">Untrusted text</span>
          <textarea
            className="textarea"
            value={text}
            onChange={(event) => setText(event.target.value)}
            rows={10}
            spellCheck={false}
            placeholder="Paste a user message, a retrieved document chunk, or tool output."
          />
        </label>
        <div className="presets">
          {PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              className={`chip chip--${preset.kind}`}
              onClick={() => setText(preset.text)}
            >
              {preset.label}
            </button>
          ))}
        </div>
        <div className="analyze__actions">
          <button type="submit" className="btn btn--primary" disabled={status === "loading" || !text.trim()}>
            {status === "loading" ? "Inspecting…" : "Inspect text"}
          </button>
          <span className="muted">{text.length.toLocaleString()} chars</span>
        </div>
      </form>

      <div className="analyze__result">
        {status === "idle" ? (
          <div className="state state--empty">
            <p className="state__title">Nothing inspected yet</p>
            <p className="state__detail">
              Pick a preset or paste your own text. The result shows the decision, the score, and every signal that
              fired with the span it matched.
            </p>
          </div>
        ) : null}
        {status === "loading" ? <Loading label="Running rules, heuristics and classifier" /> : null}
        {status === "error" ? <Failure error={error} onRetry={submit} title="Inspection failed" /> : null}
        {status === "success" && result ? <ResultView result={result} text={text} /> : null}
      </div>
    </div>
  );
}
