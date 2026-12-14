import React, { useMemo } from "react";
import { DECISION_HINT, DECISION_LABEL } from "../constants";

function highlight(text, matches) {
  if (!matches || matches.length === 0) return [{ text, marked: false }];
  const spans = matches
    .map((match) => ({ start: match.start, end: match.end, rule: match.rule_id }))
    .filter((span) => span.end > span.start)
    .sort((left, right) => left.start - right.start);

  const segments = [];
  let cursor = 0;
  for (const span of spans) {
    if (span.start > cursor) segments.push({ text: text.slice(cursor, span.start), marked: false });
    const start = Math.max(span.start, cursor);
    if (span.end > start) {
      segments.push({ text: text.slice(start, span.end), marked: true, rule: span.rule });
      cursor = span.end;
    }
  }
  if (cursor < text.length) segments.push({ text: text.slice(cursor), marked: false });
  return segments;
}

export default function ResultView({ result, text }) {
  const segments = useMemo(() => highlight(text, result.matches), [text, result.matches]);
  const signals = result.scoring.signals;

  return (
    <div className="result">
      <div className={`verdict verdict--${result.decision}`}>
        <div>
          <span className="verdict__decision">{DECISION_LABEL[result.decision]}</span>
          <span className="verdict__hint">{DECISION_HINT[result.decision]}</span>
        </div>
        <div className="verdict__score">
          <span className="verdict__number">{result.score.toFixed(2)}</span>
          <span className="verdict__caption">score</span>
        </div>
      </div>

      {result.policy ? (
        <p className="policy-line">
          Decided under policy <strong>{result.policy}</strong>
          {result.policy_source ? ` (${result.policy_source})` : ""}
          {result.policy_version ? ` · version ${result.policy_version}` : ""}
          {" · "}block at {result.thresholds.block}, review at {result.thresholds.review}
        </p>
      ) : null}

      <div className="meter" aria-hidden="true">
        <span
          className={`meter__fill meter__fill--${result.decision}`}
          style={{ width: `${Math.max(result.score * 100, 1)}%` }}
        />
        <span className="meter__mark" style={{ left: `${result.thresholds.review * 100}%` }} title="review threshold" />
        <span className="meter__mark" style={{ left: `${result.thresholds.block * 100}%` }} title="block threshold" />
      </div>
      <p className="explain">{result.explanation}</p>


      <div className="signal-grid">
        <SignalCard name="Rules" score={signals.rules.score} detail={`${signals.rules.matches} match(es)`} weight={1} />
        <SignalCard name="Heuristics" score={signals.heuristics.score} detail={`${signals.heuristics.fired} fired`} weight={1} />
        <SignalCard
          name="Classifier"
          score={signals.classifier.score}
          detail={`P(injection) ${
            typeof signals.classifier.probability === "number" ? signals.classifier.probability.toFixed(3) : "n/a"
          } × ${result.scoring.formula.includes("0.9") ? "0.9" : "1"}`}
          weight={0.9}
        />
      </div>

      <div className="blocks">
        <section>
          <h3>Matched rules</h3>
          {result.matches.length === 0 ? (
            <p className="muted">No rule matched. Any detection here came from the classifier or a heuristic.</p>
          ) : (
            <ul className="matches">
              {result.matches.map((match) => (
                <li key={match.rule_id}>
                  <span className="tag">{match.category}</span>
                  <code>{match.rule_id}</code>
                  <span className="weight">w {match.weight.toFixed(2)}</span>
                  <span className="match__text">“{match.match}”</span>
                  <span className="match__desc">{match.description}</span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section>
          <h3>Heuristics</h3>
          <ul className="heuristics">
            {result.heuristics.map((item) => (
              <li key={item.name} className={item.score > 0 ? "fired" : ""}>
                <code>{item.name}</code>
                <span className="score">{item.score.toFixed(2)}</span>
                <span className="detail">{item.detail}</span>
              </li>
            ))}
          </ul>
        </section>

        <section>
          <h3>Payload with matched spans</h3>
          <pre className="payload">
            {segments.map((segment, index) =>
              segment.marked ? (
                <mark key={index} title={segment.rule}>
                  {segment.text}
                </mark>
              ) : (
                <span key={index}>{segment.text}</span>
              )
            )}
          </pre>
        </section>

        <section>
          <h3>Decision record</h3>
          <dl className="facts">
            <div>
              <dt>request id</dt>
              <dd>{result.request_id}</dd>
            </div>
            <div>
              <dt>logged</dt>
              <dd>{result.logged ? "yes, in the audit log" : "no (allow)"}</dd>
            </div>
            <div>
              <dt>latency</dt>
              <dd>{result.latency_ms} ms</dd>
            </div>
            <div>
              <dt>detector</dt>
              <dd>{result.detector_version}</dd>
            </div>
            <div>
              <dt>classifier</dt>
              <dd>{result.classifier.model_version}</dd>
            </div>
            <div>
              <dt>categories</dt>
              <dd>{result.categories.length ? result.categories.join(", ") : "none"}</dd>
            </div>
          </dl>
        </section>
      </div>
    </div>
  );
}

function SignalCard({ name, score, detail, weight }) {
  return (
    <div className="signal">
      <span className="signal__name">{name}</span>
      <span className="signal__score">{score.toFixed(2)}</span>
      <span className="signal__bar">
        <span style={{ width: `${Math.min(100, score * 100)}%` }} />
      </span>
      <span className="signal__detail">{detail}</span>
    </div>
  );
}
