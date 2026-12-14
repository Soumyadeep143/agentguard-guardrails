import React, { useCallback, useEffect, useState } from "react";
import { getEventStats, getEvents } from "../api/client";
import { DECISION_LABEL } from "../constants";
import { Empty, Failure, Loading } from "./States";

export default function AuditLog({ refreshToken }) {
  const [events, setEvents] = useState(null);
  const [stats, setStats] = useState(null);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState("");
  const [openId, setOpenId] = useState(null);

  const load = useCallback(async () => {
    try {
      const [list, summary] = await Promise.all([getEvents(40, filter || null), getEventStats()]);
      setEvents(list.items);
      setStats(summary);
      setError(null);
    } catch (requestError) {
      setError(requestError);
    }
  }, [filter]);

  useEffect(() => {
    load();
    const timer = setInterval(load, 8000);
    return () => clearInterval(timer);
  }, [load, refreshToken]);

  return (
    <div className="audit">
      <div className="audit__bar">
        <div className="stat-chips">
          <span className="stat-chip">
            <strong>{stats ? stats.total.toLocaleString() : "—"}</strong> logged
          </span>
          <span className="stat-chip stat-chip--block">
            <strong>{stats && stats.by_decision.block ? stats.by_decision.block.toLocaleString() : 0}</strong> blocked
          </span>
          <span className="stat-chip stat-chip--review">
            <strong>{stats && stats.by_decision.review ? stats.by_decision.review.toLocaleString() : 0}</strong> held
          </span>
          <span className="stat-chip">auto-refreshes every 8s</span>
        </div>
        <select className="select select--inline" value={filter} onChange={(event) => setFilter(event.target.value)}>
          <option value="">All decisions</option>
          <option value="block">Blocked only</option>
          <option value="review">Held only</option>
        </select>
      </div>

      {error ? <Failure error={error} onRetry={load} title="Could not load the audit log" /> : null}
      {!error && events === null ? <Loading label="Loading audit log" /> : null}
      {!error && events && events.length === 0 ? (
        <Empty
          title="No logged attempts yet"
          detail="Send a payload on the Inspect tab. Every block and hold lands here with its evidence."
        />
      ) : null}

      {events && events.length > 0 ? (
        <ul className="events">
          {events.map((event) => (
            <li key={event.id} className={`event event--${event.decision}`}>
              <button
                type="button"
                className="event__head"
                onClick={() => setOpenId(openId === event.id ? null : event.id)}
                aria-expanded={openId === event.id}
              >
                <span className={`badge badge--${event.decision}`}>{DECISION_LABEL[event.decision]}</span>
                <span className="event__score">{event.score.toFixed(2)}</span>
                <span className="event__time">{new Date(event.created_at).toLocaleTimeString()}</span>
                <span className="event__cats">{event.categories.join(", ") || "no category"}</span>
                <span className="event__excerpt">{event.text.slice(0, 90)}</span>
                <span className="event__chevron" aria-hidden="true">
                  {openId === event.id ? "−" : "+"}
                </span>
              </button>

              {openId === event.id ? (
                <div className="event__body">
                  <p className="event__explanation">{event.explanation}</p>
                  <pre className="payload payload--small">{event.text}</pre>
                  <dl className="facts facts--inline">
                    <div>
                      <dt>request</dt>
                      <dd>{event.request_id}</dd>
                    </div>
                    <div>
                      <dt>source</dt>
                      <dd>{event.source}</dd>
                    </div>
                    <div>
                      <dt>sha256</dt>
                      <dd>{event.text_sha256.slice(0, 16)}…</dd>
                    </div>
                    <div>
                      <dt>latency</dt>
                      <dd>{event.latency_ms} ms</dd>
                    </div>
                  </dl>
                  {event.signals.matches && event.signals.matches.length > 0 ? (
                    <ul className="matches">
                      {event.signals.matches.map((match) => (
                        <li key={match.rule_id}>
                          <span className="tag">{match.category}</span>
                          <code>{match.rule_id}</code>
                          <span className="weight">w {match.weight.toFixed(2)}</span>
                          <span className="match__text">
                            {match.match ? `“${match.match}”` : "(payload text not stored)"}
                          </span>
                        </li>
                      ))}
                    </ul>
                  ) : null}
                  {event.signals.heuristics && event.signals.heuristics.length > 0 ? (
                    <ul className="heuristics">
                      {event.signals.heuristics.map((item) => (
                        <li key={item.name} className="fired">
                          <code>{item.name}</code>
                          <span className="score">{item.score.toFixed(2)}</span>
                          <span className="detail">{item.detail}</span>
                        </li>
                      ))}
                    </ul>
                  ) : null}
                  {event.signals.classifier ? (
                    <p className="muted">
                      classifier P(injection) ={" "}
                      {typeof event.signals.classifier.probability === "number"
                        ? event.signals.classifier.probability.toFixed(3)
                        : "n/a"}{" "}
                      · model {event.signals.classifier.model_version || "unknown"}
                    </p>
                  ) : null}
                </div>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
