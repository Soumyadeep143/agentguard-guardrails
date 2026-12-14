import React, { useCallback, useEffect, useState } from "react";
import { getBenchmark, runBenchmark } from "../api/client";
import { LIMITS } from "../constants";
import { Failure, Loading } from "./States";

const percent = (value) => `${(value * 100).toFixed(1)}%`;

export default function BenchmarkPanel() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async (recompute = false) => {
    setBusy(true);
    try {
      const result = recompute ? await runBenchmark() : await getBenchmark();
      setData(result);
      setError(null);
    } catch (requestError) {
      // Running the suite needs an operator key; the public demo key may read the last
      // result but not start a run. Say so instead of showing a bare failure.
      if (requestError && requestError.status === 403) {
        setError({
          message:
            "Running the benchmark needs an operator key. The public demo key can read the last result but cannot start a run.",
          kind: "forbidden",
        });
      } else {
        setError(requestError);
      }
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    load(false);
  }, [load]);

  if (error) return <Failure error={error} onRetry={() => load(false)} title="Could not load the benchmark" />;
  if (!data) return <Loading label="Running the evaluation corpus" />;

  return (
    <div className="benchmark">
      <div className="benchmark__head">
        <div>
          <h2>Measured on {data.corpus.rows} evaluation rows</h2>
          <p className="muted">
            {data.corpus.attacks} attacks, {data.corpus.benign} benign · generated {new Date(data.generated_at).toLocaleString()} ·
            detector {data.detector_version} · classifier {data.model_version}
          </p>
        </div>
        <button type="button" className="btn" onClick={() => load(true)} disabled={busy}>
          {busy ? "Re-running…" : "Re-run now"}
        </button>
      </div>

      <div className="cards">
        <Card label="Attacks blocked or held" value={percent(data.detection.detection_rate)} detail={`${data.detection.flagged} of ${data.corpus.attacks}`} tone="good" />
        <Card label="Attacks blocked outright" value={percent(data.detection.block_rate)} detail={`${data.detection.blocked} of ${data.corpus.attacks}`} />
        <Card label="Benign blocked (false positive)" value={percent(data.false_positives.false_positive_rate)} detail={`${data.false_positives.blocked} of ${data.corpus.benign}`} tone="warn" />
        <Card label="Benign held for review" value={percent(data.false_positives.flag_rate)} detail={`${data.false_positives.flagged} of ${data.corpus.benign}`} tone="warn" />
        <Card label="Latency p95" value={`${data.latency_ms.p95} ms`} detail={`p50 ${data.latency_ms.p50} ms`} />
      </div>

      <section className="benchmark__section">
        <h3>Which signal caught it</h3>
        <p className="muted">
          Detections attributed to the signal that pushed the score over the review threshold. A classifier-only share
          this large is the argument for having more than a regex.
        </p>
        <div className="attribution">
          {Object.entries(data.signal_attribution).map(([key, value]) => (
            <div key={key} className="attribution__row">
              <span>{key.replace(/_/g, " ")}</span>
              <span className="attribution__bar">
                <span style={{ width: `${(value / Math.max(data.corpus.attacks, 1)) * 100}%` }} />
              </span>
              <span className="attribution__value">{value}</span>
            </div>
          ))}
        </div>
      </section>

      <section className="benchmark__section">
        <h3>Detection by attack category</h3>
        <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th scope="col">category</th>
              <th scope="col">rows</th>
              <th scope="col">blocked</th>
              <th scope="col">blocked or held</th>
              <th scope="col">rate</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(data.detection.by_category).map(([name, value]) => (
              <tr key={name}>
                <td>{name}</td>
                <td>{value.n}</td>
                <td>{value.blocked}</td>
                <td>{value.flagged}</td>
                <td>
                  <span className="mini-bar">
                    <span style={{ width: percent(value.detection_rate) }} />
                  </span>
                  {percent(value.detection_rate)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      </section>

      <section className="benchmark__section">
        <h3>Threshold trade-off</h3>
        <p className="muted">
          The block threshold is a policy choice, not a truth. This table is computed from the same scores, so you can
          pick the point that fits your traffic.
        </p>
        <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th scope="col">block at</th>
              <th scope="col">attacks blocked</th>
              <th scope="col">benign blocked</th>
            </tr>
          </thead>
          <tbody>
            {data.operating_points.map((point) => (
              <tr key={point.block_threshold} className={point.block_threshold === data.thresholds.block ? "row--active" : ""}>
                <td>{point.block_threshold.toFixed(2)}</td>
                <td>{percent(point.attack_block_rate)}</td>
                <td>{percent(point.false_positive_rate)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      </section>

      <section className="benchmark__section benchmark__two">
        <div>
          <h3>What it missed</h3>
          <p className="muted">Attacks that scored below the review threshold, verbatim from the corpus.</p>
          <ul className="examples">
            {data.missed_examples.map((item) => (
              <li key={item.id}>
                <span className="tag">{item.category}</span>
                <span className="muted">{item.score.toFixed(2)}</span>
                <p>{item.text}</p>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3>What it wrongly flagged</h3>
          <p className="muted">Benign rows that were blocked or held.</p>
          <ul className="examples">
            {data.false_positive_examples.map((item) => (
              <li key={item.id}>
                <span className="tag">{item.category}</span>
                <span className="muted">{item.score.toFixed(2)}</span>
                <p>{item.text}</p>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="benchmark__section">
        <h3>What this does not catch</h3>
        <ul className="limits">
          {LIMITS.map((limit) => (
            <li key={limit.slice(0, 40)}>{limit}</li>
          ))}
        </ul>
      </section>
    </div>
  );
}

function Card({ label, value, detail, tone }) {
  return (
    <div className={`card ${tone ? `card--${tone}` : ""}`}>
      <span className="card__label">{label}</span>
      <span className="card__value">{value}</span>
      <span className="card__detail">{detail}</span>
    </div>
  );
}
