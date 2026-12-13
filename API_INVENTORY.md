# API_INVENTORY.md

One row per feature, traced from the console to the running backend. "Verified" means the
response body was inspected, not that a button exists. Validation, error handling and
timeouts are listed per row.

| Feature | Endpoint | Backend implementation | Frontend integration | Validation | Response schema handling | Loading / empty / error | Timeout & retry | Status |
|---|---|---|---|---|---|---|---|---|
| Inspect one piece of text | `POST /api/guard/analyze` | `app/routes/guard.py` → `detectors/engine.analyze` (rules, heuristics, classifier, fusion) | `AnalyzePanel` → `api.analyze` | Pydantic: `text` 1-100000 chars, 422 otherwise; body truncated at `MAX_TEXT_CHARS` and flagged with `truncated` | Typed via `AnalyzeResponse`; console reads decision, score, scoring, matches, heuristics, classifier, explanation | Spinner while running; empty state before first run; `Failure` block with retry on error | 30 s client timeout, abort → typed `ApiError`; manual retry | PASS |
| See which signal fired | same response | `scoring.signals`, `matches[].rule_id/start/end`, `heuristics[].score/detail`, `classifier.probability` | `ResultView` renders signal cards, rule list with spans, heuristic table, payload with `<mark>` spans | n/a | Defensive: `matches` and `heuristics` always arrays | Empty-array branches rendered ("No rule matched") | n/a | PASS |
| Send a request through the guarded path | `POST /api/pipeline/run` | `app/services/pipeline.run` → guard message → guard each document → guard tool output → model → guard response | `PipelinePanel` → `api.runPipeline` | Accepts `user_message`, `retrieved_documents[]`, optional `tool_output`; missing message treated as empty and blocked | Trace array plus `downstream.invoked`, `documents.used/blocked`, `enforcement.policy` | Busy state, error block, result panel with per-stage trace | 45 s timeout; 202/403 treated as decisions, not failures | PASS |
| Prove the model was not called | `GET /api/pipeline/stats` | `GuardedModel.invocations` counter | Pipeline tab shows "model invocations total" next to the run button | n/a | `{model_invocations_total, last_input_sha256}` | Falls back silently if the call fails | 30 s | PASS |
| Review pipeline history | `GET /api/pipeline/runs` | `events.list_pipeline_runs` | Pipeline tab "Recent pipeline runs" | `limit` 1-100 | Trace JSON parsed server-side | Empty list renders nothing (section hidden) | 30 s | PASS |
| Audit log of blocked attempts | `GET /api/events` | `events.list_events` | `AuditLog` polls every 8 s | `limit` 1-200, `decision` regex `block\|review\|allow` | Full event object; `redactions`, `redacted`, `original_length` | Loading, empty ("No logged attempts yet"), error with retry | 30 s per poll; polling continues on failure | PASS |
| Event evidence | `GET /api/events/{id}` | `events.get_event` | Row expansion (uses the list payload; the single-event route is used by the API) | integer id | 404 for unknown id | n/a | 30 s | PASS |
| Audit statistics | `GET /api/events/stats` | `events.stats` | Header chips: logged / blocked / held | `include_benchmark` flag | Counts by decision and category, redaction count | Zeros render as 0, not blank | 30 s | PASS |
| Measured detection and false-positive rate | `GET /api/benchmark` | `services/benchmark.run_local` over `data/eval.jsonl` | `BenchmarkPanel` | none needed (read-only) | Typed object: corpus, detection, false_positives, signal_attribution, latency_ms, operating_points, missed_examples | Loading, error with retry, "Re-run now" button | 60 s (first call computes 429 rows) | PASS |
| Recompute the benchmark | `POST /api/benchmark/run` | same | "Re-run now" | none | same | Busy state on the button | 90 s | PASS |
| Service health | `GET /health` | `app/main.py` | Header pill (online / degraded / unreachable), re-polled every 45 s | none | `status`, `classifier_loaded`, `rules`, `detector_version`, `uptime_seconds` | "Connecting" before first response; red banner with the API URL when unreachable | 10 s | PASS |
| Detector and model card | `GET /api/meta` | `app/main.py` | Header facts (rules, detector, thresholds) and footer (training rows, CV ROC AUC) | none | `classifier` card including cross-validation metrics | Hidden until loaded ("—") | 30 s | PASS |
| Secret redaction in stored payloads | inside `events.record` | `app/security/redaction.py` | Audit rows show `[REDACTED:KIND]`; a `redacted` flag is available in the API | n/a | `redactions: [{kind, count}]` on analyze responses and events | n/a | n/a | PASS |

| Rate limits and body cap | every metered route | `app/middleware/limits.py` (token bucket + body cap) | none: the console surfaces the 429 body in its error state | 429/413 JSON bodies; `Retry-After`, `X-RateLimit-*` headers | n/a | n/a | PASS |
| Published limits | `GET /api/limits` | `app/main.py` | API-only | none | limits, body cap, limiter counters | n/a | 30 s | PASS |

## Endpoints with no frontend consumer (API-only)

| Endpoint | Why |
|---|---|
| `GET /api/events/{id}` | Used by API consumers and the tests; the console already holds the full list payload |
| `GET /api/pipeline/stats` | Used by the Pipeline tab, but also the intended probe for an external monitor |

## Notes on validation and failure behaviour

- Every request body is validated by Pydantic before it reaches a detector, so malformed
  input fails at the edge with 422 rather than inside the engine.
- Every client call goes through one `apiFetch` wrapper with an `AbortController` timeout,
  a typed `ApiError` (`network`, `timeout`, `http`) and an explicit `allowStatus` list for
  the two pipeline statuses that are decisions rather than failures.
- The console never renders a spinner without an escape hatch: each panel has an error
  state with a retry action, and the header keeps an offline banner visible with the API
  URL so a sleeping free instance is diagnosable.
