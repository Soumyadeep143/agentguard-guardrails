# API_INVENTORY.md

One row per feature, traced from the console to the running backend. "Verified" means the
response body was inspected, not that a button exists. Validation, error handling and
timeouts are listed per row.

Status vocabulary follows the master directive: **Verified** (called live and the response
inspected), **Missing**, **Broken**, **Blocked**. Every row below is Verified against the
deployed API at `agentguard-1.2.0` unless the row says otherwise.

| Feature | Endpoint | Backend implementation | Frontend integration | Validation | Response schema handling | Loading / empty / error | Timeout & retry | Status |
|---|---|---|---|---|---|---|---|---|
| Inspect one piece of text | `POST /api/guard/analyze` | `app/routes/guard.py` → `detectors/engine.analyze` (rules, heuristics, classifier, fusion) | `AnalyzePanel` → `api.analyze` | Pydantic: `text` 1-100000 chars, 422 otherwise; body truncated at `MAX_TEXT_CHARS` and flagged with `truncated` | Typed via `AnalyzeResponse`; console reads decision, score, scoring, matches, heuristics, classifier, explanation | Spinner while running; empty state before first run; `Failure` block with retry on error | 30 s client timeout, abort → typed `ApiError`; manual retry | PASS |
| See which signal fired | same response | `scoring.signals`, `matches[].rule_id/start/end`, `heuristics[].score/detail`, `classifier.probability` | `ResultView` renders signal cards, rule list with spans, heuristic table, payload with `<mark>` spans | n/a | Defensive: `matches` and `heuristics` always arrays | Empty-array branches rendered ("No rule matched") | n/a | PASS |
| Send a request through the guarded path | `POST /api/pipeline/run` | `app/services/pipeline.run` → guard message → guard each document → guard tool output → model → guard response | `PipelinePanel` → `api.runPipeline` | `PipelineRequest`: `user_message` and `tool_output` strings up to 100 000 chars, `retrieved_documents[]` up to `MAX_DOCUMENTS` (50) with `extra="forbid"`; any wrong shape is 422, not a 500 | Trace array plus `downstream.invoked`, `documents.used/blocked`, `enforcement.policy` | Busy state, error block, result panel with per-stage trace | 45 s timeout; 202/403 treated as decisions, not failures | PASS |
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
| Search the audit log | `GET /api/events` | `events.search_events` | `AuditLog` (decision filter); the rest are API-only | `limit` 1-200, `offset`, `decision`, `q` (substring over stored text, explanation, categories), `category`, `source`, `since`/`until`, `min_score`/`max_score`; every value is a bound SQL parameter | `items[]`, `total`, `limit`, `offset`, `has_more` | Empty list renders the empty state | 30 s | PASS |
| Safe export | `GET /api/events/export` | `events.export_rows` + `csv` | API-only | `format=csv|json`, `limit` 1-5000, `decision`, `include_benchmark`; **`admin` scope** (a bulk dump is an operator action) | CSV with a fixed column set or the JSON rows; `X-AgentGuard-Export-Rows` and `X-AgentGuard-Export-Note` headers | n/a | 30 s | PASS |
| Python SDK (client) | calls `POST /api/guard/analyze`, `POST /api/pipeline/run` | `sdk/agentguard/client.py` | `sdk/README.md`, `examples/fastapi_llm_app.py` | `base_url` and `api_key` required at construction; 5 s timeout per call; typed `Decision`; an unknown decision is an error, not a default | `Decision` (decision, score, policy, request_id, explanation, thresholds, categories, matches) or the pipeline dict | fail-closed raises `AgentGuardError`; `fail_open=True` returns allow and says so in `explanation` | 5 s default, configurable | PASS |
| Python SDK (middleware) | wraps any ASGI app | `sdk/agentguard/middleware.py` | `examples/fastapi_llm_app.py` | `paths` scoping, `max_body_bytes` 413 before inspection, 422 for a non-object body, a missing field or a non-string field | 403 blocked / 202 held with the decision body; 503 when unreachable and fail-closed | the handler never runs on a block | n/a | PASS |
| Per-application policies | applied on `POST /api/guard/analyze` and `POST /api/pipeline/run` | `services/policies.resolve_policy` + `AGENTGUARD_APP_POLICIES` | none: configuration | a malformed spec raises at startup; an unknown requested policy is 422 | the decision carries `policy` and `policy_source`; `/api/limits` publishes the per-application map | n/a | n/a | PASS |
| Policy versions and comparison | `POST /api/policies/compare` | `services/policies.policy_version` + `routes/catalog.compare_policies` | API-only | two policy objects (thresholds validated 0-1, review <= block), 1-20 texts, `analyze` scope | per-side counts and version hashes, `flips[]`, `flip_count`, `recorded: false` | n/a | 30 s | PASS |
| Policy testing interface | `POST /api/policies/test` | `routes/catalog.test_policies` | API-only | 1-20 texts, each up to `MAX_TEXT_CHARS`; `compare` up to 4; `analyze` scope; unknown policy 422 | per-text decisions under each policy, a per-policy summary, `recorded: false` | n/a | 30 s | PASS |
| Rule-level explanations | `GET /api/rules` | `rules.catalog` | API-only (public, no key) | optional `category` | every rule with id, category, weight, description, pattern, plus `rules_version` | n/a | 30 s | PASS |
| Detection policies | `GET /api/policies` | `config.POLICIES` | API-only (public, no key) | none | name, description, block/review thresholds, classifier weight, server default | n/a | 30 s | PASS |
| Usage metrics | `GET /api/metrics` | `requests_log.metrics` | API-only | `window_hours` 1-168; `events` scope; bounded to 5000 rows | outcomes, per-path and per-key counts, latency p50/p90/p95/p99/max | n/a | 30 s | PASS |
| Retention policy in force | `GET /api/admin/retention` | `events.retention_policy` + `events.count_events` | API-only; the console states the policy in its limitation list | `admin` scope | `max_rows`, `retention_days`, `redaction_enabled`, `store_payload_text`, `max_stored_text_chars`, `rows_now`, `deletion[]` | n/a | 30 s | PASS |
| Delete one audit row | `DELETE /api/admin/events/{id}` | `events.delete_event` | API-only (an operator action, deliberately not in the console) | `admin` scope, integer id, 404 when absent | `{deleted, id}`; the deletion itself is counted in the request log | n/a | 30 s | PASS |
| Purge audit rows | `POST /api/admin/events/purge` | `events.purge_events` | API-only | `admin` scope, `confirm=true` required (400 otherwise), optional `before` ISO-8601 and `decision` | `{deleted, before, decision, rows_left}` | n/a | 30 s | PASS |

| Rate limits and body cap | every `/api/` route | `app/middleware/limits.py` (token bucket + body cap) + `rule_for` prefix/default lookup | none: the console surfaces the 429 body in its error state | 429/413/415 JSON bodies; `Retry-After`, `X-RateLimit-*` headers | n/a | n/a | PASS |
| Published limits | `GET /api/limits` | `app/main.py` | API-only | none | limits, body cap, limiter counters | n/a | 30 s | PASS |

## Endpoints with no frontend consumer (API-only)

| Endpoint | Why |
|---|---|
| `GET /api/events/{id}` | Used by API consumers and the tests; the console already holds the full list payload |
| `GET /api/pipeline/stats` | Used by the Pipeline tab, but also the intended probe for an external monitor |

## Notes on validation and failure behaviour

- Every request body is validated by Pydantic before it reaches a detector, so malformed
  input fails at the edge with 422 rather than inside the engine. This includes
  `POST /api/pipeline/run`, which accepted a raw dict in 1.1.0 and answered 500 to six
  malformed body shapes; those are pinned as 422 in `tests/test_hardening.py`.
- A body that is not `application/json`, including one with no `Content-Type` header, is
  refused with 415 before any parser sees it.
- Every client call goes through one `apiFetch` wrapper with an `AbortController` timeout,
  a typed `ApiError` (`network`, `timeout`, `http`) and an explicit `allowStatus` list for
  the two pipeline statuses that are decisions rather than failures.
- The console never renders a spinner without an escape hatch: each panel has an error
  state with a retry action, and the header keeps an offline banner visible with the API
  URL so a sleeping free instance is diagnosable.
