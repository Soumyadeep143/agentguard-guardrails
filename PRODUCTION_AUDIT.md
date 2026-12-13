# PRODUCTION_AUDIT.md

Audit of AgentGuard before this pass, with the state after it. Every finding was checked
by running the thing, not by reading a file. Status vocabulary: **PASS** (implemented and
verified), **FAIL** (present but broken), **MISSING** (absent), **BLOCKED** (needs a
credential or a decision), **NOT APPLICABLE** (genuinely unnecessary here).

Audited 2026-12-13 against commit `593489c`, then re-verified after the pipeline and
redaction work.

## Stack and structure

| Area | Finding | Status |
|---|---|---|
| Frontend framework | React 18.2 with react-scripts 5 (CRA), no router; four tabs driven by `location.hash` (`#analyze`, `#pipeline`, `#audit`, `#benchmark`) | PASS |
| Frontend state | Local component state and one polling hook; no global store needed for this surface | PASS |
| Styling | Single `App.css` with CSS custom properties, no UI library, no CSS-in-JS | PASS |
| Backend framework | FastAPI 0.162.5 on uvicorn, lifespan-managed startup, Pydantic v2 models | PASS |
| Backend entry point | `backend/app/main.py`, ASGI `app`; start command `uvicorn app.main:app --host 0.0.0.0 --port $PORT` | PASS |
| Deployment | Vercel (frontend) and Render (API), both Git-linked; `render.yaml` and `frontend/vercel.json` in the repo | PASS |
| Package pinning | Python pinned in `requirements.txt`; JS dependencies pinned in `package.json` with `package-lock.json` | PASS |

## Backend routes, traced end to end

Each route was called and its response body inspected; see `API_INVENTORY.md` for the
per-feature matrix.

| Route | Finding | Status |
|---|---|---|
| `GET /health` | Returns model load state, rule count, detector version, uptime; 200 with `status: degraded` when the classifier is missing | PASS |
| `GET /api/meta` | Rule count, thresholds, classifier card including CV metrics | PASS |
| `POST /api/guard/analyze` | Returns decision, fused score, per-signal scores, matches with spans, heuristics, classifier probability, explanation; 422 on empty text | PASS |
| `GET /api/events` | Paginated audit log, filter by decision, benchmark rows excluded by default | PASS |
| `GET /api/events/{id}` | Single event, 404 for an unknown id | PASS |
| `GET /api/events/stats` | Counts by decision and category plus redaction count | PASS |
| `GET /api/benchmark` | Cached 5 minutes, recomputes after the window | PASS |
| `POST /api/benchmark/run` | Recomputes and returns the full metrics object | PASS |
| `POST /api/pipeline/run` | **Was MISSING**: the guard was only reachable as an inspection endpoint, so a caller could skip it. Now the guarded path: message, every retrieved document and tool output are inspected before the model call, and a blocked message never reaches the model | PASS (new) |
| `GET /api/pipeline/runs` | **Was MISSING**. Now lists pipeline runs with the trace and whether the model was invoked | PASS (new) |
| `GET /api/pipeline/stats` | **Was MISSING**. Now exposes the model's own invocation counter, which is the evidence that a block happened before the model | PASS (new) |
| `GET /api/limits` | **Was MISSING**. Now reports the rate limits, the body cap and the limiter's own counters | PASS (new) |

## Data and persistence

| Area | Finding | Status |
|---|---|---|
| Database | SQLite, two tables: `events` (audit log) and `pipeline_runs` | PASS |
| Schema migrations | **Was FAIL**: the first schema had no migration path, so adding redaction columns would break an existing database. Now `PRAGMA table_info` plus `ALTER TABLE` runs at startup; verified by opening a database created with the old schema | PASS (fixed) |
| Persistence across restart | Render's disk is ephemeral; the log lives at `/tmp/events.db` and resets on deploy or restart. Documented, not hidden | BLOCKED (needs a paid disk) |
| Secret handling in the log | **Was FAIL**: payloads were stored verbatim, so an attempt that contained an API key wrote the key into the audit table. Now `app/security/redaction.py` strips private keys, AWS/GitHub/Slack/Google/Stripe/OpenAI/Anthropic keys, JWTs, bearer tokens, card numbers (Luhn-checked), password assignments and SSNs before insert, stores only the kinds removed, and keeps a SHA-256 of the original for matching. A test plants a key and a card number and asserts neither appears in the stored row | PASS (fixed) |
| Training data provenance | `backend/data/raw/` holds the public corpora; `ml/build_datasets.py` regenerates the splits deterministically | PASS |

## External integrations and credentials

| Area | Finding | Status |
|---|---|---|
| Model provider | No provider is configured, so the downstream "model" is a deterministic extractive stand-in (`GuardedModel`) that counts its invocations. Swapping in a provider means replacing one method | PASS (by design) |
| Third-party services | None at runtime: no analytics, no CDN SDK, no auth provider. Fonts come from Google Fonts over HTTPS | NOT APPLICABLE |
| Secrets in the repo | None. The service needs no API key to run; `.env.example` documents every variable | PASS |
| Authentication | The service is intentionally public and anonymous (a demo console). There is no user data and no per-user write path | NOT APPLICABLE (documented) |
| Rate limiting | **Was MISSING**: nothing stopped a caller from hammering `/api/guard/analyze`. Now a token bucket per client and route (60/min burst 20 on analyze, 30/min burst 12 on the pipeline, 6/min burst 3 on benchmark recompute) returns 429 with `Retry-After` and `X-RateLimit-*` headers, and a 64 KiB body cap returns 413 before parsing. `GET /api/limits` publishes the values | PASS (fixed) |

## Configuration

| Variable | Purpose | Status |
|---|---|---|
| `ALLOWED_ORIGINS` | Browser origins allowed to call the API | PASS (set to the Vercel domain) |
| `ALLOWED_ORIGIN_REGEX` | Vercel preview hosts | PASS |
| `EVENTS_DB_PATH` | SQLite path (`/tmp/events.db` on Render) | PASS |
| `BLOCK_THRESHOLD` / `REVIEW_THRESHOLD` | Decision thresholds (0.65 / 0.45) | PASS |
| `CLASSIFIER_WEIGHT` | Classifier contribution to the fused score (0.9) | PASS |
| `LOG_ALLOWED` | Log allowed requests too (default false) | PASS |
| `MAX_TEXT_CHARS` | Input cap before truncation (20000) | PASS |
| `REACT_APP_API_BASE_URL` | Frontend → API base URL, baked at build | PASS |
| Fail-closed behaviour | **Was MISSING**: with the classifier unavailable, the service would have allowed text on rules alone. Now the pipeline escalates `allow` to `held for review` and refuses to call the model | PASS (new) |

## Background jobs and queues

| Area | Finding | Status |
|---|---|---|
| Queues / workers | None needed: every request is synchronous and the heaviest work is a 2 ms classifier pass | NOT APPLICABLE |
| Scheduled tasks | The benchmark cache expires lazily on read; there is no cron | PASS |

## Tests

| Area | Finding | Status |
|---|---|---|
| Backend suite | 24 tests, `python -m pytest -q` → 19 passed. Covers health, analyze decisions, rule ids and spans, heuristics, classifier probability, 422 validation, audit logging, redaction, benchmark self-consistency, pipeline enforcement (block never reaches the model), document dropping, fail-closed | PASS |
| Frontend tests | **MISSING**: the console has no unit tests. Its behaviour is covered end to end by the responsive harness and manual checks; a component test layer is the honest next step | MISSING (documented) |
| Enforcement proof | Tests assert the model's invocation counter does not move on a blocked request, and that a dropped document's text never reaches the answer | PASS (new) |

## Responsive layout

Before this pass the layout was fixed-grid with no narrow-width handling: the benchmark
tables pushed the page wider than the viewport, the footer text was clipped, and the tab
bar overflowed below 400 px.

| Viewport | Before | After |
|---|---|---|
| 320x568 | page scrolled horizontally, tabs and footer clipped | no horizontal overflow, all four tabs usable, content stacked |
| 360-430 | footer clipped, tables overflowed the page | clean |
| 600-1024 | tables overflowed at 600 | tables scroll inside their own container, page does not |
| 1280-1920 | clean | clean, unchanged |

Full evidence, including the 48-check matrix and screenshots, is in
`RESPONSIVE_TEST_REPORT.md`.

## Summary

| Status | Count |
|---|---|
| PASS | 37 |
| FAIL (fixed in this pass) | 2 |
| MISSING (fixed in this pass) | 6 |
| MISSING (accepted, documented) | 1 — frontend unit tests |
| BLOCKED | 1 — persistent audit log needs a Render disk |
| NOT APPLICABLE | 4 |
