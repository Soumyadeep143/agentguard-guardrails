# Roadmap

Status vocabulary is the one the master directive uses: **NOT STARTED**, **AUDITING**,
**IMPLEMENTING**, **TESTING**, **BLOCKED**, **VERIFIED**. "VERIFIED" means the live
deployment shows it and a test pins it, not that the code exists.

## Readiness row (PART 10)

| Project | P0 | P1 | P2 | API | Security | Responsive | Tests | Deployment |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AgentGuard | VERIFIED | VERIFIED | PARTIAL | VERIFIED (23 paths + SDK) | VERIFIED | VERIFIED (48/48, 320px fixed) | VERIFIED (128/128) | BLOCKED: console build rate limit; API VERIFIED at `agentguard-1.2.0` |

Notes behind the row, so it cannot be read as better than it is:

- **P0 VERIFIED.** Every P0 item from the directive has a control, a test and a live check:
  threat model, enforcement at the request boundary, size and content-type validation,
  malformed-input handling, log protection, authentication, rate limits on every route,
  fail-open prevented unless configured, blocked/allowed/errored accounting, versioned rules
  and classifier, stated classifier limits, FP and FN regression tests.
- **Tenant isolation: NOT APPLICABLE, stated.** One key set, one event store, one rate-limit
  budget. The directive says to add it only if more than one customer is supported, and the
  product is single-tenant by construction. `SECURITY_REVIEW.md` section 7 item 9 says what
  would have to change to make it multi-tenant, so the omission is a decision rather than an
  oversight.
- **P2 PARTIAL.** Adversarial suite and policy version comparison are done. The rest is
  listed below with a reason each.
- **Console deployment PARTIAL.** The API is live at `1.2.0`. The console deployed at
  `d8de5c6` and was verified live. Everything since then - component tests, two audit-view
  fixes, the policy line under the verdict, `.vercelignore`, the artifact scanner - is
  committed locally and **not deployed**, because the Vercel account hit its build rate limit
  (`api-deployments-free-per-day`, 100 per 24h; commit status `8650e48` and `2373069` both
  report `upgradeToPro=build-rate-limit`). No code defect is involved. The console is one
  release behind, and the readiness row below describes what is in the repository, not only
  what is serving.
- **The console's key is a published identifier, not a secret**, and the code says so
  (`PUBLIC_DEMO_KEY`). It carries `analyze`, `pipeline`, `events`, `benchmark` (read); no
  admin, no `benchmark_run`, no bulk export. The audit log is partitioned by key label, so
  it reads back only the rows it wrote. Measured before and after in
  `DEPLOYMENT_REPORT.md`; pinned by `backend/tests/test_isolation.py` (12 tests).
- **The shipped bundle is checked for credentials**, not assumed clean:
  `scripts/check_deployment_artifact.py` reports 0 credential-shaped values across 8 files,
  0 `filePathMap` entries, 0 env-shaped files, and 9 of 9 planted keys on the negative
  control. `backend/tests/test_artifact_scanner.py` pins it.

## P0 - a guardrail that holds up to review: VERIFIED

| Item | Status | Evidence |
| --- | --- | --- |
| Written threat model | VERIFIED | `THREAT_MODEL.md`, T1-T18 |
| Guardrail at the real request boundary | VERIFIED | `/api/pipeline/run` returns `downstream.invoked: false`; model counter unchanged |
| Request size cap (64 KB, streamed) | VERIFIED | 413 local and deployed |
| Content-type validation (415), including a missing header | VERIFIED | `test_non_json_body_is_rejected`, `test_a_body_with_no_content_type_is_refused` |
| Malformed input returns 422, never 500 | VERIFIED | nine pipeline body shapes pinned in `tests/test_hardening.py` |
| No fail-open unless configured | VERIFIED | `FAIL_MODE=closed` at every pipeline stage; `fail_open_configured` is visible when it is set |
| API keys with scopes | VERIFIED | `SECURITY_REVIEW.md` section 2, auth tests |
| Rate limits on every `/api/` route | VERIFIED | prefix and default rules; `test_no_api_route_ships_without_a_bucket` |
| Rules and model versioning | VERIFIED | `rules_version` and `model_version` on `/health`, `/api/meta`, every decision |
| Allowed / blocked / errored counted separately | VERIFIED | `requests` table, `/api/events/stats`, `/api/metrics` |
| Classifier limits explained in the product | VERIFIED | console limits panel, `SECURITY_REVIEW.md` section 6 |
| Regression tests for false positives and false negatives | VERIFIED | `tests/test_fp_fn_regression.py` plus the generated set |
| Retention, redaction and deletion | VERIFIED | `EVENTS_MAX_ROWS`, `EVENTS_RETENTION_DAYS`, `REDACTION_ENABLED`, `STORE_PAYLOAD_TEXT`, `MAX_STORED_TEXT_CHARS`, `DELETE /api/admin/events/{id}`, `POST /api/admin/events/purge` |
| Documentation drift cannot return quietly | VERIFIED | `tests/test_documented_controls.py` |

## P1 - what makes it adoptable: VERIFIED

| Item | Status | Where |
| --- | --- | --- |
| Developer API keys with scopes | VERIFIED | `app/security/api_keys.py`, `scripts/manage_keys.py` |
| Request inspection with per-signal evidence | VERIFIED | `POST /api/guard/analyze`, console Inspect tab |
| Rule-level explanations | VERIFIED | `GET /api/rules` (id, category, weight, description, pattern) |
| Security event dashboard | VERIFIED | console Audit log tab, `GET /api/events` |
| Event search and filters | VERIFIED | `q`, `category`, `source`, `since`, `until`, `min_score`, `max_score`, `offset`, `total`, `has_more` |
| Configurable detection policies | VERIFIED | `strict` / `balanced` / `permissive`, per request |
| Per-application policies | VERIFIED | `AGENTGUARD_APP_POLICIES`, pinned with `!`, `policy_source` on every decision |
| Safe event export | VERIFIED | `GET /api/events/export?format=csv or json` |
| Usage and request metrics | VERIFIED | `GET /api/metrics` with latency percentiles |
| FastAPI integration middleware | VERIFIED | `sdk/agentguard/middleware.py`, tested against production |
| Python SDK | VERIFIED | `sdk/`, `pip install ./sdk` |
| Example integration with an LLM application | VERIFIED | `examples/fastapi_llm_app.py`, imported by the test suite |
| Policy testing interface | VERIFIED | `POST /api/policies/test`, dry run, writes nothing |

## P2 - differentiation, honestly partial

| Item | Status | Note |
| --- | --- | --- |
| Adversarial test suite | VERIFIED | `backend/ml/adversarial.py`, 384 generated attacks, ceilings pinned, scope caveat beside the number |
| Policy version comparison | VERIFIED | `policy_version` on every decision; `POST /api/policies/compare` |
| Multi-model security evaluation | NOT STARTED | Needs provider keys and spend; not started deliberately |
| Custom detection rules | NOT STARTED | Would need rule authoring, validation and a re-evaluation path before it is safe to offer |
| Webhook notifications | NOT STARTED | Needs a delivery path with retries and signing, not a one-line POST |
| Team-level access controls | NOT STARTED | Depends on the tenancy decision above; meaningless before it |
| Integration with security monitoring platforms | NOT STARTED | Follows webhooks |
| Optional managed security gateway | NOT STARTED | A hosting and support commitment, not a feature |

## Rejected, with reasons

| Item | Why not |
| --- | --- |
| Multi-tenancy now | The directive says choose the simplest secure design that meets the requirement. One tenant is that design; `SECURITY_REVIEW.md` states exactly what would need per-tenant scoping before offering it to several customers |
| Durable audit storage | Needs a paid Render disk. Documented as a limit rather than worked around, because a fake durability claim is worse than an ephemeral store that says so |

## Frontend component tests: DONE (10 tests)

React Testing Library now covers the console's behaviour, which neither the 48-viewport harness
nor the API tests can see. `frontend/src/__tests__/components.test.js`, run with
`npm run test:ci`: **10 tests, 10 passed**.

Covered, in the order of risk they were chosen for:

| Test | What it pins |
| --- | --- |
| `ResultView` block / review / allow | the right label, score, hint and explanation for each decision |
| `ResultView` match highlighting | the matched span is marked in the payload, not only listed |
| `ResultView` policy line | the policy, its source and its version are shown with the thresholds |
| `AuditLog` with `STORE_PAYLOAD_TEXT=false` | a row whose payload was not stored expands without `undefined` or `NaN` |
| `PipelinePanel` blocked run | `downstream.invoked: false` renders as a decision, not as an error banner |
| `States` | retry on failure, empty state, and `role="status"` on loading |

Two real defects came out of writing them, both in the audit view, which is the evidence
surface:

1. **`AuditLog` crashed the whole list when a row's `signals.classifier.probability` was
   missing** rather than `null`. The check was `!== null`, so `undefined.toFixed(3)` threw a
   TypeError and took the page with it. The backend always writes `null`, so this needed a
   partial or older row to fire, which is exactly the kind of row an audit log is asked to
   display. Now guarded with `typeof === "number"`.
2. **The audit row rendered empty quotes** for a rule match when the payload text was not
   stored, because `signals.matches[].match` is dropped with the payload. It now says
   "(payload text not stored)".

The console also gained the policy line in `ResultView`: a decision that does not name the
policy that produced its thresholds is half a record now that policies exist.

## Operational follow-ups

1. Console deploy of the current local batch: waits on the Vercel account build rate limit
   clearing, or on the user opening a push window. The commit status on the pushed SHA is the
   health check; the deployment list is not.
2. Shared rate-limit state if more than one instance ever runs (Redis or similar).
3. Client IP resolution that does not trust a spoofable `X-Forwarded-For` chain.
