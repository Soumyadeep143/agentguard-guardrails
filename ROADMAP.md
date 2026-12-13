# Roadmap

Order matters: P0 is finished and verified before P1 starts, and P2 only after that.
"Verified" means the live deployment shows it, not that the code exists.

## P0 - a guardrail that holds up to review

| Item | Status | Evidence |
| --- | --- | --- |
| Written threat model | PASS | `THREAT_MODEL.md` |
| Guardrail at the real request boundary | PASS | `/api/pipeline/run` returns `downstream.invoked: false`; model counter unchanged |
| Request size cap (64 KB, streamed) | PASS | 413 local and deployed |
| Content-type validation (415) | PASS | `test_non_json_body_is_rejected` |
| Malformed JSON returns 422, never 500 | PASS | Pydantic path, `test_malformed_body_is_a_client_error` |
| No fail-open unless configured | PASS | `FAIL_MODE=closed`, `test_analysis_fails_closed_without_the_classifier` |
| API keys with scopes | PASS | `SECURITY_REVIEW.md`, auth tests |
| Rules and model versioning | PASS | `rules_version` on `/health`, `/api/meta`, every decision |
| Allowed / blocked / errored counted separately | PASS | `requests` table, `/api/events/stats` |
| Classifier limits explained in the product | PASS | console limits panel + `SECURITY_REVIEW.md` |
| Regression tests for false positives and false negatives | PASS | `tests/test_fp_fn_regression.py` |
| Tenant isolation statement | PASS (not applicable, single tenant) | `SECURITY_REVIEW.md` |
| Docs: requirements, architecture, security review, roadmap | PASS | this file and its siblings |

## P1 - the parts a reviewer asks for next

1. Frontend component tests with React Testing Library, on the console's decision,
   audit and pipeline views. Not started.
2. Durable audit storage (persistent disk or external DB) so a restart does not erase
   evidence. Blocked on the no-purchase constraint; a free external Postgres is the
   likely route.
3. Multi-instance-safe rate limiting (shared counter) instead of in-process buckets.
4. Client IP resolution that does not trust a spoofable `X-Forwarded-For` chain.
5. A held-out red-team corpus the team has not tuned against, reported separately from
   the curated one.

## P2 - later

1. Semantic detector (embedding similarity to known attack shapes) as a fourth signal.
2. Multi-turn conversation inspection with state.
3. Webhook or queue delivery of block events to a SIEM.
4. Per-tenant configuration of thresholds and rule packs.
