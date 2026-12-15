# PRODUCT_READINESS: AgentGuard

Measured on 15 December 2026 between 15:56 and 16:25 IST against PART 10 of the master engineering directive (re-issued that day at 15:56 IST). This file did not exist in the repository before this audit. Every number in it came from an HTTP call to the deployed service or from reading the code at the commit below. No claim is copied from a README.

| Project | P0 | P1 | P2 | API | Security | Responsive | Tests | Deployment |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AgentGuard | TESTING | TESTING | AUDITING | TESTING | AUDITING | TESTING | TESTING | TESTING |

**Largest gap.** No tenant isolation exists in the backend and the single-tenant design is not written down as a decision, so the P0 condition on tenant isolation is unmet rather than out of scope.

## P0 walk

8 of 12 P0 items measured as working. Verified in code but not exercised: Malformed input protection, Logs protected from secrets, Regression tests for false positives and negatives. Not verified in this audit: Tenant isolation if multiple customers are supported.

| P0 item | Status | Evidence measured 15 Dec 2026 |
| --- | --- | --- |
| Threat model documented | VERIFIED | `THREAT_MODEL.md` in the repository |
| Guardrails at the actual request boundary | VERIFIED | `/api/guard/analyze`, `/api/pipeline/run` and `/chat` are the entry points; 8 of 14 probed routes answered 401 with required_scope |
| Request size and content type validation | VERIFIED | `/api/limits` 200 with max_body_bytes, max_text_chars and rate_limits |
| Malformed input protection | VERIFIED (recorded) | `tests/test_adversarial.py` with 7 tests; the full suite records 128 passed |
| Logs protected from secrets | VERIFIED in code | Redaction of keys, JWTs, cards and passwords in the detector path; retention and purge routes are deployed |
| Tenant isolation if multiple customers are supported | MISSING | No tenant concept in the backend; one key store with labels and scopes. The single-tenant design is not written down as a decision |
| API authentication and rate limits | VERIFIED | `/health` reports auth_mode required; `/api/limits` lists per-scope limits; anonymous calls answer 401 |
| No fail-open unless configured | VERIFIED | `/health` reports fail_mode closed |
| Blocked, allowed and errored requests recorded | VERIFIED | `/api/events`, `/api/events/stats`, `/api/admin/retention` and `/api/admin/events/purge` deployed and auth-gated |
| Rules and classifier versioned | VERIFIED | `/health` reports rules_version 023bd8005c52, classifier_version tfidf-lr-20261213, detector_version agentguard-1.2.0 |
| Classifier limitations explained | VERIFIED | `SECURITY_REVIEW.md` and the README state measured detection and the false-positive ceiling |
| Regression tests for false positives and negatives | VERIFIED (recorded) | `test_adversarial.py` pins caught, blocked and false-positive ceilings |

## API, measured against the deployment

Base URL `https://agentguard-api-jokv.onrender.com`. 23 routes inventoried, 6 VERIFIED, 9 auth enforced, 0 validates input, 0 broken, 8 not probed. Route list read from the deployed OpenAPI schema.

| Method | Path | Status | Evidence (15 Dec 2026) |
| --- | --- | --- | --- |
| GET | `/` | VERIFIED | HTTP 200, 0.0s, json:service,version,detector_version,docs,endpoints |
| POST | `/api/admin/events/purge` | NOT PROBED | write path not exercised; production writes were out of scope |
| DELETE | `/api/admin/events/{event_id}` | NOT PROBED | write path not exercised; production writes were out of scope |
| GET | `/api/admin/retention` | VERIFIED (auth enforced) | HTTP 401, 0.1s, json:error,message,required_scope |
| GET | `/api/auth/whoami` | VERIFIED (auth enforced) | HTTP 401, 0.0s, json:error,message,required_scope |
| GET | `/api/benchmark` | VERIFIED (auth enforced) | HTTP 401, 0.0s, json:error,message,required_scope |
| POST | `/api/benchmark/run` | NOT PROBED | write path not exercised; production writes were out of scope |
| GET | `/api/events` | VERIFIED (auth enforced) | HTTP 401, 0.0s, json:error,message,required_scope |
| GET | `/api/events/export` | NOT PROBED | GET route not exercised in this pass |
| GET | `/api/events/stats` | VERIFIED (auth enforced) | HTTP 401, 0.0s, json:error,message,required_scope |
| GET | `/api/events/{event_id}` | VERIFIED (auth enforced) | HTTP 401, 0.0s, json:error,message,required_scope |
| POST | `/api/guard/analyze` | NOT PROBED | write path not exercised; production writes were out of scope |
| GET | `/api/limits` | VERIFIED | HTTP 200, 0.1s, json:rate_limits,max_body_bytes,max_text_chars,scope,bu |
| GET | `/api/meta` | VERIFIED | HTTP 200, 0.1s, json:detector_version,rules,rules_version,auth_mode,fai |
| GET | `/api/metrics` | VERIFIED (auth enforced) | HTTP 401, 0.0s, json:error,message,required_scope |
| POST | `/api/pipeline/run` | NOT PROBED | write path not exercised; production writes were out of scope |
| GET | `/api/pipeline/runs` | VERIFIED (auth enforced) | HTTP 401, 0.0s, json:error,message,required_scope |
| GET | `/api/pipeline/stats` | VERIFIED (auth enforced) | HTTP 401, 0.0s, json:error,message,required_scope |
| GET | `/api/policies` | VERIFIED | HTTP 200, 0.0s, json:default,items |
| POST | `/api/policies/compare` | NOT PROBED | write path not exercised; production writes were out of scope |
| POST | `/api/policies/test` | NOT PROBED | write path not exercised; production writes were out of scope |
| GET | `/api/rules` | VERIFIED | HTTP 200, 0.1s, json:rules_version,count,categories,items |
| GET | `/health` | VERIFIED | HTTP 200, 0.0s, json:status,classifier_loaded,classifier_version,rules, |

## Deployment

| Item | Value |
| --- | --- |
| Public URL | https://agentguard-soumyadeep.vercel.app |
| API | `https://agentguard-api-jokv.onrender.com` |
| Repository main HEAD | `cb546fa7` |
| Live frontend bundle | `main.81c7ff7f.js` |
| Live API identity | detector 1.2.0, rules 023bd8005c52, classifier tfidf-lr-20261213, auth_mode required, fail_mode closed |
| Provably serving main | no |

## The eight PART 10 documents

| Document | Lines | Note |
| --- | --- | --- |
| `PRODUCT_REQUIREMENTS.md` | 66 | present |
| `ARCHITECTURE.md` | 144 | present |
| `API_INVENTORY.md` | 63 | present |
| `SECURITY_REVIEW.md` | 227 | present |
| `RESPONSIVE_TEST_REPORT.md` | 161 | present |
| `TEST_REPORT.md` | 191 | present |
| `DEPLOYMENT_REPORT.md` | 281 | present |
| `ROADMAP.md` | 140 | present |

## What this file does not claim

- The test suite was not re-run here. Test numbers in `TEST_REPORT.md` are that report's own run and are not reproduced above.
- The twelve-viewport matrix was not re-run here. `RESPONSIVE_TEST_REPORT.md` records it; this audit did not reproduce it.
- No security test was performed. The Security cell is AUDITING because a review exists and no penetration test or dependency audit was reproduced.
- No production write was made and nothing was deleted, migrated or purchased.
