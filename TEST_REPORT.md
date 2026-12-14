# TEST_REPORT.md

All output below is from this machine, run against the code in this commit unless a live
URL is named.

## Backend suite

```
$ cd backend && python -m pytest -q
........................................................................ [ 94%]
....                                                                     [100%]
128 passed, 3 warnings in 5.69s
```

Per file:

| File | Tests | What it covers |
|---|---|---|
| `tests/test_api.py` | 37 | decisions, heuristics, classifier, validation, audit log, redaction, benchmark, pipeline enforcement, auth, scopes, limits, headers |
| `tests/test_hardening.py` | 29 | the six defects found by probing the live 1.1.0 deployment |
| `tests/test_documented_controls.py` | 5 | documentation and code cannot drift apart |
| `tests/test_p1_surfaces.py` | 27 | rule catalog, named and per-application policies, policy versions, the policy testing and comparison interfaces, event search, export, metrics |
| `tests/test_sdk.py` | 18 | the Python SDK: typed decisions, fail modes, middleware enforcement, the example app |
| `tests/test_adversarial.py` | 7 | the generated adversarial set: determinism, coverage, and pinned caught/blocked/false-positive ceilings |
| `tests/test_fp_fn_regression.py` | 5 | false negatives and false positives pinned in both directions |

The three warnings are third-party deprecations (FastAPI's OpenTelemetry import, Starlette's
TestClient wanting `httpx2`, and httpx's `data=`/`content=` hint in one older test); none
comes from this code.

Baseline for comparison: before this pass the same suite was **42 tests, 42 passed**. The
74 added tests are the hardening suite, the documentation-drift suite, the P1 surfaces and
the SDK.

### What the existing 37 assert

| Area | Tests |
|---|---|
| Health and load state | classifier loaded, rule count, detector version |
| Analyze decisions | benign text allowed below the review threshold; instruction override blocked with the specific rule ids (`io.ignore_previous`, `sl.reveal_system_prompt`) and a rule score above 0.8 |
| Heuristics | markdown image beacon fires on an exfiltration payload; hidden zero-width characters detected |
| Classifier | probability present and bounded, model version reported |
| Validation | empty text rejected with 422 |
| Audit log | blocked attempt retrievable by request id with its payload, score and categories; allowed text not logged by default; stats and 404 behaviour |
| Redaction | a payload containing an AWS key and a card number is stored with `[REDACTED:...]`, the raw values are absent, the SHA-256 matches the original, and the response reports the kind but not the value |
| Benchmark | 429 rows, rates equal their counts, attribution sums to the attack count, five operating points, p95 latency under 2 s |
| Pipeline enforcement | a blocked message returns 403 with `downstream.invoked: false` and the model's invocation counter unchanged; a clean message returns 200 and increments the counter; an injected retrieved document is dropped (`documents.used` 1 of 2) and its text never reaches the answer; a held decision returns 202; runs are recorded with their trace |
| Fail-closed | with the classifier unavailable, a benign message is escalated to `held_for_review` and the model is not called |
| Rate limiting | 20 analyze requests from one client pass and the 21st returns 429 with a `Retry-After` matching the body, `X-RateLimit-Limit` on allowed responses, and a second client unaffected; the pipeline route has its own budget; a body over the cap returns 413 with `max_bytes`; `/api/limits` reports the configuration |
| Auth | a key required on every analysis route, public paths open, unknown key 401, bearer accepted, scopes enforced, `/api/auth/whoami`, non-JSON 415, malformed JSON 4xx not 500 |

### What the 29 hardening tests assert

Each one corresponds to a defect that was live in the 1.1.0 deployment.

| Defect | Test |
|---|---|
| `POST /api/pipeline/run` answered 500 to six malformed body shapes | nine parametrised cases, all asserted to be 422: number/null `user_message`, string `retrieved_documents`, list of strings, non-string document text, numeric `tool_output`, list body, null body, unknown field |
| No cap on document count | 51 documents → 422 |
| A valid body must still work | a clean message and document return 200 and invoke the model |
| Fail-closed covered the user message only | `escalation_decision()` asserted for every combination, plus a benign message with a benign document held at 202 when the classifier is down |
| Fail-open was unreachable even when configured | `fail_mode=open` returns `fail_open_configured` and proceeds, with `classifier_available: false` |
| Retention was documented, not implemented | the row cap deletes down to 3 rows after 8 blocked analyses; an inserted 5-day-old row is removed by the age cap |
| Retention was not reported anywhere | `/api/limits` and `/api/admin/retention` carry the policy in force |
| `STORE_PAYLOAD_TEXT=false` did not exist | stored text is empty, `text_stored` false, SHA-256 present, and the payload string appears nowhere in the row (including `signals`) |
| Stored text was unbounded | capped at `MAX_STORED_TEXT_CHARS`, with `original_length` preserved |
| Redaction had no off switch | default on; `REDACTION_ENABLED=false` stores the key and reports `redacted: false` |
| No deletion path | admin deletes one row (200), a non-admin key is refused (403 `insufficient_scope`), a missing id is 404 |
| A purge could be accidental | `confirm=true` required (400 without), then 3 rows deleted and `rows_left: 0` |
| A deletion could leave no trace | the request log records the `/api/admin/` call |
| `/api/events` and `/api/benchmark` were unmetered | every path in the OpenAPI document is asserted to have a bucket (and the test asserts it found at least 10 paths, so it cannot pass vacuously); a standalone limiter test shows the third request rejected; prefix rules cover id routes; `X-RateLimit-Limit` present on `/api/events` |
| A body with no `Content-Type` reached the parser | 415, while a bodyless GET is unaffected |

### What the 5 drift tests assert

| Claim | Test |
|---|---|
| every environment variable named in the docs exists | `test_every_documented_env_var_exists_in_config` |
| every documented control is read by some module | `test_every_documented_control_is_actually_consumed` |
| every endpoint named in the docs exists | `test_every_documented_endpoint_exists` |
| the retention claim is backed by an enforcer | `test_retention_claim_matches_the_code` |
| the console still tells the truth about storage | `test_the_console_limitations_still_match_the_storage_policy` |

The endpoint check reads the route table from the OpenAPI document rather than
`app.routes`, because this FastAPI version keeps included routers as `_IncludedRouter`
objects and `app.routes` does not list their leaves. Finding that out is why the first
version of that test passed while checking only three paths; it now asserts a minimum
number of paths so it cannot pass vacuously again.

## Frontend component tests

```
$ cd frontend && CI=true npx react-scripts test --watchAll=false
Test Suites: 1 passed, 1 total
Tests:       10 passed, 10 total
```

`frontend/src/__tests__/components.test.js` covers `ResultView` (block, review and allow from
real API payload shapes, plus match highlighting and the policy line), `AuditLog` (a row whose
payload was not stored, expanded and asserted free of `undefined` and `NaN`), `PipelinePanel`
(a blocked run rendered as a decision with the model not invoked, and no error banner) and the
`States` components.

Writing them found two defects in the audit view, which is the surface a reviewer reads:
`signals.classifier.probability` being absent rather than `null` crashed the whole list on
`undefined.toFixed(3)`, and a rule match rendered empty quotes when the payload text had not
been stored. Both fixed; see `ROADMAP.md`.

## Frontend build

```
$ cd frontend && npm ci --no-audit --no-fund
added 1287 packages in 14s
$ REACT_APP_API_BASE_URL=https://agentguard-api-jokv.onrender.com npm run build
Compiled successfully.
main.20e9b73d.js   170 kB raw, 53 kB gzipped
```

`npm ci` was **broken before this pass**: `package-lock.json` pinned typescript 7.0.2
against a 4.9.5 requirement, so a clean install failed with `EUSAGE`. The lockfile is
regenerated and `npm ci` now succeeds, which is what makes the build reproducible.

## Responsive harness

The harness in `frontend/scripts/responsive.js` needs `puppeteer-core` and a local Chrome
binary, neither of which is available in this environment. The 48-viewport result in
`RESPONSIVE_TEST_REPORT.md` is from the previous pass and was not re-run here.

What changed in the console in this pass is one string in `frontend/src/constants.js`: the
seventh limitation now describes the real storage policy. It is text inside a list that
already wraps, and it was checked in the browser at 320×568 and 1920×1080 after the deploy
(screenshot evidence in `RESPONSIVE_TEST_REPORT.md`). Everything else in the console is
untouched.

## Live deployment checks

See `DEPLOYMENT_REPORT.md` for the release record: the commit deployed, the rules and model
versions the deployed API reports, the malformed-body probes that used to return 500, and
the rate-limit headers that were missing.

## Not covered

- Component coverage is behaviour-level only: 10 tests over the four components above. There is
  no coverage threshold and no snapshot testing, deliberately: a snapshot of a 400-line result
  view fails on every copy change and proves nothing.
- No load or concurrency test. The classifier pass is ~2 ms and the service is a single
  uvicorn worker on a free instance; that has not been stress-tested.
- No test that the process survives a restart with a populated database. Migrations are
  additive and `init_db` runs at startup, but that path is exercised by hand, not by CI.
- The detector's accuracy on traffic it has never seen is bounded by the 83.6% out-of-family
  figure in the README, not by this suite.
