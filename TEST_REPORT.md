# TEST_REPORT.md

All output below is from this machine on 2026-12-13, against the code in this commit.

## Backend suite

```
$ cd backend && python -m pytest -q
...................                                              [100%]
24 passed, 2 warnings in 2.95s
```

The two warnings are third-party deprecations (FastAPI's OpenTelemetry import, and
Starlette's TestClient wanting `httpx2`); neither comes from this code.

What the 19 tests assert:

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

## Frontend build

```
$ cd frontend && npm run build
Compiled successfully.
```

No warnings from the app code. The console ships as a single 166 kB bundle (no three.js or
other heavy dependency here).

## Responsive harness

```
$ node frontend/scripts/responsive.js
checked 48 viewport/tab combinations
clean: 48
```

Twelve viewports (320x568 through 1920x1080) times four tabs, with page-level overflow,
per-element overflow outside scroll containers and console errors all asserted. Details in
`RESPONSIVE_TEST_REPORT.md`.

## Live deployment checks

Run against the public URLs after the deploy:

```
$ curl -s -o /dev/null -w '%{http_code}\n' https://agentguard-console-brown.vercel.app/
200
$ curl -s https://agentguard-api-jokv.onrender.com/health | jq -c '{status,rules}'
{"status":"ok","rules":39}
```

Plus the enforcement check recorded in `DEPLOYMENT_REPORT.md`: the deployed pipeline blocks
an injected message and reports `downstream.invoked: false`, and the model counter does not
move.

## Not covered

- No frontend unit or component tests. The console is covered by the responsive harness and
  by manual end-to-end checks; adding React Testing Library coverage for `ResultView` and
  the trace rendering is the next honest step.
- No load or concurrency test. The classifier pass is ~2 ms and the service is a single
  uvicorn worker on a free instance; that has not been stress-tested.
- The detector's accuracy on traffic it has never seen is bounded by the 83.6% out-of-family
  figure in the README, not by this suite.
