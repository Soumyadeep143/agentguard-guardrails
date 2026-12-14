# Architecture

## Shape

Three pieces, all free-tier, all Git-linked:

```
browser ──▶ Vercel static build (frontend/)  ──HTTPS──▶  Render web service (backend/)
                                                          FastAPI + scikit-learn model
                                                          SQLite audit log on /tmp
```

- Console: https://agentguard-soumyadeep.vercel.app (same deployment as
  `agentguard-console-brown.vercel.app`; both serve the same bundle)
- API: https://agentguard-api-jokv.onrender.com
- Repo: https://github.com/Soumyadeep143/agentguard-guardrails
- SDK: `sdk/` in the same repository, installable with `pip install ./sdk`

A push to `main` is the only way either service deploys. No manual deploy is triggered.

## Request path

Middleware is added innermost first, so a request passes through this order:

```
GZip
 └ CORS                     headers on every response, including 401/403/413/415/429
   └ RequestAudit           counts allowed / blocked / rejected / errored, stores no payload
     └ RateLimit            per-IP and per-key token buckets, 429 + Retry-After
       └ Auth               X-API-Key or Authorization: Bearer, per-route scopes, 401 / 403
         └ BodyLimit        streams the body, aborts past 64 KB with 413
           └ ContentType    non-JSON body on POST/PUT/PATCH gets 415
             └ route        Pydantic validation (422), then detection
```

Authentication sits outside the parsers on purpose: an unauthenticated request never
reaches a detector, so probing the detector requires a key and costs rate limit.

## Detection

`app/detectors/engine.py` runs three signals and combines them:

1. **Rules** (`rules.py`) - deterministic regexes with weights and ids, versioned by a
   hash of the rule set (`rules_version`, 12 hex chars) that is returned with every
   decision and on `/health`, so an audit row can be tied to the rules that judged it.
2. **Heuristics** (`heuristics.py`) - structural signals: instruction verbs aimed at a
   model, role-play framing, delimiter spoofing, encoded blobs, tool-name invocation.
3. **Classifier** (`classifier.py`) - TF-IDF word and character n-grams into logistic
   regression, trained on `backend/data/train.jsonl`, evaluated on `eval.jsonl`. The
   model version and training size are published on `/api/meta`.

Scores combine into a decision: `block` at or above the block threshold, `review`
between the review and block thresholds, `allow` below. Every response carries the
per-signal breakdown, the matched rule ids, and the thresholds in force, so a decision
can be argued with.

`FAIL_MODE=closed` (default): if the classifier is not loaded, analysis returns 503
rather than deciding on rules alone. `FAIL_MODE=open` allows a rules-only decision and
says so in `enforcement`.

## Policies

Thresholds are not hard-coded into a request. Three named policies ship (`strict`,
`balanced`, `permissive`), and the one in force is resolved in this order:

1. a **pinned** application policy (`AGENTGUARD_APP_POLICIES="ingest:strict!"`), which a
   request cannot override, so the caller under suspicion is not the one choosing its own
   enforcement;
2. the policy named in the request;
3. the application's default policy;
4. the server default (`DEFAULT_POLICY`, `balanced`).

Every decision returns `policy`, `policy_source` and `policy_version`, where the version is a
hash over that policy's thresholds. A threshold change that is not in a changelog is still
visible in the decision record, the same way `rules_version` ties a decision to its rules.
`POST /api/policies/compare` evaluates two configurations, including unshipped ones, and
reports which texts flip.

## SDK and integration

`sdk/agentguard/` is a standard-library client plus Starlette middleware, so a service can
enforce the decision without hand-rolling an HTTP call. The client is fail-closed: an
unreachable guard raises, and `fail_open=True` is the only way past it, recorded in the
decision's explanation. The middleware reads the body once and replays it to the wrapped app,
returns 403/202 with the decision, 413 over the body cap without inspecting, and 503 when the
guard is unreachable. `examples/fastapi_llm_app.py` is a runnable guarded chat endpoint and is
imported by the test suite so it cannot rot.

## Enforcement, not advice

`POST /api/pipeline/run` runs the real path a caller takes: guard the input, decide,
then either call the model or stop. On a block it returns 403 with
`downstream.invoked: false`, and the model counter on `/health` does not move. That
counter is how enforcement is proven rather than asserted.

## Data

- `events`: one row per block and per review, with the payload prefix (redacted, capped at
  `MAX_STORED_TEXT_CHARS`), signal scores, matched rules, rules version, model version,
  timestamp. Bounded by `EVENTS_MAX_ROWS` and `EVENTS_RETENTION_DAYS`, both enforced after
  every insert. `STORE_PAYLOAD_TEXT=false` keeps only the SHA-256, and drops the rule-match
  fragments with it.
- `requests`: one row per request with outcome only. This is the denominator for "how many
  were allowed", and it holds no text. It also records deletions, so removing evidence
  leaves a trace.
- `pipeline_runs`: input decision, whether the model was invoked, output decision.

Deletion is an API operation behind the `admin` scope: `DELETE /api/admin/events/{id}` and
`POST /api/admin/events/purge?confirm=true`. The policy in force is published by
`GET /api/admin/retention` and echoed in `GET /api/limits`.

Storage is SQLite under `/tmp` on Render, which is ephemeral. A restart loses the log.
Fixing that needs a persistent disk, which is a paid feature; it is listed as a known
limit rather than hidden.

## Failure modes

| Failure | Behaviour | Configured by |
| --- | --- | --- |
| Classifier file missing or corrupt | 503 `classifier_unavailable`, no decision | `FAIL_MODE=closed` |
| Audit store unwritable | Requests still served; `/health` reports `events_ready: false` | - |
| Rate limiter saturated | 429 with `Retry-After`; counters stay in process | `RATE_LIMIT_*` |
| No keys configured | Every protected route returns 401 | `AUTH_MODE=required` |
| Instance restart | Audit log and rate counters reset | Render free tier |

## Local development

```bash
cd backend && python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python scripts/manage_keys.py create --label dev --scopes admin
export AGENTGUARD_API_KEYS='dev:admin:<digest>'
uvicorn app.main:app --reload
```

Console: `cd frontend && REACT_APP_API_KEY=<key> npm start`.

Responsive harness: `cd frontend && npm run build`, serve `build/` on
`http://localhost:3000` (that origin is in the API's CORS list; another port renders the
offline state and measures nothing useful), then `BASE_URL=http://localhost:3000 node
scripts/responsive.js`. It needs `puppeteer-core` (`npm install --no-save puppeteer-core`) and
a Chrome binary at `/usr/bin/google-chrome`. It waits for the benchmark table before
measuring that tab, because measuring it while it loads is how a real overflow survived a
clean run once.
