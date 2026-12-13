# Architecture

## Shape

Three pieces, all free-tier, all Git-linked:

```
browser ──▶ Vercel static build (frontend/)  ──HTTPS──▶  Render web service (backend/)
                                                          FastAPI + scikit-learn model
                                                          SQLite audit log on /tmp
```

- Console: https://agentguard-console-brown.vercel.app
- API: https://agentguard-api-jokv.onrender.com
- Repo: https://github.com/Soumyadeep143/agentguard-guardrails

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

## Enforcement, not advice

`POST /api/pipeline/run` runs the real path a caller takes: guard the input, decide,
then either call the model or stop. On a block it returns 403 with
`downstream.invoked: false`, and the model counter on `/health` does not move. That
counter is how enforcement is proven rather than asserted.

## Data

- `events`: one row per block and per review, with payload prefix (redacted), signal
  scores, matched rules, rules version, model version, timestamp. Bounded by
  `EVENTS_MAX_ROWS`.
- `requests`: one row per request with outcome only. This is the denominator for
  "how many were allowed" and it holds no text.
- `pipeline_runs`: input decision, whether the model was invoked, output decision.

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
