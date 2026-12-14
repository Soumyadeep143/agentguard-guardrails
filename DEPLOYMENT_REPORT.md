# DEPLOYMENT_REPORT.md

## Live URLs

| Service | URL | Host |
|---|---|---|
| Console | https://agentguard-console-brown.vercel.app | Vercel, project `agentguard-console` (`prj_DS9zPtaBhLiCGkAdNQF1j3aGueQU`) |
| API | https://agentguard-api-jokv.onrender.com | Render, service `agentguard-api` (`srv-dcf95pom7kps73dkcvbg`) |
| API docs | https://agentguard-api-jokv.onrender.com/docs | FastAPI OpenAPI |
| Health | https://agentguard-api-jokv.onrender.com/health | Render health check path |
| Repository | https://github.com/Soumyadeep143/agentguard-guardrails | GitHub, branch `main` |

## Console deployment state and the real cause (2026-12-14, 02:15 IST)

The console stopped deploying after `d1d8dd1`. Thirteen pushes produced no Vercel deployment
record of any kind, while Render redeployed from the same pushes every time.

**Cause, verified: the Vercel account is build-rate-limited.** The push webhook fires and
Vercel receives every push; it refuses to start a build, and a refused build creates no
deployment record at all, which is why the deployment list looked like a broken link. The
commit status on each pushed SHA says so:

```
GET /repos/Soumyadeep143/agentguard-guardrails/commits/2373069/status
  context: Vercel | state: failure
  description: Deployment rate limited - retry in 24 hours.
  target_url: https://vercel.com/soumyadeep143s-projects?upgradeToPro=build-rate-limit

GET /repos/Soumyadeep143/agentguard-guardrails/commits/8650e48/status
  context: Vercel | state: success
  description: Deployment has completed
  target_url: https://vercel.com/soumyadeep143s-projects/agentguard-console/Gynkqj7rtGG9WHh8VwEzAkPAu85U
```

So the GitHub App grant and the webhooks were never the problem. One build got through in a
free slot (`8650e48`), and the pushes after it were refused.

| Commit | Pushed (IST) | Vercel commit status | Deployment | Live console |
|---|---|---|---|---|
| `d1d8dd1` | 13 Dec, earlier | success | 2026-12-13T14:48:04Z, READY | superseded |
| `8650e48` | 14 Dec 01:15 | success, "Deployment has completed" | 2026-12-13T19:45:50Z, READY | superseded |
| `2373069` | 14 Dec 01:18 | failure, "Deployment rate limited - retry in 24 hours." | none | never shipped |
| `e7389fd` | 14 Dec 02:10 | failure, "Deployment rate limited - retry in 24 hours." | none | never shipped |
| `d8de5c6` | 14 Dec 07:34 | success, "Deployment has completed" | 2026-12-14T02:04Z, READY | **live now** |

`d8de5c6` is `main` at the time of writing, so the console is current with the repository for
the first time since `d1d8dd1`. The 320px overflow fix (`2373069`) shipped with it, and the
build after it got a slot: the rate limit frees capacity occasionally rather than blocking for
a full 24 hours, so a refused push costs nothing and the next real commit is another chance.

Verified against the live console after `d8de5c6` went out, at 320x568, 390x844 and 1440x900
with the benchmark tables loaded:

| Check | Result |
|---|---|
| Document width vs viewport | 320 / 320, 390 / 390, 1440 / 1440, zero overflowing elements outside a scroll container |
| The CSS fix is in the deployed bundle | `main.a3543e04.css` contains `minmax(min(320px,100%)` and no longer contains `repeat(auto-fit,minmax(320px,1fr))` |
| Tables rendered | 2 on every viewport |
| API | online, `agentguard-1.2.0`, 85.1% blocked or held, 64.1% blocked, 2.4% false positives |
| Corrected limitation text | present ("Retention is 5,000 rows"); the old "stores payloads in plain text" sentence is gone |

Worth noting for anyone verifying a CSS-only change: the **JS** bundle hash did not change
(`main.20e9b73d.js` before and after), because the fix is in `App.css`. Checking the JS hash
would have looked like the deploy had not landed. The CSS filename and its contents are the
evidence.

**Operational lesson: the deployment list is not a health check; the commit status on the
pushed SHA is.** An empty deployment list is consistent with a refused build, and a refused
build is invisible everywhere except that status. Check
`GET /repos/{owner}/{repo}/commits/{sha}/status` after a push that should have deployed.

Pushing real commits is still the right move: a refused build costs nothing and the limit
frees slots occasionally, as `8650e48` shows. Do not manufacture empty commits to fish for
slots, and do not re-push the same commit.

## Deployment artifact check (2026-12-14)

`scripts/check_deployment_artifact.py` reads the built console and fails on a
credential-shaped **value**. A filename convention is a hope; a pattern match on the value is a
control.

This project is a **static build with no serverless function**, so there is no `filePathMap`
and no function package for a source file to be swept into. That is confirmed by numbers
rather than by assertion, and the check also covers the risk that does apply here: CRA inlines
every `REACT_APP_*` variable into the bundle, so a secret in one is compiled into a file the
browser downloads and no packaging rule can help.

Result against the shipped artifact:

```
$ python scripts/check_deployment_artifact.py --artifact-dir frontend/build \
    --allow-public-value ag_live_... --plant
artifact: frontend/build
files in artifact: 8
functions directory: no
filePathMap entries: 0
env-shaped files in artifact: 0 []
credential-shaped findings: 0
tracked env files in the repository: 0 []
build-time-public variables: 1 ['REACT_APP_API_BASE_URL']
  of those, secret-shaped: 0 []
negative control: planted 9, reported 9, missed []
PASS
```

What each line means:

| Line | Why it matters |
| --- | --- |
| 8 files, no `functions` directory, 0 `filePathMap` entries | static-only: there is nothing to package a source file into |
| 0 env-shaped files in the artifact | no `.env` of any shape reaches the shipped output |
| 0 tracked env files in the repository | `.env.example` templates only; nothing secret is under version control |
| 1 build-time-public variable, 0 secret-shaped | the only `REACT_APP_*` name in play is the API base URL |
| 0 credential-shaped findings | Google, OpenAI, Anthropic, GitHub, AWS, Slack, Stripe, JWT, private-key, Postgres-URI and Vercel-OIDC patterns, scanned over every shipped byte |
| negative control 9 of 9 reported | the scan is proved to fail: nine realistic keys planted into a copy, all nine reported by pattern name |

The console's own scoped key **is** in the bundle, because a static site cannot keep a secret.
It is allowlisted explicitly by value (`--allow-public-value`) rather than by pattern, so an
operator key of the same shape is still a finding. Running the same command without the
allowlist fails on exactly one line: `AGENTGUARD_KEY in static/js/main.f7b8da83.js`. That is
the control working in both directions.

`backend/tests/test_artifact_scanner.py` (20 tests) pins the controls: every pattern matches a
realistic key of its provider, a template line is skipped, a real key 25 characters after the
word "example" is still reported, the script exits 1 on planted keys and 0 on a clean artifact,
and a tracked non-template env file fails the scan.

One correction to the earlier packaging note in this file: `vercel build --prod` does **not**
apply `.vercelignore` (the CLI applies it at upload, not at build), so a shrinking mapped-file
count would have measured something that did not happen. The `.vercelignore` stays because it
narrows what is uploaded; the evidence above replaces the count.

## The console key is a published credential (2026-12-14)

The console is a static site, so the value it sends is in the bundle anyone can download.
It was described as "a scoped key", which read as a secret and was not one. Measured
against the live API with the string lifted out of `main.f7b8da83.js`:

| Probe | Result before | Result now |
| --- | --- | --- |
| `GET /api/auth/whoami` | `label: console`, scopes `analyze, benchmark, benchmark_run, events, pipeline` | same, and the key is now called `PUBLIC_DEMO_KEY` in the code |
| `GET /api/events` | 200, every stored row | 200, only rows this label wrote |
| `GET /api/events/export` | 200, whole store as CSV | 403 `insufficient_scope`, `required_scope: admin` |
| `GET /api/admin/retention` | 403 | 403 |
| `DELETE /api/admin/events/{id}` | 403 | 403 |
| `POST /api/admin/events/purge` | 403 | 403 |
| `POST /api/pipeline/run` | 200, `downstream.invoked: true` | 200, unchanged (the model on this deployment is a stub, so the cost is compute) |
| `POST /api/benchmark/run` | allowed | 403: `benchmark_run` is no longer in the demo scope |
| `Origin: https://attacker-controlled.vercel.app` | allowed by the `*.vercel.app` regex | refused; both console origins are named explicitly |

Three changes carry that:

1. **The audit log is partitioned by key label.** Every row records the label that wrote
   it, and a read is filtered to the caller's label. An admin key reads every label. A row
   outside the caller's partition reads as `404`, not `403`, because a 403 would confirm
   that someone else's row exists at that id.
2. **Bulk export needs `admin`.** Raw stored text leaving in one request is an operator
   action. The console never called it.
3. **The bucket is per credential and per client address.** `X-Forwarded-For` was trusted
   unconditionally, so a caller could mint a fresh bucket per request by rotating the
   header; two forged values landed in two fresh buckets on the live API. It is now
   believed only with `TRUST_PROXY_HEADERS`, and `/api/limits` describes the bucket the
   code actually uses instead of the one the docs described.

`STORE_PAYLOAD_TEXT` was on in the live environment by default (`_env(..., "true")`, not
declared in `render.yaml`), and a probe read its own blocked payload back verbatim. It is
now `false` in the Render environment. With the partition in place it can go back on: a
demo then shows the prompt it blocked, because the row is one the demo itself wrote. That
switch belongs in the same change as the partition, not after it.

## How deploys happen

Both services are Git-linked to `main`. Pushing is the only deploy mechanism used; no
deploy was triggered by hand after the initial project creation, and none was triggered by
hand for the 1.2.0 release either.

- **Vercel**: root directory `frontend`, framework preset `create-react-app`, build
  `npm run build`, output `build` (pinned in `frontend/vercel.json`). `REACT_APP_API_BASE_URL`
  is a project environment variable, read at build time.
- **Render**: `render.yaml` at the repository root describes the service: root directory
  `backend`, build `pip install --upgrade pip && pip install -r requirements.txt`, start
  `uvicorn app.main:app --host 0.0.0.0 --port $PORT`, health check `/health`, auto-deploy on
  push.

## Environment variables in production

| Where | Name | Value |
|---|---|---|
| Vercel | `REACT_APP_API_BASE_URL` | `https://agentguard-api-jokv.onrender.com` |
| Render | `ALLOWED_ORIGINS` | `https://agentguard-console-brown.vercel.app,http://localhost:3000` |
| Render | `ALLOWED_ORIGIN_REGEX` | default `^https://[a-z0-9-]+\.vercel\.app$` (preview deployments) |
| Render | `EVENTS_DB_PATH` | `/tmp/events.db` (ephemeral) |
| Render | `BLOCK_THRESHOLD` | `0.65` |
| Render | `REVIEW_THRESHOLD` | `0.45` |
| Render | `PYTHON_VERSION` | `3.11.9` |
| Render | `MAX_BODY_BYTES` | default `65536` |
| Render | `RATE_LIMIT_ANALYZE_PER_MIN` / `_BURST` | default `60` / `20` |
| Render | `RATE_LIMIT_PIPELINE_PER_MIN` / `_BURST` | default `30` / `12` |
| Render | `RATE_LIMIT_BENCHMARK_PER_MIN` / `_BURST` | default `6` / `3` |
| Render | `RATE_LIMIT_ENABLED` | default `true` |

No secret is configured and none is committed: the service runs without any provider key.

## Release record

| Release | Commit | Deployed | Evidence |
|---|---|---|---|
| 1.1.0 | `d1d8dd1` | API `agentguard-api-jokv`, console bundle `main.33fa14c5.js` | `/health` reported `detector_version: agentguard-1.1.0`, `rules_version: 023bd8005c52` |
| 1.2.0 | `46d9874` (+ docs `fab37d1`, lockfile `422c081`) | API rebuilt from `main` on push | `/health` reports `detector_version: agentguard-1.2.0`, `rules_version: 023bd8005c52`, `auth_mode: required`, `fail_mode: closed`; malformed-body probes below |

The rules are unchanged in 1.2.0, so `rules_version` is deliberately the same hash: only
the request boundary, the storage policy and the fail-mode wiring changed.

### Verification performed against the live 1.2.0 API

```
$ curl -s .../health
{"status":"ok","rules":39,"rules_version":"023bd8005c52","detector_version":"agentguard-1.2.0",
 "auth_mode":"required","fail_mode":"closed"}

# the six bodies that returned 500 on 1.1.0, plus three more
{"user_message":123}                          422
{"user_message":null}                         422
{"retrieved_documents":"notalist"}            422
{"retrieved_documents":["x"]}                 422
{"tool_output":7}                              422
[1,2,3]                                        422
{"user_message":"hi","system_prompt":"x"}      422

# a valid body still works
{"user_message":"Summarise the vendor review.","retrieved_documents":[{"id":"d1",...}]}
  200  decision=completed  downstream.invoked=true  enforcement.policy=standard

# a body with no Content-Type
POST /api/guard/analyze (no Content-Type)      415  {"error":"missing_content_type"}

# the audit route now has a bucket (it had none on 1.1.0)
GET /api/events?limit=1                        x-ratelimit-limit: 120, x-ratelimit-remaining: 39

# the admin surface is closed to the console key
GET /api/admin/retention (console key)        403 insufficient_scope, required_scope: admin

# the retention policy in force is published
GET /api/limits  -> retention {max_rows 5000, retention_days 30, redaction_enabled true,
                                store_payload_text true, max_stored_text_chars 4000,
                                deletion [DELETE /api/admin/events/{id}, POST /api/admin/events/purge]}
```

### Not verified live

- **Deletion end to end on the deployed instance.** It needs the `admin` key, whose
  plaintext exists only in the Render environment; the console key correctly gets 403. The
  path is covered by tests locally (`test_an_admin_can_delete_one_event_and_a_non_admin_cannot`,
  `test_purge_requires_confirmation_and_then_deletes`). To exercise it against production,
  an operator mints a key with `scripts/manage_keys.py` and calls the two routes.
- **Fail-closed on the deployed instance.** Forcing it means making the deployed classifier
  unavailable, which would degrade the live service. The behaviour is covered by
  `test_a_benign_message_with_a_benign_document_is_held_when_the_classifier_is_down` and
  `test_fail_open_is_visible_when_it_is_configured`.
- **Console bundle for 1.2.0.** The Vercel deployment of the console lags the API; at the
  time of writing the project domain still served the 1.1.0 bundle `main.33fa14c5.js`.
  The console change in this release is one string in `frontend/src/constants.js`, so the
  API behaviour above is unaffected. See the release notes at the end of this file.

## Operational characteristics and limits

| Item | Reality |
|---|---|
| Cold start | The free Render instance sleeps after 15 minutes idle; the first request afterwards takes roughly 30-60 s while the service wakes and loads the classifier. The console shows an offline banner with the API URL while that happens. |
| Audit log durability | SQLite lives at `/tmp/events.db` and is lost on deploy or restart. A Render persistent disk plus `EVENTS_DB_PATH` fixes it; that is a paid feature, so it is documented rather than silently broken. |
| Instances | One uvicorn worker, 512 MB. The classifier is a 430 kB pickle and the evaluation corpus is 429 rows, so memory is comfortable. |
| Rate limiting | Token bucket per client and route, in process: 60/min (burst 20) on analyze, 30/min (burst 12) on the pipeline, 6/min (burst 3) on benchmark recompute, 64 KiB body cap. 429 carries `Retry-After`; 413 carries the byte limit. Because state is in process, more workers or instances would each get their own budget. |
| Deployment protection | Vercel protects per-deployment URLs with SSO; the project domain above is the public one to share. |
| Rollback | Vercel keeps the last 10 deployments and Render keeps deploy history; both can be promoted from their dashboards. |
| DNS / custom domain | None configured. Adding one means a Vercel domain and a CNAME; the CORS origin list would need the new host. |

## Manual steps left

None required for the app to work. Optional, in order of value: a Render disk for a
persistent audit log, moving off the free plan to remove cold starts, and a custom domain
(with `ALLOWED_ORIGINS` updated to match).
