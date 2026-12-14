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

## Vercel packaging: no function, no filePathMap (2026-12-14)

The console is a **static build with no serverless function**, so the cross-project concern
about `filePathMap` packaging repository files into a function does not apply here. Evidence,
rather than assumption:

| Check | Result |
|---|---|
| Deployment record (`GET /v13/deployments/{uid}`) | framework `create-react-app`, `builds: 0`, **no `filePathMap` key anywhere in the deployment object** |
| `frontend/vercel.json` | only `buildCommand`, `outputDirectory`, `rewrites` and `headers`; no `functions`, no `builds` |
| An `api/` directory at the repository root or under `frontend/` | none |
| Where the API runs | Render (`render.yaml`), not Vercel |

So there is no function package to bloat and no source file that can be swept into one.

A root `.vercelignore` was added anyway, as prophylaxis rather than as a fix: it excludes env
files of every shape (`!.env.example` kept), `backend/`, `sdk/`, `examples/`, caches,
`node_modules`, `frontend/build/`, local databases and logs. If a function is ever added, the
exclusion list is already correct, and until then it keeps an upload to the console rather
than the whole repository.

I could not re-run `vercel build --prod` to compare file counts: the CLI is not installed here
and linking the project would need the project link rather than the read-only checks above. The
deployment record and the config are the authoritative evidence for "no function", and they
agree.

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
