# DEPLOYMENT_REPORT.md

## Live URLs

| Service | URL | Host |
|---|---|---|
| Console | https://agentguard-console-brown.vercel.app | Vercel, project `agentguard-console` (`prj_DS9zPtaBhLiCGkAdNQF1j3aGueQU`) |
| API | https://agentguard-api-jokv.onrender.com | Render, service `agentguard-api` (`srv-dcf95pom7kps73dkcvbg`) |
| API docs | https://agentguard-api-jokv.onrender.com/docs | FastAPI OpenAPI |
| Health | https://agentguard-api-jokv.onrender.com/health | Render health check path |
| Repository | https://github.com/Soumyadeep143/agentguard-guardrails | GitHub, branch `main` |

## How deploys happen

Both services are Git-linked to `main`. Pushing is the only deploy mechanism used; no
deploy was triggered by hand after the initial project creation.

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

## Verification performed on the live deployment

```
$ curl -s -o /dev/null -w '%{http_code}\n' https://agentguard-console-brown.vercel.app/
200

$ curl -s https://agentguard-api-jokv.onrender.com/health | jq -c '{status,rules,detector_version}'
{"status":"ok","rules":39,"detector_version":"agentguard-1.0.0"}

$ curl -s -X POST https://agentguard-api-jokv.onrender.com/api/benchmark/run \
    | jq -c '{rows:.corpus.rows, detection_rate:.detection.detection_rate, fpr:.false_positives.false_positive_rate}'
{"rows":429,"detection_rate":0.8508,"fpr":0.0242}
```

CORS: a preflight from the Vercel origin is answered with that origin echoed; a request from
an unknown origin gets no `access-control-allow-origin` header.

Enforcement on the deployed API is verified in the report that accompanies this commit: a
blocked message returns 403 with `downstream.invoked: false`, and `GET /api/pipeline/stats`
shows the model counter unchanged.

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
