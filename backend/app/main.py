"""AgentGuard API: prompt-injection detection, audit log and measured benchmark."""

import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware

from app import config
from app.detectors import rules
from app.middleware.auth import AuthMiddleware, ContentTypeMiddleware, RequestAuditMiddleware
from app.middleware.headers import SecurityHeadersMiddleware
from app.middleware.limits import BodyLimitMiddleware, RateLimitMiddleware, RateLimiter
from app.security.api_keys import KeyStore, parse_key_spec
from app.services import policies as policies_service
from app.services import requests_log
from app.detectors.classifier import InjectionClassifier
from app.detectors.engine import DETECTOR_VERSION
from app.routes import benchmark, catalog, events, guard, pipeline as pipeline_routes
from app.services import events as events_service
from app.services.pipeline import GuardedModel

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("agentguard.api")

STARTED_AT = time.time()


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.classifier = InjectionClassifier(str(config.MODEL_PATH), str(config.MODEL_META_PATH))
    app.state.classifier.load()
    app.state.benchmark = None
    app.state.benchmark_at = 0.0
    app.state.model = GuardedModel()
    app.state.events_ready = events_service.init_db()
    app.state.requests_ready = requests_log.init_db()
    logger.info(
        "startup classifier_loaded=%s rules=%s events_ready=%s",
        app.state.classifier.loaded,
        rules.rule_count(),
        app.state.events_ready,
    )
    yield


app = FastAPI(
    title="AgentGuard API",
    version="1.2.0",
    description=(
        "Inspects untrusted text before it reaches a model or a tool. Three signals: deterministic "
        "rules, structural heuristics and a trained classifier, fused into one score with a per-signal "
        "explanation. Every block and review is logged with its evidence."
    ),
    lifespan=lifespan,
)

_origins = config.ALLOWED_ORIGINS or ["*"]

# Order matters: the last middleware added is the outermost, so CORS is added last
# and its headers wrap a 429 or 413 as well.
limiter = RateLimiter(config.RATE_LIMITS, enabled=config.RATE_LIMIT_ENABLED)
app.state.limiter = limiter
app.state.key_store = KeyStore(parse_key_spec(config.API_KEY_SPEC))
config.APP_POLICIES = policies_service.parse_app_policies(config.APP_POLICY_SPEC)
app.state.auth_mode = config.AUTH_MODE
app.state.fail_mode = config.FAIL_MODE

# Added innermost first; the last one added is the outermost, so CORS stays outside
# everything and its headers wrap a 401, 403, 413, 415 or 429.
app.add_middleware(ContentTypeMiddleware)
app.add_middleware(BodyLimitMiddleware, max_bytes=config.MAX_BODY_BYTES)
app.add_middleware(AuthMiddleware, store=app.state.key_store, mode=config.AUTH_MODE)
app.add_middleware(RateLimitMiddleware, limiter=limiter)
app.add_middleware(RequestAuditMiddleware, recorder=requests_log.record)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials="*" not in _origins,
    allow_origin_regex=config.ALLOWED_ORIGIN_REGEX or None,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)
app.add_middleware(GZipMiddleware, minimum_size=1024)
# Outermost, so a 401, 403, 413, 415, 429 or 500 carries the same headers as a 200.
app.add_middleware(SecurityHeadersMiddleware)

app.include_router(guard.router, prefix="/api")
app.include_router(catalog.router, prefix="/api")
app.include_router(events.router, prefix="/api")
app.include_router(benchmark.router, prefix="/api")
app.include_router(pipeline_routes.router, prefix="/api")


@app.get("/")
async def root():
    return {
        "service": "AgentGuard",
        "version": app.version,
        "detector_version": DETECTOR_VERSION,
        "docs": "/docs",
        "endpoints": [
            "POST /api/guard/analyze",
            "POST /api/pipeline/run",
            "GET /api/pipeline/runs",
            "GET /api/pipeline/stats",
            "GET /api/events?limit=50&q=&decision=&category=&source=&since=&until=&min_score=",
            "GET /api/events/stats",
            "GET /api/events/export?format=csv|json",
            "GET /api/rules",
            "GET /api/policies",
            "GET /api/metrics",
            "GET /api/benchmark",
            "POST /api/benchmark/run",
            "GET /api/admin/retention",
            "DELETE /api/admin/events/{id}",
            "POST /api/admin/events/purge",
            "GET /api/meta",
            "GET /api/limits",
            "GET /health",
        ],
    }


@app.get("/health")
async def health():
    classifier = app.state.classifier
    return {
        "status": "ok" if classifier.loaded else "degraded",
        "classifier_loaded": classifier.loaded,
        "classifier_version": classifier.version,
        "rules": rules.rule_count(),
        "rules_version": rules.rules_version(),
        "detector_version": DETECTOR_VERSION,
        "auth_mode": app.state.auth_mode,
        "fail_mode": app.state.fail_mode,
        "events_ready": bool(getattr(app.state, "events_ready", False)),
        "uptime_seconds": round(time.time() - STARTED_AT, 3),
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "errors": [classifier.error] if classifier.error else [],
    }


@app.get("/api/limits")
async def limits(request: Request):
    """The limits in force, and how much of this client's budget is left."""
    limiter = request.app.state.limiter
    return {
        "rate_limits": {
            path: {"requests_per_minute": rule[0], "burst": rule[1]} for path, rule in config.RATE_LIMITS.items()
        },
        "max_body_bytes": config.MAX_BODY_BYTES,
        "max_text_chars": config.MAX_TEXT_CHARS,
        # Written to describe the code, not the intent. The bucket is per (credential
        # fingerprint, client address, route); the address is the socket peer unless a
        # trusted proxy is configured, because X-Forwarded-For is caller-supplied.
        "scope": (
            "per credential fingerprint, per client address and per route, in process. "
            "The address is the socket peer; X-Forwarded-For is used only when "
            "TRUST_PROXY_HEADERS is set. Not a defence against an attacker with many addresses."
        ),
        "bucket_key": {
            "credential": "sha256 of the presented key, first 12 hex",
            "address_source": "x-forwarded-for" if config.TRUST_PROXY_HEADERS else "socket peer",
            "trust_proxy_headers": config.TRUST_PROXY_HEADERS,
            "proxy_hops": config.PROXY_HOPS,
        },
        "auth": {
            "mode": app.state.auth_mode,
            "keys_configured": len(app.state.key_store),
            "required_on": ["/api/guard/analyze", "/api/pipeline/run", "/api/events", "/api/benchmark"],
            "public_paths": ["/", "/health", "/docs", "/openapi.json", "/api/limits"],
            "header": "X-API-Key or Authorization: Bearer",
        },
        "fail_mode": app.state.fail_mode,
        "rejections_total": limiter.rejections,
        "checked_total": limiter.hits,
        "retention": events_service.retention_policy(),
        "policies": {
            "default": config.DEFAULT_POLICY,
            "available": sorted(config.POLICIES),
            "per_application": config.APP_POLICIES,
        },
        "on_reject": {"status": 429, "headers": ["Retry-After", "X-RateLimit-Limit", "X-RateLimit-Remaining"]},
    }


@app.get("/api/meta")
async def meta():
    classifier = app.state.classifier
    return {
        "detector_version": DETECTOR_VERSION,
        "rules": rules.rule_count(),
        "rules_version": rules.rules_version(),
        "auth_mode": app.state.auth_mode,
        "fail_mode": app.state.fail_mode,
        "keys": app.state.key_store.public_view(),
        "thresholds": {"block": config.BLOCK_THRESHOLD, "review": config.REVIEW_THRESHOLD},
        "classifier_weight": config.CLASSIFIER_WEIGHT,
        "classifier": classifier.meta,
        "classifier_loaded": classifier.loaded,
        "max_text_chars": config.MAX_TEXT_CHARS,
        "logs_allowed": config.LOG_ALLOWED,
    }
