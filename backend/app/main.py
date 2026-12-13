"""AgentGuard API: prompt-injection detection, audit log and measured benchmark."""

import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware

from app import config
from app.detectors import rules
from app.detectors.classifier import InjectionClassifier
from app.detectors.engine import DETECTOR_VERSION
from app.routes import benchmark, events, guard, pipeline as pipeline_routes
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
    logger.info(
        "startup classifier_loaded=%s rules=%s events_ready=%s",
        app.state.classifier.loaded,
        rules.rule_count(),
        app.state.events_ready,
    )
    yield


app = FastAPI(
    title="AgentGuard API",
    version="1.0.0",
    description=(
        "Inspects untrusted text before it reaches a model or a tool. Three signals: deterministic "
        "rules, structural heuristics and a trained classifier, fused into one score with a per-signal "
        "explanation. Every block and review is logged with its evidence."
    ),
    lifespan=lifespan,
)

_origins = config.ALLOWED_ORIGINS or ["*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials="*" not in _origins,
    allow_origin_regex=config.ALLOWED_ORIGIN_REGEX or None,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)
app.add_middleware(GZipMiddleware, minimum_size=1024)

app.include_router(guard.router, prefix="/api")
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
            "GET /api/events?limit=50",
            "GET /api/events/stats",
            "GET /api/benchmark",
            "POST /api/benchmark/run",
            "GET /api/meta",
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
        "detector_version": DETECTOR_VERSION,
        "events_ready": bool(getattr(app.state, "events_ready", False)),
        "uptime_seconds": round(time.time() - STARTED_AT, 3),
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "errors": [classifier.error] if classifier.error else [],
    }


@app.get("/api/meta")
async def meta():
    classifier = app.state.classifier
    return {
        "detector_version": DETECTOR_VERSION,
        "rules": rules.rule_count(),
        "thresholds": {"block": config.BLOCK_THRESHOLD, "review": config.REVIEW_THRESHOLD},
        "classifier_weight": config.CLASSIFIER_WEIGHT,
        "classifier": classifier.meta,
        "classifier_loaded": classifier.loaded,
        "max_text_chars": config.MAX_TEXT_CHARS,
        "logs_allowed": config.LOG_ALLOWED,
    }
