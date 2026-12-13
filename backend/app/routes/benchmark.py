"""Benchmark endpoints: measured rates over the evaluation corpus."""

import time

from fastapi import APIRouter, Request

from app import config
from app.detectors import engine
from app.services import benchmark

router = APIRouter(tags=["benchmark"])


def _meta(request: Request):
    classifier = request.app.state.classifier
    return {
        "detector_version": engine.DETECTOR_VERSION,
        "model_version": classifier.version,
        "thresholds": {"block": config.BLOCK_THRESHOLD, "review": config.REVIEW_THRESHOLD},
    }


@router.get("/benchmark")
async def get_benchmark(request: Request):
    """Cached benchmark result; computed on first request and after the cache window."""
    state = request.app.state
    age = time.time() - (state.benchmark_at or 0)
    if state.benchmark is None or age > config.BENCHMARK_CACHE_SECONDS:
        state.benchmark = benchmark.run_local(
            lambda text: engine.analyze(text, state.classifier, config.DETECTOR_CONFIG, config.MAX_TEXT_CHARS),
            _meta(request),
        )
        state.benchmark_at = time.time()
    return {**state.benchmark, "cached": age <= config.BENCHMARK_CACHE_SECONDS, "age_seconds": round(age, 1)}


@router.post("/benchmark/run")
async def run_benchmark(request: Request):
    """Recompute the benchmark now."""
    state = request.app.state
    state.benchmark = benchmark.run_local(
        lambda text: engine.analyze(text, state.classifier, config.DETECTOR_CONFIG, config.MAX_TEXT_CHARS),
        _meta(request),
    )
    state.benchmark_at = time.time()
    return {**state.benchmark, "cached": False, "age_seconds": 0.0}
