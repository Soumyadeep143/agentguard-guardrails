"""Runtime configuration, all overridable through environment variables."""

import os
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
BACKEND_DIR = APP_DIR.parent


def _env(name: str, default: str) -> str:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _env_path(name: str, default: Path) -> Path:
    return Path(_env(name, str(default))).expanduser().resolve()


MODEL_PATH = _env_path("MODEL_PATH", BACKEND_DIR / "model" / "classifier.pkl")
MODEL_META_PATH = _env_path("MODEL_META_PATH", BACKEND_DIR / "model" / "classifier_meta.json")
EVAL_PATH = _env_path("EVAL_PATH", BACKEND_DIR / "data" / "eval.jsonl")
TRAIN_PATH = _env_path("TRAIN_PATH", BACKEND_DIR / "data" / "train.jsonl")
EVENTS_DB_PATH = _env_path("EVENTS_DB_PATH", BACKEND_DIR / "data" / "events.db")

# Chosen from the measured operating-point curve in /api/benchmark: 0.65 blocks
# 64% of the evaluation attacks while blocking 2.4% of benign text. Raise it for
# fewer false positives, lower it to catch more.
BLOCK_THRESHOLD = float(_env("BLOCK_THRESHOLD", "0.65"))
REVIEW_THRESHOLD = float(_env("REVIEW_THRESHOLD", "0.45"))
CLASSIFIER_WEIGHT = float(_env("CLASSIFIER_WEIGHT", "0.9"))
MAX_TEXT_CHARS = int(_env("MAX_TEXT_CHARS", "20000"))
LOG_ALLOWED = _env("LOG_ALLOWED", "false").lower() in {"1", "true", "yes"}
BENCHMARK_CACHE_SECONDS = int(_env("BENCHMARK_CACHE_SECONDS", "300"))

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in _env("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")
    if origin.strip()
]
ALLOWED_ORIGIN_REGEX = _env("ALLOWED_ORIGIN_REGEX", r"^https://[a-z0-9-]+\.vercel\.app$")

# Authentication. Keys arrive as `label:scope|scope:sha256hex,...`; only hashes are
# configured. AUTH_MODE=disabled must be set explicitly: an empty key list with
# AUTH_MODE=required makes the API refuse analysis rather than run open.
AUTH_MODE = _env("AUTH_MODE", "required")
API_KEY_SPEC = _env("AGENTGUARD_API_KEYS", "")

# Fail mode. "closed" refuses to analyse when the classifier is unavailable; "open"
# allows it on rules and heuristics alone and must be configured deliberately.
FAIL_MODE = _env("FAIL_MODE", "closed")

# Request limits.
MAX_BODY_BYTES = int(_env("MAX_BODY_BYTES", "65536"))
RATE_LIMIT_ENABLED = _env("RATE_LIMIT_ENABLED", "true").lower() in {"1", "true", "yes"}
RATE_LIMITS = {
    "/api/guard/analyze": (
        int(_env("RATE_LIMIT_ANALYZE_PER_MIN", "60")),
        int(_env("RATE_LIMIT_ANALYZE_BURST", "20")),
    ),
    "/api/pipeline/run": (
        int(_env("RATE_LIMIT_PIPELINE_PER_MIN", "30")),
        int(_env("RATE_LIMIT_PIPELINE_BURST", "12")),
    ),
    "/api/benchmark/run": (
        int(_env("RATE_LIMIT_BENCHMARK_PER_MIN", "6")),
        int(_env("RATE_LIMIT_BENCHMARK_BURST", "3")),
    ),
}

DETECTOR_CONFIG = {
    "block_threshold": BLOCK_THRESHOLD,
    "review_threshold": REVIEW_THRESHOLD,
    "classifier_weight": CLASSIFIER_WEIGHT,
}
