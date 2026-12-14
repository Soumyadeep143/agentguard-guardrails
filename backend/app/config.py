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
# Whether to believe X-Forwarded-For when identifying a client for rate limiting.
# It is off by default: the header is caller-supplied, so trusting it by default lets a
# caller mint a fresh bucket per request. Turn it on only behind an edge that sets the
# header itself, and set PROXY_HOPS to how many proxies append to the chain.
TRUST_PROXY_HEADERS = _env("TRUST_PROXY_HEADERS", "false").lower() in {"1", "true", "yes"}
PROXY_HOPS = max(1, int(_env("PROXY_HOPS", "1")))

BLOCK_THRESHOLD = float(_env("BLOCK_THRESHOLD", "0.65"))
REVIEW_THRESHOLD = float(_env("REVIEW_THRESHOLD", "0.45"))
CLASSIFIER_WEIGHT = float(_env("CLASSIFIER_WEIGHT", "0.9"))
MAX_TEXT_CHARS = int(_env("MAX_TEXT_CHARS", "20000"))
LOG_ALLOWED = _env("LOG_ALLOWED", "false").lower() in {"1", "true", "yes"}
BENCHMARK_CACHE_SECONDS = int(_env("BENCHMARK_CACHE_SECONDS", "300"))

# A guarded request carries a user message, retrieved documents and an optional tool
# output. Each field is length-capped and the document count is capped so a caller
# cannot turn one request into unbounded detector work.
MAX_DOCUMENTS = int(_env("MAX_DOCUMENTS", "50"))
MAX_PIPELINE_FIELD_CHARS = int(_env("MAX_PIPELINE_FIELD_CHARS", "100000"))

# Audit evidence storage. These three settings are the retention, redaction and
# deletion policy the security review refers to; each is enforced in
# app/services/events.py and reported on GET /api/admin/retention.
EVENTS_MAX_ROWS = int(_env("EVENTS_MAX_ROWS", "5000"))  # 0 disables the row cap
EVENTS_RETENTION_DAYS = int(_env("EVENTS_RETENTION_DAYS", "30"))  # 0 disables the age cap
REDACTION_ENABLED = _env("REDACTION_ENABLED", "true").lower() in {"1", "true", "yes"}
STORE_PAYLOAD_TEXT = _env("STORE_PAYLOAD_TEXT", "true").lower() in {"1", "true", "yes"}
MAX_STORED_TEXT_CHARS = int(_env("MAX_STORED_TEXT_CHARS", "4000"))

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
    # The routes below were unmetered in the first deployment. `/api/events` returns
    # stored payloads and `/api/benchmark` recomputes the whole evaluation set, so
    # both are exactly the kind of route that needs a bucket.
    "/api/benchmark": (
        int(_env("RATE_LIMIT_BENCHMARK_READ_PER_MIN", "30")),
        int(_env("RATE_LIMIT_BENCHMARK_READ_BURST", "10")),
    ),
    "/api/events": (
        int(_env("RATE_LIMIT_EVENTS_PER_MIN", "120")),
        int(_env("RATE_LIMIT_EVENTS_BURST", "40")),
    ),
    "/api/events/": (
        int(_env("RATE_LIMIT_EVENTS_PER_MIN", "120")),
        int(_env("RATE_LIMIT_EVENTS_BURST", "40")),
    ),
    "/api/pipeline/": (
        int(_env("RATE_LIMIT_PIPELINE_READ_PER_MIN", "120")),
        int(_env("RATE_LIMIT_PIPELINE_READ_BURST", "40")),
    ),
    "/api/admin/": (
        int(_env("RATE_LIMIT_ADMIN_PER_MIN", "30")),
        int(_env("RATE_LIMIT_ADMIN_BURST", "10")),
    ),
}

DETECTOR_CONFIG = {
    "block_threshold": BLOCK_THRESHOLD,
    "review_threshold": REVIEW_THRESHOLD,
    "classifier_weight": CLASSIFIER_WEIGHT,
}

# Named detection policies. A caller picks one per request (`policy` on the analyze
# body) instead of having to redeploy to change a threshold, and the policy that was
# applied is returned with the decision. "balanced" is built from the environment so
# the existing BLOCK_THRESHOLD / REVIEW_THRESHOLD keep working.
POLICIES = {
    "strict": {
        "block_threshold": float(_env("POLICY_STRICT_BLOCK", "0.55")),
        "review_threshold": float(_env("POLICY_STRICT_REVIEW", "0.35")),
        "classifier_weight": CLASSIFIER_WEIGHT,
        "description": "Blocks more, and flags more for review. Use where a false positive is cheaper than a miss.",
    },
    "balanced": {
        "block_threshold": BLOCK_THRESHOLD,
        "review_threshold": REVIEW_THRESHOLD,
        "classifier_weight": CLASSIFIER_WEIGHT,
        "description": "The measured operating point: 64.1% of evaluation attacks blocked, 2.4% of benign rows blocked.",
    },
    "permissive": {
        "block_threshold": float(_env("POLICY_PERMISSIVE_BLOCK", "0.80")),
        "review_threshold": float(_env("POLICY_PERMISSIVE_REVIEW", "0.60")),
        "classifier_weight": CLASSIFIER_WEIGHT,
        "description": "Only high-confidence blocks. Fewer false positives, more misses.",
    },
}
DEFAULT_POLICY = _env("DEFAULT_POLICY", "balanced")
# Per-application policies: `label:policy` sets an application default, `label:policy!`
# pins it so a request from that application cannot loosen its own guard.
APP_POLICY_SPEC = _env("AGENTGUARD_APP_POLICIES", "")
# Filled at startup from APP_POLICY_SPEC; declared here so a lookup never has to guess.
APP_POLICIES: dict = {}
if DEFAULT_POLICY not in POLICIES:
    DEFAULT_POLICY = "balanced"

RETENTION_CONFIG = {
    "max_rows": EVENTS_MAX_ROWS,
    "retention_days": EVENTS_RETENTION_DAYS,
    "redaction_enabled": REDACTION_ENABLED,
    "store_payload_text": STORE_PAYLOAD_TEXT,
    "max_stored_text_chars": MAX_STORED_TEXT_CHARS,
}
