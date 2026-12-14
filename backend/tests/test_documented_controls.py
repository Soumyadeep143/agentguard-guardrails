"""Documentation and code must agree.

A security document that describes a control the product does not have is worse than
an absent control: it stops anyone looking. `SECURITY_REVIEW.md` claimed an
`EVENTS_MAX_ROWS` retention bound while no such code path existed, so these tests
exist to make that class of drift fail the build.

Three checks:

1. Every environment variable named in the docs exists in `app/config.py`.
2. Every endpoint named in the docs exists on the app.
3. Every documented control is *consumed* somewhere outside `config.py`, so a knob
   that is declared but never read cannot be documented as if it worked.
"""

import os
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import config  # noqa: E402
from app.main import app  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
DOCS = [
    REPO / "SECURITY_REVIEW.md",
    REPO / "README.md",
    REPO / "DEPLOYMENT_REPORT.md",
    REPO / "THREAT_MODEL.md",
    REPO / "API_INVENTORY.md",
]

# Names that are real but not backend configuration: they belong to the frontend
# build, the hosting platform, or a header.
NOT_BACKEND_CONFIG = {
    "REACT_APP_API_BASE_URL",
    "REACT_APP_API_KEY",
    # The name of the frontend constant, not a backend setting: the value arrives through
    # REACT_APP_API_KEY and is compiled into the bundle.
    "PUBLIC_DEMO_KEY",
    "PYTHON_VERSION",
    "PYTHONPATH",
    "HTTP",
    "HTTPS",
    "JSON",
    "SSN",
    "AWS",
    "JWT",
    "API",
    "URL",
    "CORS",
    "SQL",
    "ID",
    "PII",
    "TTL",
    "CPU",
    "RAM",
    "UPTIME",
    "SHA",
    "CI",
    "CD",
    "LLM",
    "NUL",
}

BACKEND_CONFIG = (REPO / "backend" / "app" / "config.py").read_text(encoding="utf-8")

# control name -> documented somewhere the review refers to it
DOCUMENTED_CONTROLS = {
    "EVENTS_MAX_ROWS",
    "EVENTS_RETENTION_DAYS",
    "REDACTION_ENABLED",
    "STORE_PAYLOAD_TEXT",
    "MAX_STORED_TEXT_CHARS",
    "MAX_BODY_BYTES",
    "MAX_TEXT_CHARS",
    "FAIL_MODE",
    "AUTH_MODE",
    "RATE_LIMIT_ENABLED",
    "MAX_DOCUMENTS",
    "TRUST_PROXY_HEADERS",
    "PROXY_HOPS",
}


def _doc_text() -> str:
    missing = [str(doc) for doc in DOCS if not doc.exists()]
    assert not missing, f"documentation files missing: {missing}"
    return "\n".join(doc.read_text(encoding="utf-8") for doc in DOCS)


def _documented_env_vars() -> set:
    found = set()
    for token in re.findall(r"`([A-Z][A-Z0-9_]{2,})`", _doc_text()):
        if token in NOT_BACKEND_CONFIG:
            continue
        found.add(token)
    return found


def test_every_documented_env_var_exists_in_config():
    undocumented = sorted(name for name in _documented_env_vars() if name not in BACKEND_CONFIG)
    assert not undocumented, (
        "these environment variables are named in the docs but do not exist in app/config.py: "
        f"{undocumented}"
    )


def test_every_documented_control_is_actually_consumed():
    """A knob is only real when some module outside config.py reads it."""
    app_dir = REPO / "backend" / "app"
    sources = {path: path.read_text(encoding="utf-8") for path in app_dir.rglob("*.py") if path.name != "config.py"}
    unread = []
    for name in DOCUMENTED_CONTROLS:
        if not any(f"config.{name}" in text for text in sources.values()):
            unread.append(name)
    assert not unread, f"documented controls with no implementation behind them: {unread}"


def _route_paths() -> set:
    """Every path the app actually serves, from the OpenAPI document."""
    paths = set()
    for path in app.openapi().get("paths", {}):
        paths.add(re.sub(r"\{[^}]+\}", "{}", path))
    return paths


def test_every_documented_endpoint_exists():
    text = _doc_text()
    documented = set()
    for method, path in re.findall(r"\b(GET|POST|PUT|PATCH|DELETE)\s+(/api/[A-Za-z0-9_/{}\-*]+)", text):
        if "*" in path:
            # A wildcard row such as `/api/admin/*` is a scope statement, not a route claim.
            continue
        documented.add((method, re.sub(r"\{[^}]+\}", "{}", path.rstrip("/.,`"))))
    assert documented, "no endpoints were found in the documentation at all"

    available = set()
    for path, operations in app.openapi().get("paths", {}).items():
        normalized = re.sub(r"\{[^}]+\}", "{}", path)
        for method in operations:
            available.add((method.upper(), normalized))

    missing = sorted(item for item in documented if item not in available)
    assert not missing, f"documented endpoints that do not exist: {missing}"


def test_retention_claim_matches_the_code():
    """The exact claim that was false in the first release, pinned as a test."""
    review = (REPO / "SECURITY_REVIEW.md").read_text(encoding="utf-8")
    assert "EVENTS_MAX_ROWS" in review, "the security review no longer documents retention"
    events_source = (REPO / "backend" / "app" / "services" / "events.py").read_text(encoding="utf-8")
    assert "config.EVENTS_MAX_ROWS" in events_source, "the row cap is documented but not enforced"
    assert "def enforce_retention" in events_source, "the retention enforcer is missing"
    assert "DELETE FROM events" in events_source


def test_the_console_limitations_still_match_the_storage_policy():
    """The console tells the user what is stored; keep that sentence true."""
    constants = (REPO / "frontend" / "src" / "constants.js").read_text(encoding="utf-8")
    assert "LIMITS" in constants
    assert "retention" in constants.lower()


def test_the_export_claim_matches_the_code():
    """The review says a bulk export needs admin. It must, in both directions."""
    review = (REPO / "SECURITY_REVIEW.md").read_text(encoding="utf-8")
    assert "/api/events/export" in review and "admin-only" in review
    keys_source = (REPO / "backend" / "app" / "security" / "api_keys.py").read_text(encoding="utf-8")
    assert "ADMIN_ONLY_PATHS" in keys_source and '"/api/events/export"' in keys_source
    # Resolved before the prefix rules, or `/api/events` would grant it by prefix.
    assert "if path in ADMIN_ONLY_PATHS or path.startswith" in keys_source


def test_the_partition_claim_matches_the_code():
    """The review says a key reads only its own label's rows."""
    review = (REPO / "SECURITY_REVIEW.md").read_text(encoding="utf-8")
    assert "partitioned by key label" in review
    events_source = (REPO / "backend" / "app" / "services" / "events.py").read_text(encoding="utf-8")
    assert "key_label" in events_source
    assert "key_label IN" in events_source, "no query filters by label, so the partition is not enforced on reads"
    keys_source = (REPO / "backend" / "app" / "security" / "api_keys.py").read_text(encoding="utf-8")
    assert "def visible_labels" in keys_source


def test_the_rate_limit_claim_matches_the_code():
    """`/api/limits` describes the bucket key. It must describe the one the code uses."""
    review = (REPO / "SECURITY_REVIEW.md").read_text(encoding="utf-8")
    assert "TRUST_PROXY_HEADERS" in review
    limits_source = (REPO / "backend" / "app" / "middleware" / "limits.py").read_text(encoding="utf-8")
    assert "def credential_fingerprint" in limits_source, "the bucket is not keyed per credential"
    assert 'getattr(config, "TRUST_PROXY_HEADERS", False)' in limits_source, (
        "X-Forwarded-For is trusted without being configured"
    )


def test_the_limits_endpoint_describes_the_bucket_it_uses():
    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        body = client.get("/api/limits").json()
    assert "credential fingerprint" in body["scope"]
    assert body["bucket_key"]["trust_proxy_headers"] == config.TRUST_PROXY_HEADERS
    assert body["bucket_key"]["address_source"] == ("x-forwarded-for" if config.TRUST_PROXY_HEADERS else "socket peer")
