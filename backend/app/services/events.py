"""SQLite audit log for blocked and flagged attempts.

What is stored: the payload *after* redaction, the decision, the score, the signals
that fired, the kinds of secret removed (never their values), a SHA-256 of the
original payload so an event can still be matched, and a timestamp.

What is never stored: API keys, tokens, private keys, card numbers, passwords or
SSNs in clear text. `app/security/redaction.py` removes them before insert.
"""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app import config
from app.security.redaction import redact

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decision TEXT NOT NULL,
    score REAL NOT NULL,
    text TEXT NOT NULL,
    text_sha256 TEXT NOT NULL,
    source TEXT NOT NULL,
    categories TEXT NOT NULL,
    signals TEXT NOT NULL,
    explanation TEXT NOT NULL,
    latency_ms REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_created ON events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_decision ON events (decision);

CREATE TABLE IF NOT EXISTS pipeline_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decision TEXT NOT NULL,
    blocked_at TEXT,
    downstream_invoked INTEGER NOT NULL,
    documents_received INTEGER NOT NULL,
    documents_blocked INTEGER NOT NULL,
    total_latency_ms REAL NOT NULL,
    trace TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pipeline_created ON pipeline_runs (created_at DESC);
"""

# Columns added after the first deployment; applied in place, no data loss.
MIGRATIONS = {
    "events": [
        ("redactions", "TEXT NOT NULL DEFAULT '[]'"),
        ("original_length", "INTEGER NOT NULL DEFAULT 0"),
        ("redacted", "INTEGER NOT NULL DEFAULT 0"),
    ]
}


def _connect() -> sqlite3.Connection:
    path = config.EVENTS_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    for table, columns in MIGRATIONS.items():
        existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        for name, ddl in columns:
            if name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")


def init_db() -> bool:
    try:
        with _connect() as conn:
            conn.executescript(SCHEMA)
            _migrate(conn)
        return True
    except Exception:  # pragma: no cover
        return False


def record(result: Dict[str, Any], text: str, source: str, request_id: str) -> bool:
    safe_text, findings = redact(text)
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO events (request_id, created_at, decision, score, text, text_sha256, source, categories, "
                "signals, explanation, latency_ms, redactions, original_length, redacted) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    request_id,
                    datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    result["decision"],
                    result["score"],
                    safe_text,
                    hashlib.sha256(text.encode("utf-8")).hexdigest(),
                    source,
                    json.dumps(result["categories"]),
                    json.dumps(
                        {
                            "scoring": result["scoring"],
                            "matches": result["matches"][:8],
                            "heuristics": [item for item in result["heuristics"] if item["score"] > 0],
                            "classifier": result["classifier"],
                        }
                    ),
                    result["explanation"],
                    result["latency_ms"],
                    json.dumps(findings),
                    len(text),
                    1 if findings else 0,
                ),
            )
        return True
    except Exception:  # pragma: no cover
        return False


def record_pipeline(run: Dict[str, Any]) -> bool:
    """Store a pipeline run. The trace holds only redacted text and scores."""
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO pipeline_runs (request_id, created_at, decision, blocked_at, downstream_invoked, "
                "documents_received, documents_blocked, total_latency_ms, trace) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run["request_id"],
                    datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    run["decision"],
                    run.get("blocked_at"),
                    1 if run["downstream"]["invoked"] else 0,
                    run["documents"]["received"],
                    len(run["documents"]["blocked"]),
                    run["total_latency_ms"],
                    json.dumps({"trace": run["trace"], "enforcement": run["enforcement"], "documents": run["documents"]}),
                ),
            )
        return True
    except Exception:  # pragma: no cover
        return False


def _row_to_dict(row: sqlite3.Row, include_text: bool = True) -> Dict[str, Any]:
    item = {
        "id": row["id"],
        "request_id": row["request_id"],
        "created_at": row["created_at"],
        "decision": row["decision"],
        "score": row["score"],
        "text_sha256": row["text_sha256"],
        "source": row["source"],
        "categories": json.loads(row["categories"]),
        "signals": json.loads(row["signals"]),
        "explanation": row["explanation"],
        "latency_ms": row["latency_ms"],
        "redactions": json.loads(row["redactions"]) if "redactions" in row.keys() else [],
        "redacted": bool(row["redacted"]) if "redacted" in row.keys() else False,
        "original_length": row["original_length"] if "original_length" in row.keys() else None,
    }
    if include_text:
        item["text"] = row["text"]
    return item


BENCHMARK_SOURCE = "benchmark"


def list_events(limit: int = 50, decision: Optional[str] = None, include_benchmark: bool = False) -> List[Dict[str, Any]]:
    try:
        clause = "" if include_benchmark else " AND source != ?"
        params: List[Any] = [] if include_benchmark else [BENCHMARK_SOURCE]
        with _connect() as conn:
            if decision:
                rows = conn.execute(
                    f"SELECT * FROM events WHERE decision = ?{clause} ORDER BY id DESC LIMIT ?",
                    [decision, *params, limit],
                ).fetchall()
            else:
                rows = conn.execute(
                    f"SELECT * FROM events WHERE 1 = 1{clause} ORDER BY id DESC LIMIT ?",
                    [*params, limit],
                ).fetchall()
        return [_row_to_dict(row) for row in rows]
    except Exception:  # pragma: no cover
        return []


def get_event(event_id: int) -> Optional[Dict[str, Any]]:
    try:
        with _connect() as conn:
            row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        return _row_to_dict(row) if row else None
    except Exception:  # pragma: no cover
        return None


def list_pipeline_runs(limit: int = 20) -> List[Dict[str, Any]]:
    try:
        with _connect() as conn:
            rows = conn.execute("SELECT * FROM pipeline_runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [
            {
                "id": row["id"],
                "request_id": row["request_id"],
                "created_at": row["created_at"],
                "decision": row["decision"],
                "blocked_at": row["blocked_at"],
                "downstream_invoked": bool(row["downstream_invoked"]),
                "documents_received": row["documents_received"],
                "documents_blocked": row["documents_blocked"],
                "total_latency_ms": row["total_latency_ms"],
                "trace": json.loads(row["trace"]),
            }
            for row in rows
        ]
    except Exception:  # pragma: no cover
        return []


def stats(include_benchmark: bool = False) -> Dict[str, Any]:
    where = "" if include_benchmark else " WHERE source != 'benchmark'"
    try:
        with _connect() as conn:
            total = conn.execute(f"SELECT COUNT(*) AS c FROM events{where}").fetchone()["c"]
            by_decision = {
                row["decision"]: row["c"]
                for row in conn.execute(f"SELECT decision, COUNT(*) AS c FROM events{where} GROUP BY decision")
            }
            by_category: Dict[str, int] = {}
            for row in conn.execute(f"SELECT categories FROM events{where}"):
                for category in json.loads(row["categories"]):
                    by_category[category] = by_category.get(category, 0) + 1
            redacted = conn.execute(
                f"SELECT COUNT(*) AS c FROM events{where + ' AND' if where else ' WHERE'} redacted = 1"
            ).fetchone()["c"]
            recent = conn.execute(
                f"SELECT COUNT(*) AS c FROM events{where} AND created_at >= ?" if where else "SELECT COUNT(*) AS c FROM events WHERE created_at >= ?",
                ((datetime.now(timezone.utc).replace(microsecond=0).isoformat()),),
            ).fetchone()["c"]
            pipeline_total = conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs").fetchone()["c"]
            pipeline_blocked = conn.execute("SELECT COUNT(*) AS c FROM pipeline_runs WHERE downstream_invoked = 0").fetchone()["c"]
        return {
            "total": total,
            "by_decision": by_decision,
            "by_category": dict(sorted(by_category.items(), key=lambda item: -item[1])),
            "redacted_events": redacted,
            "today": recent,
            "pipeline_runs": pipeline_total,
            "pipeline_blocked_before_model": pipeline_blocked,
        }
    except Exception:  # pragma: no cover
        return {"total": 0, "by_decision": {}, "by_category": {}, "redacted_events": 0, "today": 0, "pipeline_runs": 0, "pipeline_blocked_before_model": 0}
