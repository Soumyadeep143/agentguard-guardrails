"""SQLite audit log for blocked and flagged attempts.

Every record keeps the payload as received, the decision, the score, the signals
that fired and a timestamp, so the console can show real evidence rather than a
counter. The store is best-effort: if the filesystem is read-only the API keeps
serving and reports logging as unavailable.
"""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app import config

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
"""


def _connect() -> sqlite3.Connection:
    path = config.EVENTS_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> bool:
    try:
        with _connect() as conn:
            conn.executescript(SCHEMA)
        return True
    except Exception:  # pragma: no cover
        return False


def record(result: Dict[str, Any], text: str, source: str, request_id: str) -> bool:
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO events (request_id, created_at, decision, score, text, text_sha256, source, categories, signals, explanation, latency_ms) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    request_id,
                    datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    result["decision"],
                    result["score"],
                    text,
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
    }
    if include_text:
        item["text"] = row["text"]
    return item


# Rows written by the benchmark run are kept out of the audit view: they are
# corpus traffic, not real attempts, and would drown the evidence.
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
            recent = conn.execute(
                f"SELECT COUNT(*) AS c FROM events{where} AND created_at >= ?" if where else "SELECT COUNT(*) AS c FROM events WHERE created_at >= ?",
                ((datetime.now(timezone.utc).replace(microsecond=0).isoformat()),),
            ).fetchone()["c"]
        return {
            "total": total,
            "by_decision": by_decision,
            "by_category": dict(sorted(by_category.items(), key=lambda item: -item[1])),
            "last_event_at": None,
            "today": recent,
        }
    except Exception:  # pragma: no cover
        return {"total": 0, "by_decision": {}, "by_category": {}, "today": 0}
