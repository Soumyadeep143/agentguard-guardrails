"""Outcome accounting: allowed, blocked and errored requests counted separately.

No payload is stored here. The audit log in `events` holds evidence for blocks; this
table holds the denominator, so the console can show how many requests were allowed
and how many failed, not only how many were blocked.
"""

import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List

from app import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    key_label TEXT,
    latency_ms REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_requests_created ON requests (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_requests_outcome ON requests (outcome);
"""


def classify(status: int) -> str:
    if status == 200:
        return "allowed"
    if status == 202:
        return "held"
    if status in (401, 403, 429):
        return "blocked"
    if 400 <= status < 500:
        return "rejected"
    if status >= 500:
        return "errored"
    return "other"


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


def record(path: str, method: str, status: int, key_label, latency_ms: float) -> None:
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO requests (created_at, method, path, status, outcome, key_label, latency_ms) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    method,
                    path,
                    status,
                    classify(status),
                    key_label,
                    latency_ms,
                ),
            )
    except Exception:  # pragma: no cover
        return


def summary(limit_paths: int = 8) -> Dict[str, Any]:
    try:
        with _connect() as conn:
            by_outcome = {
                row["outcome"]: row["c"]
                for row in conn.execute("SELECT outcome, COUNT(*) AS c FROM requests GROUP BY outcome")
            }
            by_path: List[Dict[str, Any]] = [
                {"path": row["path"], "method": row["method"], "outcome": row["outcome"], "count": row["c"]}
                for row in conn.execute(
                    "SELECT path, method, outcome, COUNT(*) AS c FROM requests GROUP BY path, method, outcome "
                    "ORDER BY c DESC LIMIT ?",
                    (limit_paths,),
                )
            ]
            by_key = {
                row["key_label"] or "anonymous": row["c"]
                for row in conn.execute("SELECT key_label, COUNT(*) AS c FROM requests GROUP BY key_label")
            }
        return {"by_outcome": by_outcome, "by_path": by_path, "by_key": by_key}
    except Exception:  # pragma: no cover
        return {"by_outcome": {}, "by_path": [], "by_key": {}}


def metrics(window_hours: int = 24, max_rows: int = 5000) -> Dict[str, Any]:
    """Usage metrics over a bounded window: outcomes, paths, keys, latency percentiles.

    Percentiles are computed in Python over a capped number of rows rather than in SQL,
    so the cost stays bounded on a single-file SQLite database.
    """
    from datetime import datetime, timedelta, timezone

    cutoff = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat(timespec="milliseconds")
    try:
        with _connect() as conn:
            rows = conn.execute(
                "SELECT path, method, outcome, status, key_label, latency_ms, created_at FROM requests "
                "WHERE created_at >= ? ORDER BY id DESC LIMIT ?",
                (cutoff, max_rows),
            ).fetchall()
    except Exception:  # pragma: no cover
        return {"window_hours": window_hours, "sampled": 0, "by_outcome": {}, "by_path": [], "by_key": {}, "latency_ms": {}}

    latencies = sorted(float(row["latency_ms"]) for row in rows)
    by_outcome: Dict[str, int] = {}
    by_key: Dict[str, int] = {}
    by_path: Dict[tuple, int] = {}
    for row in rows:
        by_outcome[row["outcome"]] = by_outcome.get(row["outcome"], 0) + 1
        by_key[row["key_label"] or "anonymous"] = by_key.get(row["key_label"] or "anonymous", 0) + 1
        key = (row["path"], row["method"], row["outcome"])
        by_path[key] = by_path.get(key, 0) + 1

    def percentile(fraction: float):
        if not latencies:
            return None
        index = min(len(latencies) - 1, int(round(fraction * (len(latencies) - 1))))
        return round(latencies[index], 2)

    return {
        "window_hours": window_hours,
        "sampled": len(rows),
        "oldest_sample": rows[-1]["created_at"] if rows else None,
        "newest_sample": rows[0]["created_at"] if rows else None,
        "by_outcome": by_outcome,
        "by_key": by_key,
        "by_path": [
            {"path": path, "method": method, "outcome": outcome, "count": count}
            for (path, method, outcome), count in sorted(by_path.items(), key=lambda item: -item[1])[:15]
        ],
        "latency_ms": {
            "p50": percentile(0.50),
            "p90": percentile(0.90),
            "p95": percentile(0.95),
            "p99": percentile(0.99),
            "max": round(latencies[-1], 2) if latencies else None,
        },
    }
