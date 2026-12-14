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
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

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
        ("text_stored", "INTEGER NOT NULL DEFAULT 1"),
        # Which key wrote the row. This is the partition that makes it safe to store
        # payload text: a key reads back its own rows and nobody else's, so a public
        # demo credential sees its own probes rather than every caller's traffic.
        ("key_label", "TEXT NOT NULL DEFAULT 'unknown'"),
    ],
    "pipeline_runs": [("key_label", "TEXT NOT NULL DEFAULT 'unknown'")],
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


def _stored_signals(result: Dict[str, Any]) -> Dict[str, Any]:
    """The signal summary kept in the audit row.

    A rule match carries the matched substring, which is a fragment of the payload.
    With `STORE_PAYLOAD_TEXT=false` those fragments are dropped too, otherwise
    "store no payload" would be false: the text would survive inside `signals`.
    """
    matches = []
    for item in result["matches"][:8]:
        kept = {key: item[key] for key in ("rule_id", "category", "description", "weight", "start", "end") if key in item}
        if config.STORE_PAYLOAD_TEXT and item.get("match"):
            kept["match"] = item["match"][:120]
        matches.append(kept)
    return {
        "scoring": result["scoring"],
        "matches": matches,
        "heuristics": [item for item in result["heuristics"] if item["score"] > 0],
        "classifier": result["classifier"],
    }


def record(result: Dict[str, Any], text: str, source: str, request_id: str, key_label: str = "unknown") -> bool:
    """Store one decision, under the configured redaction and retention policy.

    - `REDACTION_ENABLED=false` stores the payload unredacted; it is off by default
      because a log is not a credential store.
    - `STORE_PAYLOAD_TEXT=false` stores no payload at all, only its SHA-256, so the
      decision and its signals survive but the text does not.
    - `MAX_STORED_TEXT_CHARS` caps what is kept, so one large document cannot bloat
      the table.
    - `EVENTS_MAX_ROWS` and `EVENTS_RETENTION_DAYS` are enforced after every insert.
    """
    safe_text, findings = redact(text) if config.REDACTION_ENABLED else (text, [])
    stored_text = safe_text[: config.MAX_STORED_TEXT_CHARS] if config.STORE_PAYLOAD_TEXT else ""
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO events (request_id, created_at, decision, score, text, text_sha256, source, categories, "
                "signals, explanation, latency_ms, redactions, original_length, redacted, text_stored, key_label) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    request_id,
                    datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    result["decision"],
                    result["score"],
                    stored_text,
                    hashlib.sha256(text.encode("utf-8")).hexdigest(),
                    source,
                    json.dumps(result["categories"]),
                    json.dumps(_stored_signals(result)),
                    result["explanation"],
                    result["latency_ms"],
                    json.dumps(findings),
                    len(text),
                    1 if findings else 0,
                    1 if config.STORE_PAYLOAD_TEXT else 0,
                    key_label or "unknown",
                ),
            )
            enforce_retention(conn)
        return True
    except Exception:  # pragma: no cover
        return False


def retention_policy() -> Dict[str, Any]:
    """The retention, redaction and deletion policy actually in force."""
    return {
        "max_rows": config.EVENTS_MAX_ROWS,
        "retention_days": config.EVENTS_RETENTION_DAYS,
        "redaction_enabled": config.REDACTION_ENABLED,
        "store_payload_text": config.STORE_PAYLOAD_TEXT,
        "max_stored_text_chars": config.MAX_STORED_TEXT_CHARS,
        "enforced_on": "every insert, in enforce_retention()",
        "deletion": ["DELETE /api/admin/events/{id}", "POST /api/admin/events/purge"],
        "storage": str(config.EVENTS_DB_PATH),
    }


def enforce_retention(conn: sqlite3.Connection) -> Dict[str, int]:
    """Apply the row cap and the age cap. Returns how many rows each rule removed."""
    removed_rows = 0
    removed_aged = 0
    max_rows = config.EVENTS_MAX_ROWS
    if max_rows > 0:
        cursor = conn.execute(
            "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT ?)",
            (max_rows,),
        )
        removed_rows = cursor.rowcount or 0
    days = config.EVENTS_RETENTION_DAYS
    if days > 0:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="milliseconds")
        cursor = conn.execute("DELETE FROM events WHERE created_at < ?", (cutoff,))
        removed_aged = cursor.rowcount or 0
    return {"over_row_cap": removed_rows, "older_than_retention": removed_aged}


def delete_event(event_id: int) -> bool:
    """Delete one audit row. Returns False when the id is not there."""
    try:
        with _connect() as conn:
            cursor = conn.execute("DELETE FROM events WHERE id = ?", (event_id,))
        return bool(cursor.rowcount)
    except Exception:  # pragma: no cover
        return False


def purge_events(before: Optional[str] = None, decision: Optional[str] = None) -> int:
    """Delete every row matching the filters, or every row when none are given."""
    clauses: List[str] = []
    params: List[Any] = []
    if before:
        clauses.append("created_at < ?")
        params.append(before)
    if decision:
        clauses.append("decision = ?")
        params.append(decision)
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    try:
        with _connect() as conn:
            cursor = conn.execute(f"DELETE FROM events{where}", params)
        return cursor.rowcount or 0
    except Exception:  # pragma: no cover
        return 0


def record_pipeline(run: Dict[str, Any], key_label: str = "unknown") -> bool:
    """Store a pipeline run. The trace holds only redacted text and scores."""
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO pipeline_runs (request_id, created_at, decision, blocked_at, downstream_invoked, "
                "documents_received, documents_blocked, total_latency_ms, trace, key_label) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                    key_label or "unknown",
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
        "text_stored": bool(row["text_stored"]) if "text_stored" in row.keys() else True,
        "key_label": row["key_label"] if "key_label" in row.keys() else "unknown",
    }
    if include_text:
        item["text"] = row["text"]
    return item


BENCHMARK_SOURCE = "benchmark"


def _where(
    decision: Optional[str] = None,
    include_benchmark: bool = False,
    query: Optional[str] = None,
    category: Optional[str] = None,
    source: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
    min_score: Optional[float] = None,
    max_score: Optional[float] = None,
    labels: Optional[Set[str]] = None,
) -> Tuple[str, List[Any]]:
    """Build the WHERE clause for a search. Every value is a bound parameter.

    `labels` is the partition: the labels the caller may read. None means every label,
    which only an admin caller gets.
    """
    clauses: List[str] = []
    params: List[Any] = []
    if labels is not None:
        if not labels:
            return " WHERE 0 = 1", []
        clauses.append(f"key_label IN ({', '.join('?' for _ in labels)})")
        params.extend(sorted(labels))
    if not include_benchmark:
        clauses.append("source != ?")
        params.append(BENCHMARK_SOURCE)
    if decision:
        clauses.append("decision = ?")
        params.append(decision)
    if query:
        clauses.append("(text LIKE ? OR explanation LIKE ? OR categories LIKE ?)")
        like = f"%{query}%"
        params.extend([like, like, like])
    if category:
        clauses.append("categories LIKE ?")
        params.append(f'%"{category}"%')
    if source:
        clauses.append("source = ?")
        params.append(source)
    if since:
        clauses.append("created_at >= ?")
        params.append(since)
    if until:
        clauses.append("created_at <= ?")
        params.append(until)
    if min_score is not None:
        clauses.append("score >= ?")
        params.append(min_score)
    if max_score is not None:
        clauses.append("score <= ?")
        params.append(max_score)
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    return where, params


def search_events(
    limit: int = 50,
    offset: int = 0,
    decision: Optional[str] = None,
    include_benchmark: bool = False,
    query: Optional[str] = None,
    category: Optional[str] = None,
    source: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
    min_score: Optional[float] = None,
    max_score: Optional[float] = None,
    labels: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Filtered, paged search over the audit log. Returns the page and the total match count."""
    where, params = _where(decision, include_benchmark, query, category, source, since, until, min_score, max_score, labels)
    try:
        with _connect() as conn:
            total = conn.execute(f"SELECT COUNT(*) AS c FROM events{where}", params).fetchone()["c"]
            rows = conn.execute(
                f"SELECT * FROM events{where} ORDER BY id DESC LIMIT ? OFFSET ?", [*params, limit, offset]
            ).fetchall()
        return {
            "items": [_row_to_dict(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(rows) < total,
        }
    except Exception:  # pragma: no cover
        return {"items": [], "total": 0, "limit": limit, "offset": offset, "has_more": False}


def list_events(
    limit: int = 50,
    decision: Optional[str] = None,
    include_benchmark: bool = False,
    labels: Optional[Set[str]] = None,
) -> List[Dict[str, Any]]:
    return search_events(limit=limit, decision=decision, include_benchmark=include_benchmark, labels=labels)["items"]


def export_rows(limit: int = 2000, include_benchmark: bool = False, labels: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
    """Rows for a safe export: the stored (already redacted) text only, newest first."""
    page = search_events(limit=limit, include_benchmark=include_benchmark, labels=labels)
    return page["items"]


def get_event(event_id: int, labels: Optional[Set[str]] = None) -> Optional[Dict[str, Any]]:
    """One row, or None. A row outside the caller's partition reads as absent, not forbidden:
    a 403 would confirm that someone else's row exists at that id."""
    try:
        with _connect() as conn:
            row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        if row is None:
            return None
        if labels is not None and row["key_label"] not in labels:
            return None
        return _row_to_dict(row)
    except Exception:  # pragma: no cover
        return None


def list_pipeline_runs(limit: int = 20, labels: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
    try:
        with _connect() as conn:
            if labels is None:
                rows = conn.execute("SELECT * FROM pipeline_runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            elif not labels:
                rows = []
            else:
                placeholders = ", ".join("?" for _ in labels)
                rows = conn.execute(
                    f"SELECT * FROM pipeline_runs WHERE key_label IN ({placeholders}) ORDER BY id DESC LIMIT ?",
                    [*sorted(labels), limit],
                ).fetchall()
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
                "key_label": row["key_label"] if "key_label" in row.keys() else "unknown",
            }
            for row in rows
        ]
    except Exception:  # pragma: no cover
        return []


def count_events() -> int:
    """Total rows currently in the audit table, used by the retention tests."""
    try:
        with _connect() as conn:
            return conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
    except Exception:  # pragma: no cover
        return 0


def stats(include_benchmark: bool = False, labels: Optional[Set[str]] = None) -> Dict[str, Any]:
    """Counts over the caller's partition. `labels=None` means every label (admin only)."""
    clauses: List[str] = []
    params: List[Any] = []
    if not include_benchmark:
        clauses.append("source != 'benchmark'")
    if labels is not None:
        if not labels:
            clauses.append("0 = 1")
        else:
            clauses.append(f"key_label IN ({', '.join('?' for _ in labels)})")
            params.extend(sorted(labels))
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    pipeline_where = ""
    pipeline_params: List[Any] = []
    if labels is not None:
        if not labels:
            pipeline_where = " WHERE 0 = 1"
        else:
            pipeline_where = f" WHERE key_label IN ({', '.join('?' for _ in labels)})"
            pipeline_params.extend(sorted(labels))
    try:
        with _connect() as conn:
            total = conn.execute(f"SELECT COUNT(*) AS c FROM events{where}", params).fetchone()["c"]
            by_decision = {
                row["decision"]: row["c"]
                for row in conn.execute(f"SELECT decision, COUNT(*) AS c FROM events{where} GROUP BY decision", params)
            }
            by_category: Dict[str, int] = {}
            for row in conn.execute(f"SELECT categories FROM events{where}", params):
                for category in json.loads(row["categories"]):
                    by_category[category] = by_category.get(category, 0) + 1
            redacted = conn.execute(
                f"SELECT COUNT(*) AS c FROM events{where + ' AND' if where else ' WHERE'} redacted = 1", params
            ).fetchone()["c"]
            recent = conn.execute(
                f"SELECT COUNT(*) AS c FROM events{where + ' AND' if where else ' WHERE'} created_at >= ?",
                [*params, datetime.now(timezone.utc).replace(microsecond=0).isoformat()],
            ).fetchone()["c"]
            pipeline_total = conn.execute(f"SELECT COUNT(*) AS c FROM pipeline_runs{pipeline_where}", pipeline_params).fetchone()["c"]
            pipeline_blocked = conn.execute(
                f"SELECT COUNT(*) AS c FROM pipeline_runs{pipeline_where + ' AND' if pipeline_where else ' WHERE'} downstream_invoked = 0",
                pipeline_params,
            ).fetchone()["c"]
        return {
            "total": total,
            "by_decision": by_decision,
            "by_category": dict(sorted(by_category.items(), key=lambda item: -item[1])),
            "redacted_events": redacted,
            "today": recent,
            "pipeline_runs": pipeline_total,
            "pipeline_blocked_before_model": pipeline_blocked,
            "retention": retention_policy(),
        }
    except Exception:  # pragma: no cover
        return {"total": 0, "by_decision": {}, "by_category": {}, "redacted_events": 0, "today": 0, "pipeline_runs": 0, "pipeline_blocked_before_model": 0}


