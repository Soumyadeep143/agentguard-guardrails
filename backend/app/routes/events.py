"""Audit log endpoints for the console, search, export, and the admin routes that delete.

Reading the log needs the `events` scope. Deleting from it needs `admin`, because
deletion is the one operation that can destroy the evidence a block is argued with.
Every deletion is itself counted in the request log, so removing rows leaves a trace.
"""

import csv
import io
from typing import Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response

from app.security.api_keys import visible_labels
from app.services import events, requests_log

router = APIRouter(tags=["events"])


def _caller(request: Request) -> Optional[dict]:
    """The authenticated key, as the auth middleware left it on the request state."""
    return (getattr(request, "scope", {}) or {}).get("state", {}).get("api_key")

EXPORT_COLUMNS = (
    "id",
    "created_at",
    "decision",
    "score",
    "source",
    "categories",
    "redacted",
    "original_length",
    "text_sha256",
    "explanation",
    "text",
)


@router.get("/events")
async def list_events(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=100000),
    decision: Optional[str] = Query(None, pattern="^(block|review|allow)$"),
    q: Optional[str] = Query(None, max_length=200, description="Substring over stored text, explanation and categories"),
    category: Optional[str] = Query(None, max_length=64),
    source: Optional[str] = Query(None, max_length=64),
    since: Optional[str] = Query(None, max_length=40, description="ISO-8601 lower bound on created_at"),
    until: Optional[str] = Query(None, max_length=40, description="ISO-8601 upper bound on created_at"),
    min_score: Optional[float] = Query(None, ge=0.0, le=1.0),
    max_score: Optional[float] = Query(None, ge=0.0, le=1.0),
    include_benchmark: bool = Query(False, description="Include rows written by benchmark runs"),
):
    """Search the audit log. Newest first, with the total match count for paging.

    Scoped to the caller's partition: a key reads the rows its own label wrote. An admin
    key reads every label. That is what makes storing payload text safe once more than
    one key can write to the same deployment.
    """
    return events.search_events(
        limit=limit,
        offset=offset,
        decision=decision,
        include_benchmark=include_benchmark,
        query=q,
        category=category,
        source=source,
        since=since,
        until=until,
        min_score=min_score,
        max_score=max_score,
        labels=visible_labels(_caller(request)),
    )


@router.get("/events/stats")
async def event_stats(request: Request, include_benchmark: bool = Query(False)):
    stats = events.stats(include_benchmark=include_benchmark, labels=visible_labels(_caller(request)))
    stats["requests"] = requests_log.summary()
    return stats


@router.get("/events/export")
async def export_events(
    request: Request,
    format: str = Query("csv", pattern="^(csv|json)$"),
    limit: int = Query(2000, ge=1, le=5000),
    decision: Optional[str] = Query(None, pattern="^(block|review|allow)$"),
    include_benchmark: bool = Query(False),
):
    """Export the audit log.

    The export reads the same stored rows the API serves, so it carries exactly the
    redaction and the length cap that were applied on the way in: an export cannot
    reveal a credential the log does not already hold, and cannot recover text that
    `MAX_STORED_TEXT_CHARS` truncated.
    """
    rows = events.export_rows(
        limit=limit, include_benchmark=include_benchmark, labels=visible_labels(_caller(request))
    )
    if decision:
        rows = [row for row in rows if row["decision"] == decision]
    meta = {
        "X-AgentGuard-Export-Rows": str(len(rows)),
        "X-AgentGuard-Export-Note": "Stored rows only: payloads are redacted and length-capped at write time.",
    }
    if format == "json":
        return Response(
            content=__import__("json").dumps(rows, indent=2),
            media_type="application/json",
            headers={**meta, "Content-Disposition": 'attachment; filename="agentguard-events.json"'},
        )

    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=EXPORT_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({**row, "categories": "|".join(row.get("categories") or [])})
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={**meta, "Content-Disposition": 'attachment; filename="agentguard-events.csv"'},
    )


@router.get("/events/{event_id}")
async def get_event(event_id: int, request: Request):
    event = events.get_event(event_id, labels=visible_labels(_caller(request)))
    if event is None:
        raise HTTPException(status_code=404, detail=f"no event with id {event_id}")
    return event


@router.get("/admin/retention")
async def retention():
    """The retention, redaction and deletion policy in force, as the code applies it."""
    return {
        **events.retention_policy(),
        "rows_now": events.count_events(),
    }


@router.delete("/admin/events/{event_id}")
async def delete_event(event_id: int):
    """Delete one audit row. Requires the admin scope."""
    if not events.delete_event(event_id):
        raise HTTPException(status_code=404, detail=f"no event with id {event_id}")
    return {"deleted": 1, "id": event_id}


@router.post("/admin/events/purge")
async def purge_events(
    before: Optional[str] = Query(None, description="ISO-8601 timestamp; delete rows older than this"),
    decision: Optional[str] = Query(None, pattern="^(block|review|allow)$"),
    confirm: bool = Query(False, description="Must be true: a purge without it is refused"),
):
    """Delete every matching audit row, or every row when no filter is given."""
    if not confirm:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "confirmation_required",
                "message": "Pass confirm=true to delete audit rows. Without a filter this deletes the whole log.",
            },
        )
    deleted = events.purge_events(before=before, decision=decision)
    return {"deleted": deleted, "before": before, "decision": decision, "rows_left": events.count_events()}
