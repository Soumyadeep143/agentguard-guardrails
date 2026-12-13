"""Audit log endpoints for the console, and the admin routes that delete evidence.

Reading the log needs the `events` scope. Deleting from it needs `admin`, because
deletion is the one operation that can destroy the evidence a block is argued with.
Every deletion is itself counted in the request log, so removing rows leaves a trace.
"""

from typing import Optional

from fastapi import APIRouter, HTTPException, Query

from app.services import events, requests_log

router = APIRouter(tags=["events"])


@router.get("/events")
async def list_events(
    limit: int = Query(50, ge=1, le=200),
    decision: Optional[str] = Query(None, pattern="^(block|review|allow)$"),
    include_benchmark: bool = Query(False, description="Include rows written by benchmark runs"),
):
    """Most recent logged attempts, newest first. Benchmark traffic is excluded by default."""
    return {
        "items": events.list_events(limit=limit, decision=decision, include_benchmark=include_benchmark),
        "limit": limit,
        "include_benchmark": include_benchmark,
    }


@router.get("/events/stats")
async def event_stats(include_benchmark: bool = Query(False)):
    stats = events.stats(include_benchmark=include_benchmark)
    stats["requests"] = requests_log.summary()
    return stats


@router.get("/events/{event_id}")
async def get_event(event_id: int):
    event = events.get_event(event_id)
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
