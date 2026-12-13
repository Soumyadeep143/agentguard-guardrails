"""Audit log endpoints for the console."""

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
