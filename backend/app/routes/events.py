"""Audit log endpoints for the console."""

from typing import Optional

from fastapi import APIRouter, HTTPException, Query

from app.services import events

router = APIRouter(tags=["events"])


@router.get("/events")
async def list_events(
    limit: int = Query(50, ge=1, le=200),
    decision: Optional[str] = Query(None, pattern="^(block|review|allow)$"),
):
    """Most recent logged attempts, newest first."""
    return {"items": events.list_events(limit=limit, decision=decision), "limit": limit}


@router.get("/events/stats")
async def event_stats():
    return events.stats()


@router.get("/events/{event_id}")
async def get_event(event_id: int):
    event = events.get_event(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail=f"no event with id {event_id}")
    return event
