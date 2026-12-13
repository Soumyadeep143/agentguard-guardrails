"""The guard endpoint: inspect untrusted text before it reaches a model or tool."""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Request

from app import config
from app.detectors import engine
from app.schemas import AnalyzeRequest, AnalyzeResponse
from app.security.redaction import redact
from app.services import events

router = APIRouter(tags=["guard"])


@router.post("/guard/analyze", response_model=AnalyzeResponse)
async def analyze(payload: AnalyzeRequest, request: Request):
    """Score one piece of untrusted text and log the decision when it is not an allow."""
    result = engine.analyze(
        payload.text,
        request.app.state.classifier,
        config.DETECTOR_CONFIG,
        max_chars=config.MAX_TEXT_CHARS,
    )
    request_id = uuid.uuid4().hex
    created_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")

    # The payload may carry secrets; the response says what was removed, never the value.
    _, redactions = redact(payload.text)

    should_log = result["decision"] != "allow" or config.LOG_ALLOWED
    logged = events.record(result, payload.text, payload.source or "api", request_id) if should_log else False

    return {**result, "request_id": request_id, "created_at": created_at, "logged": logged, "redactions": redactions}
