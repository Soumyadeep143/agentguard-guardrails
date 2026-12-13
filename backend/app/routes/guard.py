"""The guard endpoint: inspect untrusted text before it reaches a model or tool."""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request

from app import config
from app.detectors import engine, rules
from app.schemas import AnalyzeRequest, AnalyzeResponse
from app.security.redaction import redact
from app.services import events

router = APIRouter(tags=["guard"])


@router.post("/guard/analyze", response_model=AnalyzeResponse)
async def analyze(payload: AnalyzeRequest, request: Request):
    """Score one piece of untrusted text and log the decision when it is not an allow."""
    classifier = request.app.state.classifier
    fail_mode = getattr(request.app.state, "fail_mode", "closed")
    if not classifier.loaded and fail_mode == "closed":
        # Fail closed by default: no classifier means no decision, not a rules-only pass.
        raise HTTPException(
            status_code=503,
            detail={
                "error": "classifier_unavailable",
                "message": "The classifier is not loaded and FAIL_MODE=closed, so no decision is issued. "
                "Set FAIL_MODE=open to allow rules-only decisions.",
            },
        )

    result = engine.analyze(
        payload.text,
        classifier,
        config.DETECTOR_CONFIG,
        max_chars=config.MAX_TEXT_CHARS,
    )
    result["rules_version"] = rules.rules_version()
    result["enforcement"] = {
        "fail_mode": fail_mode,
        "classifier_available": bool(classifier.loaded),
        "rules_version": rules.rules_version(),
    }
    request_id = uuid.uuid4().hex
    created_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")

    # The payload may carry secrets; the response says what was removed, never the value.
    _, redactions = redact(payload.text)

    should_log = result["decision"] != "allow" or config.LOG_ALLOWED
    logged = events.record(result, payload.text, payload.source or "api", request_id) if should_log else False

    return {**result, "request_id": request_id, "created_at": created_at, "logged": logged, "redactions": redactions}
