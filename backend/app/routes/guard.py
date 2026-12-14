"""The guard endpoint: inspect untrusted text before it reaches a model or tool."""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request

from app import config
from app.detectors import engine, rules
from app.schemas import AnalyzeRequest, AnalyzeResponse
from app.security.redaction import redact
from app.services import events, policies

router = APIRouter(tags=["guard"])


def resolve_policy(name, key_label=None):
    """(policy_name, source) for this caller, or a 422 naming the policies that exist.

    Order: a pinned application policy, then the request's choice, then the application
    default, then the server default. `source` is returned with the decision so a caller
    can see which rule picked the thresholds.
    """
    try:
        return policies.resolve_policy(
            name,
            key_label,
            getattr(config, "APP_POLICIES", {}),
            config.DEFAULT_POLICY,
            config.POLICIES,
        )
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "unknown_policy",
                "message": f"Unknown policy '{name}'.",
                "available": sorted(config.POLICIES),
            },
        )


def caller_label(request) -> str:
    key = (request.scope.get("state") or {}).get("api_key") or {}
    return key.get("label") if isinstance(key, dict) else None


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

    policy_name, policy_source = resolve_policy(payload.policy, caller_label(request))
    detector_config = config.POLICIES[policy_name]

    result = engine.analyze(
        payload.text,
        classifier,
        detector_config,
        max_chars=config.MAX_TEXT_CHARS,
    )
    result["rules_version"] = rules.rules_version()
    result["policy"] = policy_name
    result["policy_source"] = policy_source
    result["policy_version"] = policies.policy_version(policy_name, detector_config)
    result["enforcement"] = {
        "fail_mode": fail_mode,
        "classifier_available": bool(classifier.loaded),
        "rules_version": rules.rules_version(),
        "policy": policy_name,
        "policy_source": policy_source,
    }
    request_id = uuid.uuid4().hex
    created_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")

    # The payload may carry secrets; the response says what was removed, never the value.
    _, redactions = redact(payload.text)

    should_log = result["decision"] != "allow" or config.LOG_ALLOWED
    logged = (
        events.record(result, payload.text, payload.source or "api", request_id, key_label=caller_label(request))
        if should_log
        else False
    )

    return {**result, "request_id": request_id, "created_at": created_at, "logged": logged, "redactions": redactions}
