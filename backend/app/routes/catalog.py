"""Machine-readable catalog: the rule set, the detection policies, usage metrics.

These are the P1 "rule-level explanations" and "usage metrics" surfaces. The rule
catalog and the policy list describe the product's own configuration, so they are
public; metrics describe traffic and need the `events` scope.
"""

from typing import List, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from app import config
from app.detectors import engine, rules
from app.routes.guard import caller_label, resolve_policy
from app.services import requests_log

router = APIRouter(tags=["catalog"])


@router.get("/rules")
async def rule_catalog(category: str = Query(None, max_length=64)):
    """Every rule with its pattern, weight and category, tied to the rules version."""
    items = rules.catalog()
    if category:
        items = [item for item in items if item["category"] == category]
    return {
        "rules_version": rules.rules_version(),
        "count": len(items),
        "categories": rules.categories(),
        "items": items,
    }


@router.get("/policies")
async def policies():
    """The named detection policies, their thresholds, and the server default."""
    return {
        "default": config.DEFAULT_POLICY,
        "items": [
            {
                "name": name,
                "description": policy["description"],
                "block_threshold": policy["block_threshold"],
                "review_threshold": policy["review_threshold"],
                "classifier_weight": policy["classifier_weight"],
            }
            for name, policy in config.POLICIES.items()
        ],
    }


@router.get("/metrics")
async def metrics(window_hours: int = Query(24, ge=1, le=168)):
    """Request outcomes, per-path and per-key counts, and latency percentiles."""
    return requests_log.metrics(window_hours=window_hours)


@router.get("/auth/whoami")
async def whoami(request: Request):
    """Which key this request presented and what it may call."""
    key = (request.scope.get("state") or {}).get("api_key")
    if not key:
        return {"authenticated": False, "auth_mode": request.app.state.auth_mode}
    return {"authenticated": True, "label": key["label"], "scopes": key["scopes"]}


class PolicyTestRequest(BaseModel):
    """A dry run: score these texts under one policy and optionally compare others."""

    model_config = ConfigDict(extra="forbid")

    texts: List[str] = Field(..., min_length=1, max_length=20)
    policy: Optional[str] = Field(None, max_length=32)
    compare: List[str] = Field(default_factory=list, max_length=4)


@router.post("/policies/test")
async def test_policies(payload: PolicyTestRequest, request: Request):
    """Score texts under a policy without recording anything.

    This is the policy testing interface: a caller can see how a text would be judged
    before switching a policy on. A dry run writes nothing to the audit log, so it cannot
    pollute the evidence.
    """
    classifier = request.app.state.classifier
    if not classifier.loaded and getattr(request.app.state, "fail_mode", "closed") == "closed":
        raise HTTPException(
            status_code=503,
            detail={"error": "classifier_unavailable", "message": "FAIL_MODE=closed and the classifier is not loaded."},
        )

    names = []
    primary, primary_source = resolve_policy(payload.policy, caller_label(request))
    names.append(primary)
    for name in payload.compare:
        resolved, _ = resolve_policy(name, caller_label(request))
        if resolved not in names:
            names.append(resolved)

    for text in payload.texts:
        if len(text) > config.MAX_TEXT_CHARS:
            raise HTTPException(
                status_code=422,
                detail={
                    "error": "text_too_long",
                    "message": f"Each text must be at most {config.MAX_TEXT_CHARS} characters.",
                },
            )

    results = []
    for text in payload.texts:
        decisions = {}
        for name in names:
            outcome = engine.analyze(text, classifier, config.POLICIES[name], max_chars=config.MAX_TEXT_CHARS)
            decisions[name] = {
                "decision": outcome["decision"],
                "score": outcome["score"],
                "thresholds": outcome["thresholds"],
                "categories": outcome["categories"],
                "top_rule": outcome["matches"][0]["rule_id"] if outcome["matches"] else None,
            }
        results.append({"text_length": len(text), "decisions": decisions})

    summary = {
        name: {
            "block": sum(1 for item in results if item["decisions"][name]["decision"] == "block"),
            "review": sum(1 for item in results if item["decisions"][name]["decision"] == "review"),
            "allow": sum(1 for item in results if item["decisions"][name]["decision"] == "allow"),
        }
        for name in names
    }

    return {
        "policy": primary,
        "policy_source": primary_source,
        "compared": names,
        "texts": len(results),
        "summary": summary,
        "results": results,
        "recorded": False,
        "note": "Dry run: nothing was written to the audit log.",
    }
