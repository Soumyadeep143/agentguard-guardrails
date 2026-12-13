"""Machine-readable catalog: the rule set, the detection policies, usage metrics.

These are the P1 "rule-level explanations" and "usage metrics" surfaces. The rule
catalog and the policy list describe the product's own configuration, so they are
public; metrics describe traffic and need the `events` scope.
"""

from fastapi import APIRouter, Query, Request

from app import config
from app.detectors import rules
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
