"""The guarded request path, exposed so enforcement can be verified from outside."""

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse

from app import config
from app.routes.guard import caller_label, resolve_policy
from app.security.api_keys import visible_labels
from app.schemas import PipelineRequest
from app.services import events, pipeline

router = APIRouter(tags=["pipeline"])


@router.post("/pipeline/run")
async def run_pipeline(payload: PipelineRequest, request: Request):
    """Inspect the message and every retrieved document, then (only then) call the model.

    The body is a validated `PipelineRequest`: a wrong shape is a 422 from the schema,
    never a 500 from inside a detector.
    """
    policy_name, policy_source = resolve_policy(payload.policy, caller_label(request))
    body = payload.model_dump()
    body.pop("policy", None)
    result = pipeline.run(
        body,
        request.app.state.classifier,
        request.app.state.model,
        config.POLICIES[policy_name],
        config.MAX_TEXT_CHARS,
        fail_mode=getattr(request.app.state, "fail_mode", "closed"),
        policy_name=policy_name,
        policy_source=policy_source,
    )
    events.record_pipeline(result, key_label=caller_label(request))
    return JSONResponse(status_code=result["http_status"], content=result)


@router.get("/pipeline/runs")
async def pipeline_runs(request: Request, limit: int = Query(20, ge=1, le=100)):
    caller = (getattr(request, "scope", {}) or {}).get("state", {}).get("api_key")
    return {"items": events.list_pipeline_runs(limit, labels=visible_labels(caller)), "limit": limit}


@router.get("/pipeline/stats")
async def pipeline_stats(request: Request):
    model = request.app.state.model
    return {"model_invocations_total": model.invocations, "last_input_sha256": model.last_input_sha256}
