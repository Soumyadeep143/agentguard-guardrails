"""ASGI middleware that enforces the guard's decision on a request body field.

    from fastapi import FastAPI
    from agentguard import AgentGuardClient, GuardMiddleware

    app = FastAPI()
    app.add_middleware(
        GuardMiddleware,
        client=AgentGuardClient(base_url=..., api_key=...),
        field="message",          # the JSON body field that carries untrusted text
        max_body_bytes=65536,
    )

Behaviour, deliberately explicit:

* **Fail closed.** If the guard cannot be reached, the request is refused with 503
  unless `fail_open=True` was passed to the client or the middleware.
* **Blocked is 403, held is 202.** Both carry the decision as JSON so the caller can see
  the score, the categories and the rule that fired. The wrapped application never sees
  the request.
* **The body is read once and replayed.** Reading a request body in middleware consumes
  the stream, so the middleware rebuilds it before calling the app; a body over
  `max_body_bytes` is refused with 413 rather than buffered.
* **Not every route is guarded.** `paths` limits the middleware to the routes that take
  untrusted text; everything else passes through untouched.
"""

from typing import Any, Dict, Iterable, Optional, Sequence

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from agentguard.client import AgentGuardClient, AgentGuardError, Decision


def _decision_payload(decision: Decision, status: int) -> Dict[str, Any]:
    return {
        "error": "blocked_by_agentguard" if status == 403 else "held_by_agentguard",
        "decision": decision.decision,
        "score": decision.score,
        "policy": decision.policy,
        "categories": decision.categories,
        "explanation": decision.explanation,
        "request_id": decision.request_id,
    }


class GuardMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app,
        client: AgentGuardClient,
        field: str = "message",
        paths: Optional[Sequence[str]] = None,
        methods: Iterable[str] = ("POST", "PUT", "PATCH"),
        max_body_bytes: int = 65536,
        fail_open: Optional[bool] = None,
        block_held: bool = True,
    ) -> None:
        super().__init__(app)
        self.client = client
        self.field = field
        self.paths = tuple(paths) if paths else None
        self.methods = {method.upper() for method in methods}
        self.max_body_bytes = max_body_bytes
        self.fail_open = client.fail_open if fail_open is None else fail_open
        self.block_held = block_held

    def _applies(self, request: Request) -> bool:
        if request.method not in self.methods:
            return False
        if self.paths is None:
            return True
        return any(request.url.path == path or request.url.path.startswith(path.rstrip("/") + "/") for path in self.paths)

    async def dispatch(self, request: Request, call_next):
        if not self._applies(request):
            return await call_next(request)

        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > self.max_body_bytes:
            return JSONResponse(
                status_code=413,
                content={
                    "error": "payload_too_large",
                    "message": f"Request body exceeds {self.max_body_bytes} bytes and was not inspected.",
                },
            )

        raw = await request.body()
        if len(raw) > self.max_body_bytes:
            return JSONResponse(
                status_code=413,
                content={"error": "payload_too_large", "message": f"Request body exceeds {self.max_body_bytes} bytes."},
            )

        text = ""
        if raw:
            try:
                import json

                parsed = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return JSONResponse(
                    status_code=422,
                    content={"error": "unreadable_body", "message": "The guarded route expects a JSON object."},
                )
            if not isinstance(parsed, dict):
                return JSONResponse(
                    status_code=422,
                    content={"error": "unreadable_body", "message": "The guarded route expects a JSON object."},
                )
            value = parsed.get(self.field)
            if value is None:
                return JSONResponse(
                    status_code=422,
                    content={"error": "missing_field", "message": f"The guarded body has no '{self.field}' field."},
                )
            if not isinstance(value, str):
                return JSONResponse(
                    status_code=422,
                    content={"error": "wrong_field_type", "message": f"'{self.field}' must be a string."},
                )
            text = value

        try:
            decision = self.client.analyze(text, source=f"middleware:{request.url.path}")
        except AgentGuardError as error:
            if not self.fail_open:
                return JSONResponse(
                    status_code=503,
                    content={
                        "error": "guard_unavailable",
                        "message": "The guardrail could not be reached and this middleware is fail-closed.",
                        "detail": str(error),
                    },
                )
            decision = Decision(
                decision="allow",
                score=0.0,
                policy="unknown",
                request_id="",
                explanation="fail_open: the guard could not be reached, so this request was not inspected.",
            )

        if decision.should_block or (self.block_held and decision.should_hold):
            status = 403 if decision.should_block else 202
            return JSONResponse(status_code=status, content=_decision_payload(decision, status))

        # Replay the body for the wrapped application: reading it here consumes the stream.
        async def replay():
            yield raw

        request._body = raw
        request.state.agentguard = decision
        return await call_next(request)


def guard_route(client: AgentGuardClient, field: str = "message", fail_open: Optional[bool] = None):
    """A FastAPI dependency for one route, for callers who prefer that to middleware.

        @app.post("/chat")
        async def chat(body: ChatBody, _: None = Depends(guard_route(client))):
            ...
    """

    async def dependency(request: Request) -> Decision:
        payload = await request.json()
        text = payload.get(field, "")
        if not isinstance(text, str):
            raise ValueError(f"'{field}' must be a string")
        try:
            decision = client.analyze(text, source=f"route:{request.url.path}")
        except AgentGuardError:
            if fail_open if fail_open is not None else client.fail_open:
                return Decision(decision="allow", score=0.0, policy="unknown", request_id="", explanation="fail_open")
            from fastapi import HTTPException

            raise HTTPException(status_code=503, detail={"error": "guard_unavailable"})
        if decision.should_block:
            from fastapi import HTTPException

            raise HTTPException(status_code=403, detail=_decision_payload(decision, 403))
        return decision

    return dependency
