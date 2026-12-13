"""Authentication and input-shape checks at the request boundary.

Order of enforcement, outermost first: CORS, rate limit, authentication, body cap,
content type. A request without a valid key never reaches a detector, and a request
whose body is not JSON never reaches one either.
"""

import json
from typing import Dict, Optional

from starlette.types import ASGIApp, Receive, Scope, Send

from app.security.api_keys import KeyStore, extract_key, split_required

JSON_METHODS = {"POST", "PUT", "PATCH"}


def _json(status: int, payload: dict, extra: Optional[Dict[str, str]] = None):
    body = json.dumps(payload).encode("utf-8")
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    for key, value in (extra or {}).items():
        headers.append((key.encode("latin-1"), str(value).encode("latin-1")))
    return body, headers


class AuthMiddleware:
    def __init__(self, app: ASGIApp, store: KeyStore, mode: str = "required") -> None:
        self.app = app
        self.store = store
        self.mode = mode  # "required" | "disabled" (explicitly configured)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "GET")
        if method == "OPTIONS":
            await self.app(scope, receive, send)
            return

        headers = {name.decode("latin-1").lower(): value.decode("latin-1") for name, value in scope.get("headers", [])}
        requires_key, scope_name = split_required(path)

        if not requires_key:
            scope.setdefault("state", {})["api_key"] = None
            await self.app(scope, receive, send)
            return

        if self.mode == "disabled":
            scope.setdefault("state", {})["api_key"] = {"label": "auth-disabled", "scopes": ["*"]}
            await self.app(scope, receive, send)
            return

        raw = extract_key(headers)
        if not raw:
            body, response_headers = _json(
                401,
                {
                    "error": "missing_api_key",
                    "message": "This endpoint requires an API key. Send it as X-API-Key or Authorization: Bearer.",
                    "required_scope": scope_name,
                },
                {"www-authenticate": 'ApiKey realm="agentguard"'},
            )
            await send({"type": "http.response.start", "status": 401, "headers": response_headers})
            await send({"type": "http.response.body", "body": body})
            return

        key = self.store.authenticate(raw)
        if key is None:
            body, response_headers = _json(
                401,
                {"error": "invalid_api_key", "message": "The API key is not recognised or has been revoked."},
                {"www-authenticate": 'ApiKey realm="agentguard"'},
            )
            await send({"type": "http.response.start", "status": 401, "headers": response_headers})
            await send({"type": "http.response.body", "body": body})
            return

        if not key.allows(path):
            body, response_headers = _json(
                403,
                {
                    "error": "insufficient_scope",
                    "message": f"Key '{key.label}' may not call {path}.",
                    "required_scope": scope_name,
                    "granted_scopes": sorted(key.scopes),
                },
            )
            await send({"type": "http.response.start", "status": 403, "headers": response_headers})
            await send({"type": "http.response.body", "body": body})
            return

        scope.setdefault("state", {})["api_key"] = {"label": key.label, "scopes": sorted(key.scopes)}
        await self.app(scope, receive, send)


class ContentTypeMiddleware:
    """Reject a body that is not JSON before any parser or detector sees it.

    A body with no content type at all is refused too: FastAPI would parse it happily,
    which means a client could reach a detector with a shape the boundary never
    checked. A request with no body (a GET, or a DELETE with no payload) is unaffected.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method", "GET") not in JSON_METHODS:
            await self.app(scope, receive, send)
            return

        headers = {name.decode("latin-1").lower(): value.decode("latin-1") for name, value in scope.get("headers", [])}
        content_type = headers.get("content-type", "").split(";")[0].strip().lower()
        has_body = False
        try:
            has_body = int(headers.get("content-length", "0") or 0) > 0
        except ValueError:
            has_body = True
        if "transfer-encoding" in headers:
            has_body = True

        if content_type and content_type != "application/json":
            body, response_headers = _json(
                415,
                {
                    "error": "unsupported_media_type",
                    "message": "Send the body as application/json.",
                    "received_content_type": content_type or None,
                },
            )
            await send({"type": "http.response.start", "status": 415, "headers": response_headers})
            await send({"type": "http.response.body", "body": body})
            return

        if has_body and not content_type:
            body, response_headers = _json(
                415,
                {
                    "error": "missing_content_type",
                    "message": "Send the body as application/json. A body with no Content-Type header is refused.",
                },
            )
            await send({"type": "http.response.start", "status": 415, "headers": response_headers})
            await send({"type": "http.response.body", "body": body})
            return

        await self.app(scope, receive, send)


class RequestAuditMiddleware:
    """Count every request as allowed, blocked or errored, without storing payloads."""

    def __init__(self, app: ASGIApp, recorder) -> None:
        self.app = app
        self.recorder = recorder

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        import time

        started = time.perf_counter()
        status_holder = {"status": 500}

        async def tracking_send(message):
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        finally:
            api_key = (scope.get("state") or {}).get("api_key")
            label = api_key.get("label") if isinstance(api_key, dict) else None
            self.recorder(
                path=scope.get("path", ""),
                method=scope.get("method", ""),
                status=status_holder["status"],
                key_label=label,
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
            )
