"""Request limits: per-client rate limiting and a hard request-size cap.

Both are pure ASGI middleware so they run before routing and before body parsing,
and so a rejected request never reaches a detector or the model.

Rate limiting is a token bucket per (credential, client address, route). The credential
part is a fingerprint of the presented key, so one key's traffic is metered separately
from another's; the address part means a published key does not turn into a single
global bucket that any stranger can exhaust for everybody. The address comes from the
socket peer unless TRUST_PROXY_HEADERS is set, because X-Forwarded-For is a header the
caller writes.

What this is not: a defence against an attacker who controls many addresses, and not a
defence at all against a forged credential, which is rejected by auth before it reaches
a detector. State is in process: one uvicorn worker means one bucket set, which is the
deployment this service runs. Adding workers or instances needs a shared store (Redis);
that is called out in the README rather than pretended away.
"""

import hashlib
import json
import math
import time
from typing import Dict, Optional, Tuple

from starlette.types import ASGIApp, Message, Receive, Scope, Send

# path -> (requests per minute, burst capacity). A key ending in "/" is a prefix
# rule, so one entry covers every id under it. DEFAULT_API applies to any other
# /api/ path, so a new route cannot ship without a bucket by omission.
DEFAULT_RULES: Dict[str, Tuple[int, int]] = {
    "/api/guard/analyze": (60, 20),
    "/api/pipeline/run": (30, 12),
    "/api/benchmark/run": (6, 3),
    "/api/benchmark": (30, 10),
    "/api/events": (120, 40),
    "/api/events/": (120, 40),
    "/api/pipeline/": (120, 40),
    "/api/admin/": (30, 10),
}
DEFAULT_API_RULE: Tuple[int, int] = (120, 40)


def rule_for(rules: Dict[str, Tuple[int, int]], path: str) -> Optional[Tuple[int, int]]:
    """Exact match first, then the longest matching prefix rule, then the API default."""
    if path in rules:
        return rules[path]
    best: Optional[Tuple[int, int]] = None
    best_len = -1
    for candidate, rule in rules.items():
        if candidate.endswith("/") and path.startswith(candidate) and len(candidate) > best_len:
            best = rule
            best_len = len(candidate)
    if best is not None:
        return best
    if path.startswith("/api/"):
        return DEFAULT_API_RULE
    return None


class TokenBucket:
    __slots__ = ("capacity", "tokens", "refill_per_second", "updated_at")

    def __init__(self, capacity: int, per_minute: int, now: float) -> None:
        self.capacity = float(capacity)
        self.tokens = float(capacity)
        self.refill_per_second = per_minute / 60.0
        self.updated_at = now

    def take(self, now: float) -> Tuple[bool, float, int]:
        elapsed = max(0.0, now - self.updated_at)
        self.updated_at = now
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_second)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True, self.tokens, 0
        missing = 1.0 - self.tokens
        retry_after = max(1, math.ceil(missing / self.refill_per_second))
        return False, self.tokens, retry_after


class RateLimiter:
    """Token buckets keyed by (client, path), with a bounded number of keys."""

    def __init__(self, rules: Dict[str, Tuple[int, int]], enabled: bool = True, max_keys: int = 20000) -> None:
        self.rules = rules
        self.enabled = enabled
        self.max_keys = max_keys
        self.buckets: Dict[Tuple[str, str], TokenBucket] = {}
        self.hits = 0
        self.rejections = 0
        self._last_sweep = time.monotonic()

    def _sweep(self, now: float) -> None:
        if len(self.buckets) < self.max_keys:
            return
        # Drop buckets that have been idle long enough to be full again.
        stale = [key for key, bucket in self.buckets.items() if now - bucket.updated_at > 3600]
        for key in stale:
            self.buckets.pop(key, None)
        if len(self.buckets) >= self.max_keys:
            self.buckets.clear()

    def check(self, client: str, path: str, now: Optional[float] = None) -> Dict[str, object]:
        """Return the outcome for this request: tracked, allowed and what is left."""
        rule = rule_for(self.rules, path)
        if not self.enabled or rule is None:
            return {"tracked": False, "limited": False}
        now = time.monotonic() if now is None else now
        if len(self.buckets) >= self.max_keys:
            self._sweep(now)
        key = (client, path)
        bucket = self.buckets.get(key)
        if bucket is None:
            bucket = TokenBucket(capacity=rule[1], per_minute=rule[0], now=now)
            self.buckets[key] = bucket
        allowed, tokens, retry_after = bucket.take(now)
        self.hits += 1
        if not allowed:
            self.rejections += 1
        return {
            "tracked": True,
            "limited": not allowed,
            "limit_per_minute": rule[0],
            "burst": rule[1],
            "remaining": int(tokens),
            "retry_after": retry_after,
        }


def client_address(scope: Scope) -> str:
    """The client address used for rate limiting.

    By default this is the socket peer. `X-Forwarded-For` is only believed when
    `TRUST_PROXY_HEADERS` is on, and then the entry `PROXY_HOPS` from the right is used:
    each trusted proxy appends the peer it saw, so with one proxy in front the last
    entry is the address that proxy observed. Trusting the header without that
    configuration hands the caller its own bucket key, which is the same as having no
    limit at all.
    """
    from app import config

    if getattr(config, "TRUST_PROXY_HEADERS", False):
        headers = {name.decode("latin-1").lower(): value.decode("latin-1") for name, value in scope.get("headers", [])}
        forwarded = headers.get("x-forwarded-for")
        if forwarded:
            parts = [part.strip() for part in forwarded.split(",") if part.strip()]
            hops = max(1, getattr(config, "PROXY_HOPS", 1))
            if len(parts) >= hops:
                return parts[-hops]
    client = scope.get("client")
    return client[0] if client else "unknown"


def credential_fingerprint(scope: Scope) -> str:
    """A short digest of the presented key, so each credential is metered separately.

    Hashing rather than storing the key means a bucket table cannot leak a usable
    credential. An absent or malformed key shares one bucket, and those requests are
    rejected by auth anyway, so the shared bucket costs nothing.
    """
    headers = {name.decode("latin-1").lower(): value.decode("latin-1") for name, value in scope.get("headers", [])}
    raw = headers.get("x-api-key")
    if not raw:
        authorization = headers.get("authorization", "")
        raw = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    if not raw:
        return "anonymous"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def client_key(scope: Scope) -> str:
    """The bucket identity: credential fingerprint plus client address."""
    return f"{credential_fingerprint(scope)}@{client_address(scope)}"


def _json_response(status: int, payload: dict, extra_headers: Optional[Dict[str, str]] = None) -> Tuple[bytes, list]:
    body = json.dumps(payload).encode("utf-8")
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    for key, value in (extra_headers or {}).items():
        headers.append((key.encode("latin-1"), str(value).encode("latin-1")))
    return body, headers


class RateLimitMiddleware:
    def __init__(self, app: ASGIApp, limiter: RateLimiter) -> None:
        self.app = app
        self.limiter = limiter

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        outcome = self.limiter.check(client_key(scope), path)
        if not outcome.get("tracked"):
            await self.app(scope, receive, send)
            return
        if not outcome.get("limited"):
            # Advertise the budget on allowed responses too, so a client can back off
            # before it is rejected.
            headers = {
                b"x-ratelimit-limit": str(outcome["limit_per_minute"]).encode(),
                b"x-ratelimit-remaining": str(outcome["remaining"]).encode(),
            }

            async def send_with_headers(message: Message) -> None:
                if message["type"] == "http.response.start":
                    message = dict(message)
                    message["headers"] = list(message.get("headers", [])) + list(headers.items())
                await send(message)

            await self.app(scope, receive, send_with_headers)
            return
        rejection = outcome

        body, headers = _json_response(
            429,
            {
                "error": "rate_limited",
                "message": f"Too many requests to {path}. Limit is {rejection['limit_per_minute']} per minute "
                f"with a burst of {rejection['burst']}.",
                "limit_per_minute": rejection["limit_per_minute"],
                "burst": rejection["burst"],
                "retry_after_seconds": rejection["retry_after"],
                "path": path,
            },
            {
                "retry-after": str(rejection["retry_after"]),
                "x-ratelimit-limit": str(rejection["limit_per_minute"]),
                "x-ratelimit-remaining": "0",
            },
        )
        await send({"type": "http.response.start", "status": 429, "headers": headers})
        await send({"type": "http.response.body", "body": body})


class BodyTooLarge(Exception):
    pass


class BodyLimitMiddleware:
    """Reject a request whose body exceeds `max_bytes`, before it is parsed."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = None
        for name, value in scope.get("headers", []):
            if name.decode("latin-1").lower() == "content-length":
                try:
                    declared = int(value.decode("latin-1"))
                except ValueError:
                    declared = None
                break

        if declared is not None and declared > self.max_bytes:
            await self._reject(send, declared)
            return

        received = 0
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise BodyTooLarge()
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except BodyTooLarge:
            if not response_started:
                await self._reject(send, received)

    async def _reject(self, send: Send, size: int) -> None:
        body, headers = _json_response(
            413,
            {
                "error": "payload_too_large",
                "message": f"Request body exceeds the {self.max_bytes} byte limit. Split the document and send "
                "each chunk separately.",
                "max_bytes": self.max_bytes,
                "received_bytes": size,
            },
        )
        await send({"type": "http.response.start", "status": 413, "headers": headers})
        await send({"type": "http.response.body", "body": body})
