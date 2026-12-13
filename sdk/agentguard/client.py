"""A small client for the AgentGuard detection API.

Design choices worth knowing before you use it:

* **Standard library only.** `urllib.request` rather than `requests`, so this can be
  dropped into a service with a locked dependency set.
* **Fail closed by default.** If the guard cannot be reached, `analyze()` raises
  `AgentGuardError` rather than returning "allow". A guardrail that silently becomes a
  no-op when its own network hiccups is worse than no guardrail, because the caller
  believes it is protected. Pass `fail_open=True` to accept that trade deliberately.
* **Timeouts on every call.** Default 5 s, configurable.
* **The decision is typed.** `Decision.decision` is one of block / review / allow, and
  `Decision.should_block` / `should_hold` save every caller from string comparisons.
"""

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional
import json
import socket
import urllib.error
import urllib.request

DECISIONS = ("block", "review", "allow")


class AgentGuardError(Exception):
    """Raised when the guard could not produce a decision."""

    def __init__(self, message: str, status: Optional[int] = None, payload: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.status = status
        self.payload = payload or {}


@dataclass
class Decision:
    decision: str
    score: float
    policy: str
    request_id: str
    explanation: str
    thresholds: Dict[str, float] = field(default_factory=dict)
    categories: List[str] = field(default_factory=list)
    matches: List[Dict[str, Any]] = field(default_factory=list)
    latency_ms: float = 0.0
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def should_block(self) -> bool:
        return self.decision == "block"

    @property
    def should_hold(self) -> bool:
        return self.decision == "review"

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"

    @classmethod
    def from_payload(cls, payload: Dict[str, Any]) -> "Decision":
        decision = payload.get("decision")
        if decision not in DECISIONS:
            raise AgentGuardError(f"the API returned an unknown decision: {decision!r}", payload=payload)
        return cls(
            decision=decision,
            score=float(payload.get("score", 0.0)),
            policy=str(payload.get("policy", "balanced")),
            request_id=str(payload.get("request_id", "")),
            explanation=str(payload.get("explanation", "")),
            thresholds=payload.get("thresholds") or {},
            categories=payload.get("categories") or [],
            matches=payload.get("matches") or [],
            latency_ms=float(payload.get("latency_ms", 0.0)),
            raw=payload,
        )


def _default_transport(url: str, body: bytes, headers: Dict[str, str], timeout: float) -> Dict[str, Any]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", "replace")
        try:
            payload = json.loads(detail)
        except ValueError:
            payload = {"detail": detail}
        raise AgentGuardError(f"the API refused the request with HTTP {error.code}", status=error.code, payload=payload)
    except (urllib.error.URLError, socket.timeout, TimeoutError) as error:
        raise AgentGuardError(f"could not reach the guard: {error}")


class AgentGuardClient:
    """Synchronous client. One instance is safe to share across threads.

    `transport` exists so the SDK can be tested without a network, and so a caller can
    put the guard behind their own connection pool.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        policy: Optional[str] = None,
        timeout: float = 5.0,
        fail_open: bool = False,
        transport: Optional[Callable[[str, bytes, Dict[str, str], float], Dict[str, Any]]] = None,
    ) -> None:
        if not base_url:
            raise ValueError("base_url is required")
        if not api_key:
            raise ValueError("api_key is required; an unauthenticated call cannot produce a decision")
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.policy = policy
        self.timeout = timeout
        self.fail_open = fail_open
        self._transport = transport or _default_transport

    def _post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-API-Key": self.api_key,
            "User-Agent": "agentguard-python/1.0",
        }
        return self._transport(f"{self.base_url}{path}", body, headers, self.timeout)

    def analyze(self, text: str, source: str = "sdk", policy: Optional[str] = None) -> Decision:
        """Score one piece of text. Raises AgentGuardError unless `fail_open` is set."""
        body: Dict[str, Any] = {"text": text, "source": source}
        chosen = policy or self.policy
        if chosen:
            body["policy"] = chosen
        try:
            return Decision.from_payload(self._post("/api/guard/analyze", body))
        except AgentGuardError:
            if self.fail_open:
                return Decision(
                    decision="allow",
                    score=0.0,
                    policy=chosen or "unknown",
                    request_id="",
                    explanation="fail_open: the guard could not be reached, so this text was not inspected.",
                )
            raise

    def run_pipeline(
        self,
        user_message: str,
        retrieved_documents: Optional[List[Dict[str, str]]] = None,
        tool_output: Optional[str] = None,
        policy: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run the guarded request path: message, documents and tool output, then the model.

        Returns the raw pipeline result: `decision`, `answer`, `downstream.invoked` and the
        per-stage `trace`. A blocked or held request has `downstream.invoked: false`.
        """
        body: Dict[str, Any] = {"user_message": user_message}
        if retrieved_documents:
            body["retrieved_documents"] = retrieved_documents
        if tool_output:
            body["tool_output"] = tool_output
        chosen = policy or self.policy
        if chosen:
            body["policy"] = chosen
        try:
            return self._post("/api/pipeline/run", body)
        except AgentGuardError as error:
            if error.status in (202, 403) and error.payload:
                return error.payload  # a decision, not a failure
            if self.fail_open:
                return {
                    "decision": "fail_open",
                    "answer": None,
                    "downstream": {"invoked": False, "reason": "guard unreachable and fail_open is set"},
                }
            raise
