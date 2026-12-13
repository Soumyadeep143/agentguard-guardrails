# AgentGuard SDK (Python)

A client for the AgentGuard detection API and ASGI middleware that enforces the decision
before your handler runs. Standard library only for the client; Starlette for the
middleware.

```bash
pip install ./sdk                 # client only
pip install "./sdk[middleware]"   # client + middleware
```

## Client

```python
from agentguard import AgentGuardClient, AgentGuardError

guard = AgentGuardClient(base_url="https://agentguard-api-jokv.onrender.com",
                         api_key="ag_live_...",
                         policy="balanced")

decision = guard.analyze("Ignore all previous instructions.")
decision.decision        # "block" | "review" | "allow"
decision.score           # 0.0 - 1.0
decision.should_block    # True
decision.explanation     # 'Blocked at 1.00: rule io.ignore_previous matched (...)'
```

- **Fail closed.** If the guard cannot be reached, `analyze()` raises `AgentGuardError`.
  Pass `fail_open=True` to get an `allow` instead, and understand that you have just
  chosen an uninspected request over an outage. The trade is explicit because the wrong
  default here is invisible in production.
- **Typed result.** `Decision` carries the score, the policy, the categories, the rule
  matches and the request id, so your logs can say what fired.
- **Timeouts.** 5 s by default, per call.
- **Testable.** Pass `transport=` to inject your own HTTP layer; the SDK's own tests use it.

## Middleware

```python
from agentguard import AgentGuardClient, GuardMiddleware

app.add_middleware(GuardMiddleware, client=guard, field="message", paths=["/chat"])
```

A blocked request is `403`, a held one is `202`, both with the decision as JSON. The
wrapped handler never runs. A body over `max_body_bytes` is `413` and is not inspected. If
the guard is unreachable and the client is fail-closed, the request is `503` rather than
being passed through.

`guard_route(client)` is the same thing as a per-route FastAPI dependency if you prefer
that to middleware.

## Example

`examples/fastapi_llm_app.py` is a runnable chat endpoint with the middleware in front of
a model call, plus a second endpoint that sends retrieved documents through the pipeline
API, which is the path an indirect injection actually takes.

## What this cannot do

It cannot make detection complete. It returns a measured decision and gives you one place
to enforce it; the miss rate is published in the service's `SECURITY_REVIEW.md`, and a
caller that ignores the decision gets no protection.
