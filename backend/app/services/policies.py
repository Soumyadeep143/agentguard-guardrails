"""Per-application detection policies.

A key label is the application identity, so a policy can be attached to a caller instead
of to every request: `AGENTGUARD_APP_POLICIES="console:balanced,ingest:strict!"`.

Resolution order, and the source is reported on every decision so a caller can see which
rule chose the thresholds:

1. `application_pinned` - the application's policy ends with `!` and a request cannot
   override it. Used where a caller must not be able to loosen its own guard.
2. `request` - the caller asked for a named policy in the body.
3. `application` - the application has a default and the request did not choose one.
4. `default` - the server default.
"""

from typing import Dict, Optional, Tuple

DEFAULT_POLICIES: Dict[str, Dict[str, object]] = {}


def parse_app_policies(spec: str) -> Dict[str, Dict[str, object]]:
    """Parse `label:policy,label:policy!` into a mapping. A trailing `!` pins the policy."""
    parsed: Dict[str, Dict[str, object]] = {}
    for entry in (spec or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        if ":" not in entry:
            raise ValueError(f"bad app-policy entry (expected label:policy): {entry[:32]}")
        label, policy = entry.split(":", 1)
        label = label.strip()
        policy = policy.strip()
        pinned = policy.endswith("!")
        if pinned:
            policy = policy[:-1].strip()
        if not label or not policy:
            raise ValueError(f"bad app-policy entry: {entry[:32]}")
        parsed[label] = {"policy": policy, "pinned": pinned}
    return parsed


def resolve_policy(
    requested: Optional[str],
    key_label: Optional[str],
    app_policies: Dict[str, Dict[str, object]],
    default_policy: str,
    available: Dict[str, object],
) -> Tuple[str, str]:
    """Return (policy_name, source). An unknown name raises ValueError for the route to 422."""
    app = app_policies.get(key_label or "", None)
    if app and app.get("pinned"):
        return str(app["policy"]), "application_pinned"
    if requested:
        if requested not in available:
            raise ValueError(requested)
        return requested, "request"
    if app and app.get("policy"):
        return str(app["policy"]), "application"
    return default_policy, "default"


def policy_version(name: str, policy: Dict[str, object]) -> str:
    """A stable hash of one policy's thresholds, so a decision can name the policy it used.

    The same idea as rules_version: a threshold change that is not announced in a changelog
    is still visible in the decision record.
    """
    import hashlib

    payload = "|".join(
        f"{key}={policy.get(key)}" for key in ("block_threshold", "review_threshold", "classifier_weight")
    )
    return hashlib.sha256(f"{name}|{payload}".encode("utf-8")).hexdigest()[:12]


def versions(available: Dict[str, Dict[str, object]]) -> Dict[str, str]:
    return {name: policy_version(name, policy) for name, policy in sorted(available.items())}
