"""Developer API keys with scopes.

A key is issued once as `ag_live_<40 hex>` and only its SHA-256 is ever stored or
configured, so a leaked configuration does not leak a usable key. Comparison is
constant time. Scopes decide which routes a key may call; there is no implicit
superuser, and an unauthenticated request never reaches a detector.

Keys are supplied through `AGENTGUARD_API_KEYS` as
    label:scope|scope:sha256hex,label2:...:sha256hex
and are loaded into memory at startup. The same format is accepted by
`scripts/manage_keys.py`, which also writes to the local SQLite store for
operators who prefer a file over an environment variable.
"""

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

KEY_PREFIX = "ag_live_"

# scope -> paths it unlocks. "*" covers everything.
SCOPES: Dict[str, Set[str]] = {
    "analyze": {"/api/guard/analyze", "/api/policies/test", "/api/policies/compare"},
    "pipeline": {"/api/pipeline/run"},
    "events": {
        "/api/events",
        "/api/events/stats",
        "/api/metrics",
        "/api/pipeline/runs",
        "/api/pipeline/stats",
    },
    "benchmark": {"/api/benchmark"},
    "benchmark_run": {"/api/benchmark/run"},
    "admin": {"*"},
}

PUBLIC_PATHS = {
    "/",
    "/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/docs/oauth2-redirect",
    "/api/limits",
    "/api/meta",  # versions, thresholds, key labels: the console needs it before it can call anything
    "/api/rules",  # the rule set is the product's own documentation
    "/api/policies",  # so are the named detection policies
}


@dataclass
class ApiKey:
    label: str
    scopes: Set[str]
    digest: str
    last_used_at: Optional[str] = None
    uses: int = 0
    revoked: bool = False
    metadata: Dict[str, str] = field(default_factory=dict)

    def allows(self, path: str) -> bool:
        """Whether this key may call `path`.

        The path's required scope is resolved once, by the same function the auth
        middleware uses, and the key must hold that scope. Asking the path rather than
        scanning the key's own path list is what stops a wider entry from granting a
        narrower route: `/api/events` must not imply `/api/events/export`, and
        `/api/benchmark` must not imply `/api/benchmark/run`.
        """
        if self.revoked:
            return False
        if path == "/api/auth/whoami":
            return True  # any valid key may ask who it is
        if "*" in self.scopes:
            return True
        if "admin" in self.scopes:
            return True
        required = resolve_scope(path)
        if required is None:
            # Public paths never reach here; an unmapped protected path is not granted by
            # holding some unrelated scope.
            return False
        return required in self.scopes


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def generate_key() -> str:
    return f"{KEY_PREFIX}{secrets.token_hex(20)}"


def render_spec(keys: Iterable[ApiKey]) -> str:
    """Render keys back to the `label:scope|scope:digest` configuration form."""
    return ",".join(f"{key.label}:{'|'.join(sorted(key.scopes))}:{key.digest}" for key in keys)


def parse_key_spec(spec: str) -> List[ApiKey]:
    """Parse `label:scope|scope:digest` entries, ignoring blanks."""
    keys: List[ApiKey] = []
    for entry in (spec or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        parts = entry.split(":")
        if len(parts) != 3:
            raise ValueError(f"bad key entry (expected label:scopes:digest): {entry[:24]}…")
        label, scopes, digest = parts
        scope_set = {scope.strip() for scope in scopes.split("|") if scope.strip()}
        unknown = scope_set - set(SCOPES)
        if unknown:
            raise ValueError(f"unknown scope(s) {sorted(unknown)} for key {label}")
        keys.append(ApiKey(label=label.strip(), scopes=scope_set, digest=digest.strip().lower()))
    return keys


class KeyStore:
    def __init__(self, keys: Iterable[ApiKey] = ()) -> None:
        self.keys: List[ApiKey] = list(keys)
        self.by_digest = {key.digest: key for key in self.keys}

    def add(self, key: ApiKey) -> None:
        self.keys.append(key)
        self.by_digest[key.digest] = key

    def authenticate(self, raw: Optional[str]) -> Optional[ApiKey]:
        if not raw:
            return None
        digest = hash_key(raw.strip())
        # Constant-time compare against every configured digest.
        found = None
        for candidate, key in self.by_digest.items():
            if hmac.compare_digest(candidate, digest):
                found = key
        if found is None or found.revoked:
            return None
        found.uses += 1
        return found

    def public_view(self) -> List[Dict[str, object]]:
        """Never exposes a digest."""
        return [
            {"label": key.label, "scopes": sorted(key.scopes), "revoked": key.revoked, "uses": key.uses}
            for key in self.keys
        ]

    def __len__(self) -> int:
        return len(self.keys)


# Paths that leave the service as a file or a bulk dump. Raw stored text leaving in one
# request is an operator action, not something a console needs, so these sit behind
# `admin` even though reading the same rows one page at a time needs only `events`.
ADMIN_ONLY_PATHS = {"/api/events/export"}


def resolve_scope(path: str) -> Optional[str]:
    """The scope a path requires, or None when it is public/unmapped.

    Exact matches are resolved before prefix rules, and prefix rules are applied longest
    first. Without that ordering a wider rule shadows a narrower one: `/api/benchmark`
    (read) would grant `/api/benchmark/run` (a full re-scoring) by prefix, and the
    `benchmark_run` scope would never be consulted.
    """
    if path in PUBLIC_PATHS:
        return None
    if path in ADMIN_ONLY_PATHS or path.startswith("/api/admin/"):
        return "admin"
    if path in EXACT_SCOPE:
        return EXACT_SCOPE[path]
    for prefix, scope in PREFIX_SCOPE:
        if path.startswith(prefix):
            return scope
    return None


def extract_key(headers: Dict[str, str]) -> Optional[str]:
    raw = headers.get("x-api-key")
    if raw:
        return raw
    authorization = headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def _exact_scope_map() -> Dict[str, str]:
    """path -> scope for exact entries. Built once; `admin` is excluded because it is a wildcard."""
    exact: Dict[str, str] = {}
    for scope, paths in SCOPES.items():
        if scope == "admin":
            continue
        for path in paths:
            if path != "*":
                exact.setdefault(path, scope)
    return exact


def _prefix_scope_rules() -> List[Tuple[str, str]]:
    """(prefix, scope) pairs, longest prefix first, so a narrower rule is never shadowed."""
    pairs: List[Tuple[str, str]] = []
    for scope, paths in SCOPES.items():
        if scope == "admin":
            continue
        for path in paths:
            if path != "*":
                pairs.append((path + "/", scope))
    return sorted(pairs, key=lambda pair: -len(pair[0]))


EXACT_SCOPE = _exact_scope_map()
PREFIX_SCOPE = _prefix_scope_rules()


def visible_labels(api_key: Optional[Dict[str, object]]) -> Optional[Set[str]]:
    """The partition a caller may read: its own label, or every label for an admin key.

    `None` means unrestricted. Anything that cannot name a label gets an empty set, which
    reads as no rows rather than as every row.
    """
    if not isinstance(api_key, dict):
        return set()
    scopes = api_key.get("scopes") or []
    if "*" in scopes or "admin" in scopes:
        return None
    label = api_key.get("label")
    return {str(label)} if label else set()


def split_required(path: str) -> Tuple[bool, Optional[str]]:
    """(requires_key, scope) for a request path."""
    if path in PUBLIC_PATHS:
        return False, None
    scope = resolve_scope(path)
    return True, scope
