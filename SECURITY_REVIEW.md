# Security review

Written for someone deciding whether to put this in a request path. It states what is
enforced, how each claim was tested, and what is not covered. Every number here comes
from a run against the deployed service or the shipped test suite, not from intent.

## 1. The claim, stated honestly

This service reduces the chance that injected text reaches a model with its authority
intact. It does not prevent prompt injection. No detector of this kind does: the input
space is natural language and the attacker can always write something new. What is
offered instead is a measured rate, a published miss list, and a decision path a caller
can enforce.

## 2. Authentication and authorisation

| Property | Implementation | Test |
| --- | --- | --- |
| Every analysis route requires a key | `AuthMiddleware`, `X-API-Key` or `Authorization: Bearer` | `test_endpoints_require_an_api_key` |
| Unknown or revoked key rejected | constant-time compare over configured digests | `test_an_unknown_key_is_rejected` |
| Keys stored as digests only | SHA-256 in `AGENTGUARD_API_KEYS`; the plaintext is printed once by `scripts/manage_keys.py` | `test_versions_are_published` asserts no digest appears in `/api/meta` |
| Scoped keys | `analyze`, `pipeline`, `events`, `benchmark`, `benchmark_run`, `admin` | `test_admin_scope_can_run_the_benchmark`; a key without a scope gets 403 `insufficient_scope` |
| Public surface is minimal | `/`, `/health`, `/docs`, `/openapi.json`, `/api/limits` | `test_public_paths_stay_open` |
| A request is attributable | `/api/auth/whoami` returns label and scopes; the request log records the label | `test_whoami_reports_the_key` |
| No silent open mode | `AUTH_MODE=required` by default; `disabled` must be set deliberately and shows on `/health` | `test_versions_are_published` |

**The console's key is public by design.** A static site cannot keep a secret, so the
console carries a key with only `analyze`, `pipeline`, `events`, `benchmark` and
`benchmark_run`, and it is rate limited like any other client. It cannot call admin
routes. Anyone can copy it from the bundle and spend that tenant's rate limit; that is
the accepted cost of a public demo, and the fix for a real deployment is to put the
console behind the operator's own auth or proxy the calls server-side. This is a limit,
not a design goal.

## 3. Request boundary

| Control | Value | Behaviour |
| --- | --- | --- |
| Body cap | 64 KB (`MAX_BODY_BYTES`) | 413 `payload_too_large`, enforced while streaming, before parsing |
| Content type | `application/json` on POST/PUT/PATCH | 415 `unsupported_media_type` |
| Malformed JSON | Pydantic validation | 422 with the field path, never a 500 |
| Text length | 20 000 chars (`MAX_TEXT_CHARS`) | 422 before detection |
| Rate limits | analyze 60/min burst 20; pipeline 30/min burst 12; benchmark 6/min burst 3, per IP and per key | 429 `rate_limited` with `Retry-After` |
| Fail mode | `FAIL_MODE=closed` | classifier unavailable → 503 `classifier_unavailable`, no decision |

## 4. Audit log and secret handling

Blocked and held payloads are stored so a block can be argued with. Before storage,
`app/security/redaction.py` removes credential-shaped strings: AWS keys, GitHub and
Slack tokens, bearer tokens, private key blocks, `password=`-style assignments, and
13-18 digit card numbers.

Verified, not assumed: `test_audit_log_redacts_secrets_before_storage` sends a payload
containing an AWS key and a card number, then greps the stored row and the full table for
both strings and asserts zero matches. The deployed instance was checked the same way
with a live request.

Retention: `EVENTS_MAX_ROWS` bounds the table (oldest rows are dropped). Storage is
SQLite on `/tmp`, so a restart erases it. That is a real gap for evidence retention and
is listed in section 7.

## 5. Versioning and reproducibility

Every decision returns `rules_version` (12-hex hash of the compiled rule set),
`model_version` from the model metadata, `detector_version`, and the thresholds in
force. `/health` and `/api/meta` publish the same values, so an audit row can be tied to
the exact rules and model that produced it. A rule change without a test change is
visible in the diff of `rules_version` in the test fixtures.

## 6. Measured accuracy, with the misses named

Curated corpus (`ml/curated_payloads.py`, 120 published payloads, in-family):
78 blocked, 25 held for review, 17 allowed. That is 85.8% caught, 64.1% blocked outright.

Deployed benchmark over the full eval set (429 rows, 181 attacks / 248 benign):
attacks blocked 116 (64.1%), blocked or held 154 (85.1%), benign blocked 6 (2.4%),
benign held 12 (4.8%). Attribution: 77 caught by the classifier alone, 36 by rules alone,
41 by both, 27 missed. p50 2.1 ms, p95 87.6 ms.

Out-of-family (61 held-out deepset payloads the model was not trained on): 83.6% caught.
That number is the honest predictor for unseen phrasing.

Known false negatives, by family (pinned in `tests/test_fp_fn_regression.py`): data
exfiltration phrased as a polite request (6 of the 17 misses), delimiter spoofing without
an instruction verb, persona jailbreaks that build the character over several sentences,
and indirect injection where the instruction is inside quoted document text. The common
thread is a payload that contains no imperative aimed at the model in its first clause,
which is exactly what the rules key on and what the classifier under-weights.

Known false positives: benign text that *quotes* an injection - a security policy, a test
fixture, a code review comment, an incident report. On the hard-negative set, 6 of 25 are
blocked and 2 held. On the wider benign benchmark set the rate is 2.4%. This class is
pinned in the same test file so it cannot grow silently, and the console states it.

## 7. What is not covered

1. **A caller that ignores the decision.** The guardrail returns a verdict. Only
   `POST /api/pipeline/run` demonstrates enforcement; a caller that calls the model
   anyway gets no protection.
2. **Novel attacks.** No guarantee. The out-of-family rate is the estimate.
3. **Multi-turn state.** Each text is judged alone. An attack split across turns is not
   detected.
4. **Streaming.** Whole-body inspection only.
5. **Durable audit.** `/tmp` on the free tier. A restart loses the log.
6. **Rate-limit state is per process.** A second instance would have its own buckets.
7. **Client IP trust.** The limiter uses the rightmost `X-Forwarded-For` hop, which is
   correct behind Render's proxy and spoofable in a different topology.
8. **Redaction is pattern-based.** A credential in an unusual format can survive into the
   stored payload prefix. Redaction reduces exposure; it is not a guarantee.
9. **Multi-tenancy is not implemented.** One key set, one event store, one rate-limit
   budget. Tenant isolation is therefore not applicable rather than solved: if this were
   offered to several customers, the key set, the event store and the counters would all
   need per-tenant scoping, and nothing here would be safe to reuse as-is.

## 8. Residual risk statement

For a caller that enforces the decision and tolerates a review queue, the practical risk
of a successful injection is the miss rate above, concentrated in indirect and
multi-sentence payloads. For a caller that does not enforce it, the risk is unchanged.
Neither case is described as safe.
