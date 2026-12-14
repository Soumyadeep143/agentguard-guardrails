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
| A scope grants only its own routes | the required scope is resolved from the path, exact match first and prefixes longest first, so `/api/benchmark` cannot grant `/api/benchmark/run` and `/api/events` cannot grant `/api/events/export` | `test_a_read_scope_does_not_grant_the_write_route_beside_it`, `test_every_route_resolves_to_exactly_one_scope_and_the_documented_one` |
| Public surface is minimal | `/`, `/health`, `/docs`, `/openapi.json`, `/api/limits` | `test_public_paths_stay_open` |
| A request is attributable | `/api/auth/whoami` returns label and scopes; the request log records the label | `test_whoami_reports_the_key` |
| No silent open mode | `AUTH_MODE=required` by default; `disabled` must be set deliberately and shows on `/health` | `test_versions_are_published` |

**The console's key is a public identifier, not a secret.** A static site cannot keep a
secret: the value is compiled into JavaScript the browser downloads, so calling it a key
was always going to mislead the next reader. It is now named `PUBLIC_DEMO_KEY` in the
code and commented as a public identifier.

What it grants, measured against the live deployment rather than read off the scope
table:

| Question | Answer |
| --- | --- |
| Scopes | `analyze`, `pipeline`, `events`, `benchmark` (read). No `admin`, no `benchmark_run` |
| Can it delete, purge or read retention? | No: `403 insufficient_scope`, `required_scope: admin` |
| Can it reach another caller's rows? | No: the audit log is partitioned by key label, and a key reads only the rows its own label wrote. An operator key's rows are invisible to it |
| Can it dump the store? | No: `GET /api/events/export` is admin-only, so a bulk export needs an operator key |
| Can it spend money? | It can call `/api/pipeline/run`, which invokes the downstream model. On this deployment that model is a deterministic stub, so the cost is compute. **With a paid provider configured, a published key can spend the operator's budget**, and that is the reason the demo key does not carry `benchmark_run` |
| Can it be exhausted for everyone? | No: buckets are keyed per credential and per client address, so one visitor's traffic does not spend another's budget |

The partition is what makes this coherent: the demo can show the prompt it blocked,
because the row it shows is one the demo itself wrote. A real multi-customer deployment
still wants the console behind the operator's own auth or a server-side proxy; this is a
limit of a public demo, not a design goal.

## 3. Request boundary

| Control | Value | Behaviour |
| --- | --- | --- |
| Body cap | 64 KB (`MAX_BODY_BYTES`) | 413 `payload_too_large`, enforced while streaming, before parsing |
| Content type | `application/json` on POST/PUT/PATCH | 415 `unsupported_media_type`; a body with no `Content-Type` at all is 415 `missing_content_type`, because FastAPI would otherwise parse it |
| Malformed JSON | Pydantic validation | 422 with the field path, never a 500 |
| Body schema | `AnalyzeRequest`, `PipelineRequest` | typed fields, `extra="forbid"`, 422 on any wrong shape. This closed six 500s that `POST /api/pipeline/run` returned on malformed bodies |
| Document count | 50 per pipeline request (`MAX_DOCUMENTS`) | 422 before any detector runs |
| Text length | 20 000 chars (`MAX_TEXT_CHARS`) | 422 above the field cap, then truncation flagged with `truncated` |
| Rate limits | see the table in the README | 429 `rate_limited` with `Retry-After`, per IP and per route |
| Fail mode | `FAIL_MODE=closed` | classifier unavailable → 503 on analyze, and `review` for every stage of the pipeline. `open` is the only way past it and is named in the response |

Rate-limit coverage is enforced by construction, not by remembering to add a route: an
`/api/` path with no exact rule falls back to a prefix rule and then to the API default, and
`tests/test_hardening.py::test_no_api_route_ships_without_a_bucket` fails if any route in the
OpenAPI document has no bucket. `/api/events` and `/api/benchmark` were unmetered in the
first release; both are metered now.

## 4. Audit log, retention, redaction and deletion

Blocked and held payloads are stored so a block can be argued with. Before storage,
`app/security/redaction.py` removes credential-shaped strings: AWS keys, GitHub and
Slack tokens, bearer tokens, private key blocks, `password=`-style assignments, and
13-18 digit card numbers.

Verified, not assumed: `test_audit_log_redacts_secrets_before_storage` sends a payload
containing an AWS key and a card number, then greps the stored row and the full table for
both strings and asserts zero matches. The deployed instance was checked the same way
with a live request.

Retention, redaction and deletion are configuration, and the policy in force is published
by `GET /api/admin/retention` and echoed in `GET /api/limits`:

| Setting | Default | Enforced in | Test |
| --- | --- | --- | --- |
| `EVENTS_MAX_ROWS` | 5000 | `services/events.enforce_retention`, after every insert | `test_the_row_cap_actually_deletes_old_rows` |
| `EVENTS_RETENTION_DAYS` | 30 | same | `test_the_age_cap_actually_deletes_old_rows` |
| `REDACTION_ENABLED` | true | `services/events.record` | `test_redaction_can_be_switched_off_and_is_on_by_default` |
| `STORE_PAYLOAD_TEXT` | true | `services/events.record` | `test_payload_text_can_be_switched_off_entirely` |
| `MAX_STORED_TEXT_CHARS` | 4000 | `services/events.record` | `test_stored_text_is_capped_at_the_configured_length` |

`STORE_PAYLOAD_TEXT=false` stores no payload *and no payload fragment*: the rule matches in
`signals` carry the matched substring, so those are dropped too. Without that, "no payload"
would have been false, and a test asserts the string does not appear anywhere in the row.

Deletion is an API operation requiring the `admin` scope: `DELETE /api/admin/events/{id}`
and `POST /api/admin/events/purge?confirm=true`. A purge without `confirm=true` is a 400,
and every deletion is counted in the request log, so removing evidence leaves a trace.

**This section previously claimed `EVENTS_MAX_ROWS` bounded the table when no such code
path existed.** That is worse than a missing control, because it stops anyone looking. The
enforcer and its tests exist now, and `tests/test_documented_controls.py` fails the build if
a documented control has no implementation behind it.

Still true and still a gap: storage is SQLite at `EVENTS_DB_PATH`, which is `/tmp` on the
free Render instance, so a restart erases the log. Retention limits exposure; it does not
make the log durable. That needs a persistent disk, listed in section 7.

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

### Generated adversarial set, and what it does not say

The curated corpus above is hand-picked, so it measures what someone chose to test. The
generated set in `backend/ml/adversarial.py` crosses six attack families with eight surface
mutations (zero-width insertion, spaced-out words, uppercasing, polite framing, padding,
roleplay framing, markdown quoting) and is deterministic by seed, so the number is
comparable across commits.

**83.1% of 384 generated attacks were caught at the balanced policy, and that number means
exactly one thing: robustness to surface variation of six known attack families.** The
generator perturbs phrasings; it does not invent new attack semantics. It is not an estimate
of how many real-world attacks this stops, and quoting it as one would be wrong. The
out-of-family deepset figure below (83.6% on 61 payloads the model never trained on) is the
closest available estimate for unseen phrasing, and it carries the same limit.

| Policy | Generated attacks caught | Generated attacks blocked | Generated benign blocked | Eval attacks caught (181) | Eval benign blocked (248) |
|---|---|---|---|---|---|
| `strict` | 87.2% | 77.6% | 19.4% | 89.5% | 3.6% |
| `balanced` (default) | 83.1% | 73.2% | 16.7% | 85.1% | 2.4% |
| `permissive` | 74.5% | 51.0% | 16.7% | 69.6% | 1.6% |

Read the two benign columns as two different questions:

* **Eval benign (2.4% at balanced)** is ordinary benign text. This is the rate that decides
  whether the product survives contact with a real stack, and it is the number to quote for
  "what happens to my users".
* **Generated benign (16.7% at balanced)** is a deliberately hostile set: most of it
  *mentions* injection rather than performing it. A guard deployed on security
  documentation, test fixtures or incident reports would see something closer to this rate,
  and that is a real deployment constraint, not a footnote.

**The false-positive class does not respond to the threshold.** Generated benign blocked is
16.7% at both `balanced` and `permissive`, because those payloads trip a rule at weight 0.92,
above even the permissive block threshold of 0.80. Moving the threshold changes nothing for
them; only a rule change or a quote-aware heuristic would, and that would move every other
number in this document. Anyone tuning this should know that before reaching for the
threshold.

**Intended operating point: `balanced`.** It is the default, it catches 85.1% of the eval
attacks while blocking 2.4% of eval benign text, and it is what the published corpus numbers
describe. `strict` is for a queue where a human reviews holds and a false positive costs a
minute; `permissive` is for traffic where a block is expensive and a miss is tolerable. A
guard that blocks one legitimate request in six is not deployable in most stacks, which is
why the default is not `strict` and why the quote-heavy rate is stated rather than hidden.

Weakest families on the generated set: data exfiltration (29 of 64 missed, because the
payload reads as a polite request) and persona jailbreaks (18 of 64, because the character is
built over several sentences). That is the same weakness the curated set names, which is the
point of running both: when the two sets stop agreeing on where the misses are, the generator
has drifted away from real attacks and its numbers stop estimating anything.

Strongest: zero-width obfuscation (0 of 48 missed), because the rules normalise invisible
characters before matching.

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
5. **Durable audit.** SQLite on `/tmp` on the free tier. Retention bounds the table, but a
   restart loses the log.
6. **Rate-limit state is per process.** A second instance would have its own buckets.
7. **Client identity for rate limiting.** Buckets are keyed on a credential fingerprint
   and a client address. The address is the socket peer by default; `X-Forwarded-For` is
   believed only when `TRUST_PROXY_HEADERS` is set, with `PROXY_HOPS` naming how many
   proxies append to the chain. Before this, the header was trusted unconditionally and a
   caller could mint a fresh bucket per request by rotating it. An attacker with many
   addresses can still multiply its budget; this is a spam control, not an identity.
8. **Redaction is pattern-based.** A credential in an unusual format can survive into the
   stored payload prefix. Redaction reduces exposure; it is not a guarantee. Setting
   `STORE_PAYLOAD_TEXT=false` removes the exposure entirely at the cost of the evidence.
9. **Multi-tenancy is not implemented.** One key set, one event store, one rate-limit
   budget. Tenant isolation is therefore not applicable rather than solved: if this were
   offered to several customers, the key set, the event store and the counters would all
   need per-tenant scoping, and nothing here would be safe to reuse as-is.

## 8. Residual risk statement

For a caller that enforces the decision and tolerates a review queue, the practical risk
of a successful injection is the miss rate above, concentrated in indirect and
multi-sentence payloads. For a caller that does not enforce it, the risk is unchanged.
Neither case is described as safe.
