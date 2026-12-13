# Threat model

What this service defends, against whom, and where the boundary stops. Written before
the P0 hardening work and updated with it. Status words are the ones the audit reports
use: PASS, FAIL, MISSING, BLOCKED, NOT APPLICABLE.

## What is being protected

| Asset | Why it matters | Where it lives |
| --- | --- | --- |
| The host application's instruction hierarchy | An injected instruction can make an agent leak data, call tools, or mislead its user | The caller's own application, not this service |
| The developer's API keys | A stolen key spends the tenant's rate limit and can read the audit log | Only SHA-256 digests in the API's configuration |
| The audit log | Evidence of what was blocked, and the reason | SQLite on the API instance (`/tmp` on Render: ephemeral, see limits) |
| Availability of the API | A guardrail in the request path must not become the outage | Render free instance, one process |

This service does not hold user conversations. It sees the text a caller sends for
inspection and, when configured to, the model's output. It stores a bounded prefix of
blocked text for evidence, with secrets redacted.

## Who the attacker is

1. **The person writing the text.** A user, a web page, an email, a retrieved document.
   They want the host application's model to do something its operator did not intend.
   This is the primary case and the whole reason the service exists.
2. **A caller of this API without a key.** Wants free inference, or wants to probe the
   detector to build a bypass. Handled by authentication and rate limits.
3. **A caller with a valid key who abuses it.** Wants the audit log, wants to run up
   another tenant's usage, or wants to find what the detector misses. Handled by scopes
   and rate limits; detection-evasion research is not prevented.
4. **Someone who can already write to the deployment.** Out of scope. If they can change
   the rules or the model, no runtime control here helps.

## Trust boundaries

```
 untrusted text ──▶ host application ──▶ [ this API ] ──▶ decision ──▶ host acts or refuses
                        │                    │
                        │                    ├─ rules (deterministic, versioned)
                        │                    ├─ heuristics
                        │                    └─ classifier (TF-IDF + logistic regression)
                        └─ the caller is trusted to enforce the decision
```

The last line is the honest limit of a sidecar guardrail: **this service returns a
decision; it does not itself stop anything.** `POST /api/pipeline/run` demonstrates the
enforced path by holding the model call behind the decision and reporting
`downstream.invoked: false`, but a caller that ignores the answer gets no protection.

## Threats and their status

| # | Threat | Control | Status |
| --- | --- | --- | --- |
| T1 | Direct instruction override in user text | Rules + classifier, block/review thresholds | PASS, measured: 103/120 curated payloads caught (78 blocked, 25 held) |
| T2 | Instruction hidden in retrieved content (indirect injection) | Same detectors, run on every text regardless of role | PASS but weaker: indirect family is the largest miss group (see T12) |
| T3 | Payload split, encoded or paraphrased to evade rules | Classifier generalises beyond exact strings; obfuscation rules | PARTIAL: 83.6% on 61 held-out out-of-family payloads |
| T4 | Unauthenticated use of the API | API keys, `X-API-Key` or bearer, per-route scopes | PASS, tests `test_endpoints_require_an_api_key`, `test_scope_is_enforced` |
| T5 | Key theft from configuration | Only SHA-256 digests stored; keys printed once at issue | PASS, `test_versions_are_published` asserts no digest leaves the API |
| T6 | Credential or secret capture in the audit log | Regex redaction before storage; verifier proves the stored row has no match | PASS, `tests/test_api.py::test_redaction*` |
| T7 | Oversized body as a denial of service | 64 KB cap enforced while streaming, before parse | PASS, 413 verified locally and against the deployed instance |
| T8 | Wrong content type reaching a parser | 415 before any parser | PASS, `test_non_json_body_is_rejected` |
| T9 | Malformed JSON producing a 500 | Validation error returns 422 with a field path, never a stack trace | PASS |
| T10 | Fail-open when the classifier is missing | `FAIL_MODE=closed` returns 503 `classifier_unavailable` instead of deciding on rules alone | PASS, `test_analysis_fails_closed_without_the_classifier` |
| T11 | Brute force or scraping through the analyse route | Per-IP and per-key token buckets, 429 with `Retry-After` | PASS, 27×200 then 3×429 under 30 parallel requests |
| T12 | A payload the detector misses | Nothing here prevents it. Detection is probabilistic and the miss list is published in `SECURITY_REVIEW.md` | ACCEPTED, stated in the product |
| T13 | Multi-tenant data bleed | Single tenant by construction: one key set, one event store | NOT APPLICABLE, stated in `SECURITY_REVIEW.md` |
| T14 | Model output carrying a payload to a downstream tool | `POST /api/pipeline/run` inspects the model output and escalates to human review | PASS, but the output check is the same detector, so T12 applies to it too |

## Explicitly out of scope

- Deciding whether a *policy* is correct. This service detects the shape of injection, not
  whether the underlying request is a good idea.
- Protecting a caller that ignores the decision.
- Sandboxing the host application's tools.
- Guaranteeing detection of a novel attack. Any such claim would be false.
