# Product requirements

## Problem

An application that puts user text, retrieved documents or email into a model prompt has
no cheap way to see whether that text is trying to redirect the model. Teams ship the
feature, someone finds the hole, and the fix is usually a single regex that satisfies a
checkbox without measuring anything.

## Who it is for

- A developer adding an LLM feature who needs a decision on a request before the model
  call, with a reason they can log and defend.
- A security reviewer who needs to know what the layer does and does not catch, with
  numbers from a run they can repeat.

## What it must do

| ID | Requirement | Status |
| --- | --- | --- |
| FR1 | Score a piece of text for prompt injection and return block / review / allow with per-signal evidence | PASS |
| FR2 | Enforce that decision on the path a real request takes, not only in a UI | PASS (`/api/pipeline/run`, `downstream.invoked`) |
| FR3 | Log every blocked and held attempt with payload, signal, score, versions and timestamp, visible in a console | PASS |
| FR4 | Publish measured detection and false-positive rates from an actual run over real published payloads | PASS (benchmark, 429 rows) |
| FR5 | Never store a credential that appears in a payload | PASS (redaction, verified by grep) |
| FR6 | Require an API key for every analysis route, with scopes | PASS |
| FR7 | Limit request rate per IP and per key, and cap request size | PASS |
| FR8 | Reject non-JSON bodies and malformed JSON without a 500 | PASS |
| FR9 | Refuse to decide when the classifier is unavailable, unless explicitly configured open | PASS |
| FR10 | State the known misses and known false positives in the product, not only in a doc | PASS |
| FR11 | Version the rule set and the model, and return both with every decision | PASS |
| FR12 | Record allowed, blocked and errored requests separately | PASS |
| FR13 | Bound the audit log and let an operator delete evidence, with the policy published | PASS (`EVENTS_MAX_ROWS`, `EVENTS_RETENTION_DAYS`, admin delete/purge, `GET /api/admin/retention`) |
| FR14 | Let a caller choose a detection policy per request, and pin one per application so a caller cannot loosen its own guard | PASS (three policies, `AGENTGUARD_APP_POLICIES`, `policy_source` on every decision) |
| FR15 | Publish the rule set so a decision can be read against the rule that judged it | PASS (`GET /api/rules`, 39 rules with patterns, tied to `rules_version`) |
| FR16 | Let a caller search, filter and export the audit log without the export revealing more than the log holds | PASS (`q`/`category`/`source`/date/score filters, CSV and JSON export from stored rows) |
| FR17 | Give a developer an installable way to enforce the decision, not only an HTTP endpoint | PASS (Python SDK and ASGI middleware, fail-closed by default) |
| FR18 | Let a caller test a policy before shipping it | PASS (`POST /api/policies/test` dry run; `POST /api/policies/compare`) |
| FR19 | Measure detection on payloads nobody hand-picked, and state the scope of that number | PASS (`ml/adversarial.py`, 384 generated attacks, ceilings pinned) |
| FR20 | Keep the documentation and the code from drifting apart | PASS (`tests/test_documented_controls.py` fails the build on drift) |

## What it must not do

- Claim it prevents prompt injection. It reduces a specific class of it, measurably.
- Fail open by default.
- Store secrets, or store more payload than the evidence needs.
- Present a green dashboard as a substitute for a measured rate.

## Non-functional

- Decision latency p95 under 100 ms on the deployed free instance. Measured 87.6 ms.
- Cold start under 60 s on the free tier; the classifier loads in under 2 s once warm.
- No paid tier and no purchase. Data deletion is an operator API operation, not a purchase.
- Every number in the README and console comes from a run of `scripts/run_benchmark.py`.

## Out of scope for this version, and why

| Out of scope | Reason |
| --- | --- |
| Multi-tenancy | Single tenant by construction; `SECURITY_REVIEW.md` states what would need scoping first |
| Streaming inspection | Whole-body inspection only; a token stream would need a different decision model |
| Multi-turn conversation state | Each text is judged alone, and an attack split across turns is a stated limitation |
| A paid SLA | No paid tier is configured, so none is promised |
| A human-labelled red-team corpus | The generated adversarial set is the substitute, with its scope stated beside its number |
| Model-based semantic detection | Would need its own evaluation before it could be presented as a signal |
| Custom detection rules as a feature | Rule authoring without a re-evaluation path would let accuracy drift silently |
