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

## What it must not do

- Claim it prevents prompt injection. It reduces a specific class of it, measurably.
- Fail open by default.
- Store secrets, or store more payload than the evidence needs.
- Present a green dashboard as a substitute for a measured rate.

## Non-functional

- Decision latency p95 under 100 ms on the deployed free instance. Measured 87.6 ms.
- Cold start under 60 s on the free tier; the classifier loads in under 2 s once warm.
- No paid tier, no purchase, no data deletion.
- Every number in the README and console comes from a run of `scripts/run_benchmark.py`.

## Out of scope for this version

Multi-tenancy, streaming inspection, multi-turn conversation state, a paid SLA, a
human-labelled red-team corpus, model-based (semantic) detection.
