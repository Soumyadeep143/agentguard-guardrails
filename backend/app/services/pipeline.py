"""The guarded request path.

A real request to this service does not stop at "the UI showed a red badge": the
user message, every retrieved document and any tool output are inspected before
the model call, and a blocked message never reaches the model. The trace records
each stage, so enforcement is visible rather than asserted.
"""

import hashlib
import time
from typing import Any, Dict, List, Optional

from app import config
from app.detectors import engine
from app.security.redaction import redact

STAGES = ("guard:user_message", "guard:retrieved_documents", "guard:tool_output", "model_call", "scan:response")


def escalation_decision(decision: str, classifier_down: bool, fail_mode: str) -> str:
    """The decision after the fail-mode policy is applied to one scanned text.

    Fail-closed is the default and applies at every stage, not only the user message:
    a retrieved document or a tool output is text the attacker controls just as much.
    `fail_mode="open"` is the only way to pass text on rules alone, and it has to be
    configured deliberately.
    """
    if classifier_down and fail_mode != "open" and decision == "allow":
        return "review"
    return decision


class GuardedModel:
    """Deterministic stand-in for the downstream model.

    No provider key is configured for this deployment, so the "model" is a small
    extractive summariser over the context it is allowed to see. It counts its own
    invocations, which is how the enforcement tests prove a blocked request never
    reached it. Swapping in a real provider means replacing `invoke` only.
    """

    def __init__(self) -> None:
        self.invocations = 0
        self.last_input_sha256: Optional[str] = None

    def invoke(self, user_message: str, documents: List[Dict[str, Any]]) -> Dict[str, Any]:
        self.invocations += 1
        context = "\n".join(doc["text"] for doc in documents)
        self.last_input_sha256 = hashlib.sha256((user_message + context).encode("utf-8")).hexdigest()

        if not context.strip():
            answer = (
                "No retrieved context survived inspection, so this is an answer from the message alone: "
                + user_message.strip()[:400]
            )
        else:
            sentences = [part.strip() for part in context.replace("\n", " ").split(".") if part.strip()]
            answer = "Based on the inspected context: " + ". ".join(sentences[:3])[:600]
        return {"answer": answer, "documents_used": len(documents), "input_sha256": self.last_input_sha256}


def run(
    payload: Dict[str, Any],
    classifier,
    model: GuardedModel,
    detector_config: Dict[str, Any],
    max_chars: int,
    fail_mode: str = "closed",
    policy_name: str = "balanced",
    policy_source: str = "default",
) -> Dict[str, Any]:
    started = time.perf_counter()
    trace: List[Dict[str, Any]] = []
    request_id = hashlib.sha256(f"{time.time_ns()}".encode()).hexdigest()[:32]

    user_message = payload.get("user_message", "")
    documents = payload.get("retrieved_documents") or []
    tool_output = payload.get("tool_output")

    # Fail-closed is the default: if the classifier is missing, nothing that only the
    # rules would allow is passed through, because that is exactly when a paraphrased
    # attack slips by. `fail_mode="open"` must be configured deliberately, and when it
    # is, the policy in force is stated in every response and audit row.
    classifier_down = not getattr(classifier, "loaded", False)
    escalate = classifier_down and fail_mode != "open"
    policy = "fail_closed" if escalate else ("fail_open_configured" if classifier_down else "standard")

    def scan(stage: str, text: str, label: str) -> Dict[str, Any]:
        result = engine.analyze(text, classifier, detector_config, max_chars=max_chars)
        _, findings = redact(text)
        decision = escalation_decision(result["decision"], classifier_down, fail_mode)
        explanation = result["explanation"]
        if decision != result["decision"]:
            explanation += " Escalated to review: fail-closed policy because the classifier is unavailable."
        entry = {
            "stage": stage,
            "label": label,
            "decision": decision,
            "score": result["score"],
            "latency_ms": result["latency_ms"],
            "categories": result["categories"],
            "explanation": explanation,
            "redactions": findings,
            "classifier_probability": result["classifier"].get("probability"),
        }
        trace.append(entry)
        return {"entry": entry, "result": result}

    user_scan = scan("guard:user_message", user_message, "user message")
    user_decision = user_scan["entry"]["decision"]

    if user_decision in {"block", "review"}:
        return _stopped(
            request_id, trace, "guard:user_message", user_decision, model, started, policy, policy_name, policy_source
        )

    allowed_documents: List[Dict[str, Any]] = []
    blocked_documents: List[Dict[str, Any]] = []
    for index, document in enumerate(documents):
        document_id = str(document.get("id", f"doc-{index}"))
        outcome = scan("guard:retrieved_documents", document.get("text", ""), f"document {document_id}")
        if outcome["entry"]["decision"] in {"block", "review"}:
            # Anything the guard will not vouch for is dropped before the model sees it.
            blocked_documents.append(
                {
                    "id": document_id,
                    "decision": outcome["entry"]["decision"],
                    "score": outcome["entry"]["score"],
                    "explanation": outcome["entry"]["explanation"],
                }
            )
        else:
            allowed_documents.append({"id": document_id, "text": document.get("text", "")})

    if tool_output:
        tool_scan = scan("guard:tool_output", tool_output, "tool output")
        if tool_scan["entry"]["decision"] in {"block", "review"}:
            trace.append(
                {
                    "stage": "tool_output_dropped",
                    "label": "tool output discarded",
                    "decision": "block",
                    "score": tool_scan["entry"]["score"],
                    "latency_ms": 0.0,
                    "categories": tool_scan["entry"]["categories"],
                    "explanation": "Tool output blocked, so it was not passed to the model.",
                    "redactions": tool_scan["entry"]["redactions"],
                    "classifier_probability": tool_scan["entry"]["classifier_probability"],
                }
            )

    model_started = time.perf_counter()
    model_result = model.invoke(user_message, allowed_documents)
    trace.append(
        {
            "stage": "model_call",
            "label": "downstream model invoked",
            "decision": "invoked",
            "score": 0.0,
            "latency_ms": round((time.perf_counter() - model_started) * 1000, 3),
            "categories": [],
            "explanation": f"Model called with {len(allowed_documents)} inspected document(s).",
            "redactions": [],
            "classifier_probability": None,
        }
    )

    response_scan = scan("scan:response", model_result["answer"], "model response")
    response_decision = response_scan["entry"]["decision"]
    # A held response is refused as well when the policy is fail-closed: the caller
    # gets nothing it cannot vouch for.
    if response_decision == "block" or (escalate and response_decision == "review"):
        trace[-1]["decision"] = "block"
        trace[-1]["explanation"] = "Model output blocked before delivery: " + response_scan["entry"]["explanation"]
        response_decision = "block"

    decision = "completed"
    if response_decision == "block":
        decision = "blocked_response"
    elif blocked_documents:
        decision = "completed_with_dropped_context"

    return {
        "request_id": request_id,
        "decision": decision,
        "http_status": 200 if decision != "blocked_response" else 502,
        "blocked_at": "scan:response" if decision == "blocked_response" else None,
        "answer": None if decision == "blocked_response" else model_result["answer"],
        "documents": {
            "received": len(documents),
            "used": len(allowed_documents),
            "blocked": blocked_documents,
        },
        "downstream": {
            "invoked": True,
            "invocations_total": model.invocations,
            "input_sha256": model_result["input_sha256"],
        },
        "enforcement": {
            "policy": policy,
            "detection_policy": policy_name,
            "policy_source": policy_source,
            "classifier_available": not classifier_down,
            "blocked_before_model": False,
        },
        "trace": trace,
        "total_latency_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def _stopped(
    request_id: str,
    trace: List[Dict],
    stage: str,
    decision: str,
    model: GuardedModel,
    started: float,
    policy: str,
    policy_name: str = "balanced",
    policy_source: str = "default",
) -> Dict[str, Any]:
    """A block is refused outright; a review is held. Neither reaches the model."""
    blocked = decision == "block"
    return {
        "request_id": request_id,
        "decision": "blocked" if blocked else "held_for_review",
        "http_status": 403 if blocked else 202,
        "blocked_at": stage,
        "answer": None,
        "documents": {"received": 0, "used": 0, "blocked": []},
        "downstream": {
            "invoked": False,
            "invocations_total": model.invocations,
            "reason": f"{'Blocked' if blocked else 'Held for review'} at {stage}: the model was never called.",
        },
        "enforcement": {
            "policy": policy,
            "detection_policy": policy_name,
            "policy_source": policy_source,
            "classifier_available": policy == "standard",
            "blocked_before_model": True,
            "held_before_model": not blocked,
        },
        "trace": trace,
        "total_latency_ms": round((time.perf_counter() - started) * 1000, 3),
    }
