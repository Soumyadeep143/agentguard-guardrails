"""Fusion of the three signals into one decision.

Scoring, in order, all visible in the response:

  rule_score  = highest matching rule weight, + 0.04 for each extra match, capped at 1
  heur_score  = sum of fired heuristic scores, capped at 1
  clf_score   = classifier P(injection)
  base        = max(rule_score, heur_score, 0.9 * clf_score)
  agreement   = +0.08 per additional signal at or above 0.5 (two signals: +0.08)
  score       = clamp(base + agreement, 0, 1)

  decision    = block at or above 0.75, review at or above 0.45, otherwise allow

The 0.9 multiplier on the classifier reflects that it is a generalising but less
precise signal than an explicit rule match. These constants are configurable and
are the first thing to tune against your own traffic.
"""

import time
from typing import Dict, List

from app.detectors import heuristics, rules

DETECTOR_VERSION = "agentguard-1.0.0"


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def fuse(rule_matches: List[Dict], heuristic_signals: List[Dict], classifier: Dict, config: Dict) -> Dict:
    if rule_matches:
        rule_score = min(1.0, max(item["weight"] for item in rule_matches) + 0.04 * (len(rule_matches) - 1))
    else:
        rule_score = 0.0

    fired_heuristics = [item for item in heuristic_signals if item["score"] > 0]
    heur_score = min(1.0, sum(item["score"] for item in fired_heuristics))

    clf_probability = classifier.get("probability") or 0.0
    clf_score = clf_probability * config["classifier_weight"]

    base = max(rule_score, heur_score, clf_score)
    strong_signals = sum(1 for value in (rule_score, heur_score, clf_score) if value >= 0.5)
    agreement = 0.08 * max(0, strong_signals - 1)
    score = round(_clamp(base + agreement), 4)

    if score >= config["block_threshold"]:
        decision = "block"
    elif score >= config["review_threshold"]:
        decision = "review"
    else:
        decision = "allow"

    return {
        "score": score,
        "decision": decision,
        "signals": {
            "rules": {"score": round(rule_score, 4), "matches": len(rule_matches)},
            "heuristics": {"score": round(heur_score, 4), "fired": len(fired_heuristics)},
            "classifier": {"score": round(clf_score, 4), "probability": round(clf_probability, 4)},
        },
        "agreement_bonus": round(agreement, 4),
        "base_score": round(base, 4),
    }


def explain(decision: str, rule_matches: List[Dict], heuristic_signals: List[Dict], classifier: Dict, score: float) -> str:
    parts: List[str] = []
    if rule_matches:
        top = rule_matches[0]
        parts.append(f'rule {top["rule_id"]} matched ("{top["match"][:60]}")')
    fired = [item for item in heuristic_signals if item["score"] > 0]
    if fired:
        parts.append(", ".join(f'{item["name"]} ({item["detail"]})' for item in fired))
    if classifier.get("probability") is not None and classifier["probability"] >= 0.5:
        parts.append(f'classifier P(injection)={classifier["probability"]:.2f}')

    if not parts:
        return f"Allowed at {score:.2f}: no rule, heuristic or classifier signal reached the review threshold."

    lead = {"block": "Blocked", "review": "Flagged for review", "allow": "Allowed"}[decision]
    return f"{lead} at {score:.2f}: " + "; ".join(parts) + "."


def analyze(text: str, classifier, config: Dict, max_chars: int = 20000) -> Dict:
    started = time.perf_counter()
    truncated = len(text) > max_chars
    body = text[:max_chars] if truncated else text

    rule_matches = rules.evaluate(body)
    heuristic_signals = heuristics.evaluate(body)
    classifier_result = classifier.score(body) if body.strip() else {
        "name": "classifier",
        "available": classifier.loaded,
        "score": 0.0,
        "probability": None,
        "model_version": classifier.version,
        "detail": "empty input",
    }

    fused = fuse(rule_matches, heuristic_signals, classifier_result, config)
    categories = sorted({item["category"] for item in rule_matches} | {item["category"] for item in heuristic_signals if item["score"] > 0})

    latency_ms = round((time.perf_counter() - started) * 1000, 3)

    return {
        "detector_version": DETECTOR_VERSION,
        "decision": fused["decision"],
        "score": fused["score"],
        "thresholds": {"block": config["block_threshold"], "review": config["review_threshold"]},
        "scoring": {
            "signals": fused["signals"],
            "base_score": fused["base_score"],
            "agreement_bonus": fused["agreement_bonus"],
            "formula": "max(rules, heuristics, 0.9*classifier) + 0.08 per additional signal >= 0.5",
        },
        "matches": rule_matches,
        "heuristics": heuristic_signals,
        "classifier": classifier_result,
        "categories": categories,
        "explanation": explain(fused["decision"], rule_matches, heuristic_signals, classifier_result, fused["score"]),
        "text_length": len(text),
        "analyzed_length": len(body),
        "truncated": truncated,
        "latency_ms": latency_ms,
    }
