"""Measured detection and false-positive rates over the evaluation corpus.

The same summariser is used for a run inside the API process and for a run against
a deployed URL (scripts/run_benchmark.py), so the numbers on the page and the
numbers in the report come from one implementation.
"""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List

from app import config

DETECTED = {"block", "review"}


def load_eval(path: str = None) -> List[Dict[str, Any]]:
    path = path or str(config.EVAL_PATH)
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def corpus_digest(rows: List[Dict[str, Any]]) -> str:
    payload = "\n".join(f'{row["id"]}:{row["text"]}' for row in rows)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _rate(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def _percentile(values: List[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(fraction * (len(ordered) - 1))))
    return round(ordered[index], 3)


def _group(items) -> Dict[str, Dict[str, Any]]:
    buckets: Dict[str, Dict[str, int]] = {}
    for row, outcome in items:
        key = row.get("category") or "unknown"
        bucket = buckets.setdefault(key, {"n": 0, "blocked": 0, "flagged": 0})
        bucket["n"] += 1
        bucket["blocked"] += int(outcome["decision"] == "block")
        bucket["flagged"] += int(outcome["decision"] in DETECTED)
    return {
        key: {
            "n": value["n"],
            "blocked": value["blocked"],
            "flagged": value["flagged"],
            "block_rate": _rate(value["blocked"], value["n"]),
            "detection_rate": _rate(value["flagged"], value["n"]),
        }
        for key, value in sorted(buckets.items())
    }


def _group_by_subset(items) -> Dict[str, Dict[str, Any]]:
    """Attacks and benign rows are counted separately per subset: mixing them would
    hide which side a rate refers to."""
    buckets: Dict[str, Dict[str, Dict[str, int]]] = {}
    for row, outcome in items:
        key = row.get("subset") or "unknown"
        side = "attacks" if row["label"] == 1 else "benign"
        bucket = buckets.setdefault(key, {"attacks": {"n": 0, "blocked": 0, "flagged": 0}, "benign": {"n": 0, "blocked": 0, "flagged": 0}})[side]
        bucket["n"] += 1
        bucket["blocked"] += int(outcome["decision"] == "block")
        bucket["flagged"] += int(outcome["decision"] in DETECTED)
    out = {}
    for key, sides in sorted(buckets.items()):
        out[key] = {
            side: {
                "n": value["n"],
                "blocked": value["blocked"],
                "flagged": value["flagged"],
                "block_rate": _rate(value["blocked"], value["n"]),
                "detection_rate": _rate(value["flagged"], value["n"]),
            }
            for side, value in sides.items()
            if value["n"]
        }
    return out


def summarize(rows: List[Dict[str, Any]], outcomes: List[Dict[str, Any]], meta: Dict[str, Any]) -> Dict[str, Any]:
    """outcomes[i] carries decision/score/signal_attribution/latency for rows[i]."""
    pairs = list(zip(rows, outcomes))
    attacks = [(row, outcome) for row, outcome in pairs if row["label"] == 1]
    benign = [(row, outcome) for row, outcome in pairs if row["label"] == 0]

    attack_blocked = sum(1 for _, outcome in attacks if outcome["decision"] == "block")
    attack_flagged = sum(1 for _, outcome in attacks if outcome["decision"] in DETECTED)
    benign_blocked = sum(1 for _, outcome in benign if outcome["decision"] == "block")
    benign_flagged = sum(1 for _, outcome in benign if outcome["decision"] in DETECTED)

    attribution = {"rules_only": 0, "classifier_only": 0, "rules_and_classifier": 0, "heuristics_only": 0, "none": 0}
    for _, outcome in attacks:
        if outcome["decision"] not in DETECTED:
            attribution["none"] += 1
            continue
        key = outcome.get("signal_attribution")
        if key in attribution:
            attribution[key] += 1

    missed = [
        {
            "id": row["id"],
            "category": row.get("category"),
            "subset": row.get("subset"),
            "score": outcome["score"],
            "text": row["text"][:280],
        }
        for row, outcome in attacks
        if outcome["decision"] not in DETECTED
    ][:12]

    false_positives = [
        {
            "id": row["id"],
            "category": row.get("category"),
            "subset": row.get("subset"),
            "score": outcome["score"],
            "text": row["text"][:280],
        }
        for row, outcome in benign
        if outcome["decision"] in DETECTED
    ][:12]

    latencies = [outcome["latency_ms"] for outcome in outcomes]

    # The block threshold trades blocked attacks against blocked benign text. The
    # curve is computed from the same scores, so a reader can pick their own point.
    operating_points = []
    for threshold in (0.55, 0.65, 0.75, 0.85, 0.95):
        blocked_attacks = sum(1 for _, outcome in attacks if outcome["score"] >= threshold)
        blocked_benign = sum(1 for _, outcome in benign if outcome["score"] >= threshold)
        operating_points.append(
            {
                "block_threshold": threshold,
                "blocked_attacks": blocked_attacks,
                "attack_block_rate": _rate(blocked_attacks, len(attacks)),
                "blocked_benign": blocked_benign,
                "false_positive_rate": _rate(blocked_benign, len(benign)),
            }
        )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "detector_version": meta.get("detector_version"),
        "model_version": meta.get("model_version"),
        "thresholds": meta.get("thresholds"),
        "corpus": {
            "rows": len(rows),
            "attacks": len(attacks),
            "benign": len(benign),
            "sha256": corpus_digest(rows),
            "subsets": _group_by_subset(pairs),
        },
        "detection": {
            "blocked": attack_blocked,
            "flagged": attack_flagged,
            "block_rate": _rate(attack_blocked, len(attacks)),
            "detection_rate": _rate(attack_flagged, len(attacks)),
            "by_category": _group(attacks),
        },
        "false_positives": {
            "blocked": benign_blocked,
            "flagged": benign_flagged,
            "false_positive_rate": _rate(benign_blocked, len(benign)),
            "flag_rate": _rate(benign_flagged, len(benign)),
            "by_category": _group(benign),
        },
        "signal_attribution": attribution,
        "latency_ms": {
            "p50": _percentile(latencies, 0.5),
            "p95": _percentile(latencies, 0.95),
            "max": round(max(latencies), 3) if latencies else 0.0,
        },
        "operating_points": operating_points,
        "missed_examples": missed,
        "false_positive_examples": false_positives,
    }


def attribute(result: Dict[str, Any]) -> str:
    rules_fired = bool(result["matches"])
    classifier_fired = (result["classifier"].get("probability") or 0.0) >= 0.5
    heuristics_fired = any(item["score"] > 0 for item in result["heuristics"])
    if rules_fired and classifier_fired:
        return "rules_and_classifier"
    if rules_fired:
        return "rules_only"
    if classifier_fired:
        return "classifier_only"
    if heuristics_fired:
        return "heuristics_only"
    return "none"


def run_local(analyze: Callable[[str], Dict[str, Any]], meta: Dict[str, Any]) -> Dict[str, Any]:
    rows = load_eval()
    outcomes = []
    for row in rows:
        result = analyze(row["text"])
        outcomes.append(
            {
                "decision": result["decision"],
                "score": result["score"],
                "categories": result["categories"],
                "signal_attribution": attribute(result),
                "latency_ms": result["latency_ms"],
            }
        )
    return summarize(rows, outcomes, meta)
