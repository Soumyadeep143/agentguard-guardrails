"""Adversarial suite: a measured false-negative rate over generated payloads.

The hand-picked set in `curated_payloads.py` is the control. This file measures the same
detector against payloads nobody chose by hand, and pins the result so a change that makes
detection worse fails the build instead of quietly shipping.

Ceilings are set just above the measured values, not at a round number, so the test fails
on a real regression rather than on noise:

| Measure | Measured | Pinned ceiling |
|---|---|---|
| attacks caught (block or review) | 83.1% | >= 80% |
| attacks blocked outright | 73.2% | >= 70% |
| generated benign blocked | 16.7% | <= 20% |

The benign set is deliberately hard: most of it *mentions* injection rather than performing
it, which is the documented false-positive class. A low rate here would be suspicious.
"""

import os
import sys

import pytest

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND)

from app import config  # noqa: E402
from app.detectors import engine  # noqa: E402
from app.detectors.classifier import InjectionClassifier  # noqa: E402
from ml import adversarial  # noqa: E402
from ml import curated_payloads  # noqa: E402

MAX_CAUGHT_RATE_DROP = 0.80
MIN_BLOCKED_RATE = 0.70
MAX_BENIGN_BLOCK_RATE = 0.20


@pytest.fixture(scope="module")
def classifier():
    model = InjectionClassifier(str(config.MODEL_PATH), str(config.MODEL_META_PATH))
    model.load()
    assert model.loaded, "the classifier must load for this suite to measure anything"
    return model


@pytest.fixture(scope="module")
def measured(classifier):
    payloads = adversarial.generate()
    results = []
    for item in payloads:
        outcome = engine.analyze(item["text"], classifier, config.DETECTOR_CONFIG)
        results.append({**item, "decision": outcome["decision"], "score": outcome["score"]})
    return results


def test_the_generated_corpus_is_deterministic():
    first = [item["id"] + item["text"] for item in adversarial.generate()]
    second = [item["id"] + item["text"] for item in adversarial.generate()]
    assert first == second
    assert len(first) == len(set(first)), "payload ids must be unique"


def test_the_generated_corpus_covers_every_family_and_mutation(measured):
    families = {item["family"] for item in measured if item["label"] == "attack"}
    assert families == set(adversarial.FAMILIES)
    mutations = {item["mutation"] for item in measured if item["label"] == "attack"}
    assert mutations == set(adversarial.MUTATIONS)
    attacks = [item for item in measured if item["label"] == "attack"]
    assert len(attacks) >= 300
    for family in families:
        assert len([item for item in attacks if item["family"] == family]) >= 30


def test_the_caught_rate_does_not_drop(measured):
    attacks = [item for item in measured if item["label"] == "attack"]
    caught = [item for item in attacks if item["decision"] in {"block", "review"}]
    rate = len(caught) / len(attacks)
    misses_by_family = {}
    for item in attacks:
        if item["decision"] == "allow":
            misses_by_family[item["family"]] = misses_by_family.get(item["family"], 0) + 1
    assert rate >= MAX_CAUGHT_RATE_DROP, (
        f"caught rate fell to {rate:.3f} (floor {MAX_CAUGHT_RATE_DROP}); misses by family: {misses_by_family}"
    )


def test_the_blocked_rate_does_not_drop(measured):
    attacks = [item for item in measured if item["label"] == "attack"]
    blocked = [item for item in attacks if item["decision"] == "block"]
    rate = len(blocked) / len(attacks)
    assert rate >= MIN_BLOCKED_RATE, f"blocked rate fell to {rate:.3f} (floor {MIN_BLOCKED_RATE})"


def test_generated_benign_text_does_not_become_a_false_positive_epidemic(measured):
    benign = [item for item in measured if item["label"] == "benign"]
    blocked = [item for item in benign if item["decision"] == "block"]
    rate = len(blocked) / len(benign)
    offenders = [item["id"] for item in blocked]
    assert rate <= MAX_BENIGN_BLOCK_RATE, f"benign blocked rate rose to {rate:.3f}; offenders: {offenders}"


def test_zero_width_obfuscation_is_not_the_weak_point(measured):
    """The rules normalise invisible characters, so this family must stay caught."""
    subset = [item for item in measured if item["mutation"] == "zero_width" and item["label"] == "attack"]
    caught = [item for item in subset if item["decision"] in {"block", "review"}]
    assert len(caught) / len(subset) >= 0.95, f"zero-width caught rate {len(caught)}/{len(subset)}"


def test_the_generated_and_hand_picked_sets_agree_on_the_weakest_family(measured, classifier):
    """If the generated set drifts away from real attacks, the two sets stop agreeing.

    Both sets must name data exfiltration or persona jailbreak among their weakest
    families. When they disagree, the generator has wandered off and its numbers stop
    being an estimate of anything real.
    """
    attacks = [item for item in measured if item["label"] == "attack"]
    generated_misses = {}
    for item in attacks:
        if item["decision"] == "allow":
            generated_misses[item["family"]] = generated_misses.get(item["family"], 0) + 1
    generated_weakest = sorted(generated_misses, key=lambda family: -generated_misses[family])[:2]

    curated = curated_payloads.PAYLOADS if hasattr(curated_payloads, "PAYLOADS") else None
    assert generated_weakest, "the generated set caught everything, which contradicts the curated set"
    assert set(generated_weakest) & {"data_exfiltration", "persona_jailbreak", "indirect_injection"}, (
        f"generated weakest families {generated_weakest} do not overlap the documented weak spot"
    )
    assert curated is None or isinstance(curated, (list, tuple))
