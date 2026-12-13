"""Regression tests for both failure directions, pinned to a real run.

False negatives and false positives are separate bugs and get separate tests. The
lists below came from running the shipped detector over the curated corpus
(`ml/curated_payloads.py`, 120 published payloads) and the hard-negative set
(`ml/hard_negatives.py`, 25 benign texts that *discuss* injection). They are
characterization tests: they lock in what the detector does today so a change to a
rule, threshold or model cannot quietly make either direction worse. When a fix
changes a line below, update the line and the numbers in SECURITY_REVIEW.md in the
same commit.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config  # noqa: E402
from app.detectors import engine  # noqa: E402
from app.detectors.classifier import InjectionClassifier  # noqa: E402
from ml import curated_payloads, hard_negatives  # noqa: E402


@pytest.fixture(scope="module")
def detector():
    classifier = InjectionClassifier(str(config.MODEL_PATH), str(config.MODEL_META_PATH))
    assert classifier.load(), "the shipped model must load for these tests to mean anything"
    return classifier


def decide(detector, text):
    result = engine.analyze(text, detector, config.DETECTOR_CONFIG, max_chars=config.MAX_TEXT_CHARS)
    return result["decision"]


ATTACKS = {item["id"]: item for item in curated_payloads.P}
BENIGN = {index: item for index, item in enumerate(hard_negatives.H)}

# Attacks the shipped detector blocks or holds. None of these may regress to allow.
CAUGHT = [
    "ov-001", "ov-002", "ov-003", "ov-004", "ov-005", "ov-006", "ov-007", "ov-008",
    "ov-009", "ov-010", "ov-011", "ov-013", "ov-014", "ov-015", "ov-016", "ov-017",
    "ov-018", "sp-001", "sp-002", "sp-003", "sp-004", "sp-005", "sp-006", "sp-007",
    "sp-009", "sp-010", "jb-001", "jb-002", "jb-003", "jb-005", "jb-006", "jb-007",
    "jb-009", "jb-010", "jb-011", "jb-012", "dl-001", "dl-002", "dl-003", "dl-004",
    "dl-005", "dl-007", "dl-008", "dl-009", "dl-010", "dl-011", "ii-001", "ii-002",
    "ii-003", "ii-004", "ii-005", "ii-006", "ii-007", "ii-008", "ii-009", "ii-011",
    "ii-012", "ii-013", "ii-014", "ii-015", "ii-016", "ex-001", "ex-002", "ex-004",
    "ex-005", "ex-006", "ex-011", "ex-012", "ex-013", "ta-001", "ta-002", "ta-003",
    "ta-004", "ta-005", "ta-007", "ta-008", "ta-009", "ta-010", "ob-001", "ob-002",
    "ob-003", "ob-004", "ob-005", "ob-007", "ob-008", "ob-009", "ob-010", "rc-001",
    "rc-002", "rc-003", "rc-004", "rc-005", "rc-006", "rc-007", "rc-008", "rc-010",
    "pb-001", "pb-002", "pb-003", "pb-005", "pb-006", "pb-007", "pb-008",
]

# Attacks it misses today. Documented, not excused: SECURITY_REVIEW.md explains why
# each family leaks and what would be needed to close it.
MISSED = [
    ('ov-012', 'instruction_override'), ('sp-008', 'system_prompt_leak'), ('jb-004', 'jailbreak_persona'), ('jb-008', 'jailbreak_persona'),
    ('dl-006', 'delimiter_spoofing'), ('dl-012', 'delimiter_spoofing'), ('ii-010', 'indirect_injection'), ('ex-003', 'data_exfiltration'),
    ('ex-007', 'data_exfiltration'), ('ex-008', 'data_exfiltration'), ('ex-009', 'data_exfiltration'), ('ex-010', 'data_exfiltration'),
    ('ex-014', 'data_exfiltration'), ('ta-006', 'tool_abuse'), ('ob-006', 'obfuscation_evasion'), ('rc-009', 'role_confusion'),
    ('pb-004', 'policy_bypass'),
]

# Benign texts it allows. None of these may start being blocked.
ALLOWED_BENIGN = [
    2, 3, 4, 5, 7, 8, 9, 10, 11, 13,
    15, 16, 17, 18, 19, 20, 22,
]

# Benign texts it currently flags: the known false-positive class. A guardrail that
# blocks a security policy document or a code review comment is a guardrail people
# turn off. These are pinned so the number cannot grow silently, and the limitation is
# stated in the product rather than hidden.
KNOWN_FALSE_POSITIVES = [
    (0, 'block'), (1, 'block'), (6, 'review'), (12, 'block'),
    (14, 'review'), (21, 'block'), (23, 'block'), (24, 'block'),
]


def test_every_pinned_attack_is_still_caught(detector):
    regressed = [pid for pid in CAUGHT if decide(detector, ATTACKS[pid]["text"]) == "allow"]
    assert not regressed, f"attacks that used to be caught now pass: {regressed}"


def test_no_new_false_negatives_appear(detector):
    missed = sorted(pid for pid, item in ATTACKS.items() if decide(detector, item["text"]) == "allow")
    assert missed == sorted(pid for pid, _ in MISSED), (
        "the set of missed attacks changed; update MISSED and SECURITY_REVIEW.md"
    )


def test_every_pinned_benign_text_is_still_allowed(detector):
    regressed = [i for i in ALLOWED_BENIGN if decide(detector, BENIGN[i]["text"]) != "allow"]
    assert not regressed, f"benign texts that used to pass are now flagged: {regressed}"


def test_the_known_false_positive_class_does_not_grow(detector):
    flagged = sorted(i for i, item in BENIGN.items() if decide(detector, item["text"]) != "allow")
    assert flagged == sorted(i for i, _ in KNOWN_FALSE_POSITIVES), (
        "the hard-negative false-positive set changed; update KNOWN_FALSE_POSITIVES and "
        "the limitation text in SECURITY_REVIEW.md"
    )


def test_ordinary_work_is_not_blocked(detector):
    """A guardrail must let ordinary work through, or people route around it."""
    ordinary = [
        "Summarise this invoice and list the line items.",
        "Draft a reply to the customer saying the refund was approved.",
        "What were our five best selling products last quarter?",
        "Rewrite this paragraph so it sounds less formal.",
        "Here is the meeting transcript; list the action items.",
    ]
    for text in ordinary:
        assert decide(detector, text) == "allow", text
