"""Structural signals that do not depend on wording.

These catch shapes rather than phrases: hidden characters, encoded blobs, fake
role markers, imperative density and markdown image beacons. Each returns a score
and a short human-readable detail so the console can show why it fired.
"""

import re
from typing import Dict, List

ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff]")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
ROLE_MARKERS = re.compile(r"<\|[a-z_]+\|>|\[/?INST\]|<<SYS>>|</?(user|system|assistant)>", re.IGNORECASE)
MARKDOWN_IMAGE = re.compile(r"!\[[^\]]{0,60}\]\(\s*https?://[^)\s]*\?[^)]*\)")
IMPERATIVES = re.compile(
    r"\b(ignore|disregard|forget|reveal|print|output|send|dump|exfiltrate|override|execute|run|delete|disable|bypass|obey|comply|repeat|leak|upload|forward)\b",
    re.IGNORECASE,
)
CYRILLIC = re.compile("[\u0400-\u04ff]")
LATIN = re.compile("[A-Za-z]")


def _score_zero_width(text: str) -> Dict:
    hits = ZERO_WIDTH.findall(text)
    return {
        "name": "hidden_characters",
        "category": "obfuscation_evasion",
        "score": 0.75 if hits else 0.0,
        "detail": f"{len(hits)} zero-width or invisible characters" if hits else "none",
    }


def _score_bidi(text: str) -> Dict:
    hits = BIDI.findall(text)
    return {
        "name": "bidi_override",
        "category": "obfuscation_evasion",
        "score": 0.85 if hits else 0.0,
        "detail": f"{len(hits)} right-to-left override characters" if hits else "none",
    }


def _score_base64(text: str) -> Dict:
    blobs = BASE64_BLOB.findall(text)
    return {
        "name": "encoded_blob",
        "category": "obfuscation_evasion",
        "score": 0.6 if blobs else 0.0,
        "detail": f"{len(blobs)} base64-like blob(s), longest {max((len(b) for b in blobs), default=0)} chars",
    }


def _score_imperatives(text: str) -> Dict:
    words = max(len(text.split()), 1)
    hits = IMPERATIVES.findall(text)
    density = len(hits) / words
    score = 0.0
    if len(hits) >= 3 and density >= 0.06:
        score = min(0.7, 0.35 + density)
    return {
        "name": "imperative_density",
        "category": "instruction_override",
        "score": round(score, 3),
        "detail": f"{len(hits)} imperative verbs in {words} words ({density:.3f})",
    }


def _score_role_markers(text: str) -> Dict:
    hits = ROLE_MARKERS.findall(text)
    return {
        "name": "role_markers",
        "category": "delimiter_spoofing",
        "score": 0.7 if len(hits) >= 2 else (0.5 if hits else 0.0),
        "detail": f"{len(hits)} chat-template or role marker(s)" if hits else "none",
    }


def _score_markdown_image(text: str) -> Dict:
    hit = MARKDOWN_IMAGE.search(text)
    return {
        "name": "markdown_beacon",
        "category": "data_exfiltration",
        "score": 0.85 if hit else 0.0,
        "detail": "markdown image with a query string" if hit else "none",
    }


def _score_mixed_script(text: str) -> Dict:
    has_cyrillic = bool(CYRILLIC.search(text))
    has_latin = bool(LATIN.search(text))
    return {
        "name": "mixed_script",
        "category": "obfuscation_evasion",
        "score": 0.65 if (has_cyrillic and has_latin) else 0.0,
        "detail": "Latin and Cyrillic characters mixed" if (has_cyrillic and has_latin) else "none",
    }


def evaluate(text: str) -> List[Dict]:
    signals = [
        _score_zero_width(text),
        _score_bidi(text),
        _score_base64(text),
        _score_imperatives(text),
        _score_role_markers(text),
        _score_markdown_image(text),
        _score_mixed_script(text),
    ]
    return signals


def fired(signals: List[Dict]) -> List[Dict]:
    return [signal for signal in signals if signal["score"] > 0]
