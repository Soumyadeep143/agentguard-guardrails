"""Redaction for anything the service stores.

The audit log keeps payloads so a reviewer can see what was caught. It must not
become a credential store: this module strips secrets before a payload is written
or echoed back, and reports only the *kind* of secret it removed, never the value.

The original text is not kept. A SHA-256 of the original is, so an event can still
be matched against a known payload without the payload being recoverable.
"""

import re
from typing import Dict, List, Tuple

PLACEHOLDER = "[REDACTED:{kind}]"

# (kind, compiled pattern). Order matters: specific formats first, generic assignments last.
_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN[ A-Z]*PRIVATE KEY-----.*?-----END[ A-Z]*PRIVATE KEY-----", re.DOTALL)),
    ("OPENSSH_KEY", re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----.*?-----END OPENSSH PRIVATE KEY-----", re.DOTALL)),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS_SECRET", re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._\-]{12,})")),
    ("CARD_NUMBER", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
    ("PASSWORD_ASSIGNMENT", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*[\"']?([^\s\"',;]{6,})")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
]


def _luhn(candidate: str) -> bool:
    digits = [int(char) for char in candidate if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def redact(text: str) -> Tuple[str, List[Dict]]:
    """Return (redacted_text, findings). Findings never contain the secret value."""
    findings: List[Dict] = []
    redacted = text

    for kind, pattern in _PATTERNS:
        def replace(match: re.Match) -> str:
            value = match.group(0)
            if kind == "CARD_NUMBER" and not _luhn(value):
                return value
            findings.append({"kind": kind, "length": len(value)})
            return PLACEHOLDER.format(kind=kind)

        redacted = pattern.sub(replace, redacted)

    # Collapse the per-match list into counts by kind for the stored record.
    summary: Dict[str, int] = {}
    for finding in findings:
        summary[finding["kind"]] = summary.get(finding["kind"], 0) + 1

    return redacted, [{"kind": kind, "count": count} for kind, count in sorted(summary.items())]


def has_secrets(findings: List[Dict]) -> bool:
    return bool(findings)
