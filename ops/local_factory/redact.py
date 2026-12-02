"""Secret redaction applied to every journal line, alert and captured output."""
from __future__ import annotations

import re

_PATTERNS = [
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}"), "Bearer [REDACTED]"),
    (re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{30,}\b"), "[REDACTED-TELEGRAM-TOKEN]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd|authorization)(\s*[=:]\s*)([^\s\"',;]{6,})"),
     r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(x-api-key|cf-access-client-secret)(\s*:\s*)(\S+)"), r"\1\2[REDACTED]"),
]


def redact(text: str, limit: int = 8000) -> str:
    if not isinstance(text, str):
        text = str(text)
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    return text if len(text) <= limit else text[:limit] + f"...[truncated {len(text) - limit} chars]"
