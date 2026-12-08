"""JS bundle / text secret classifier.

Classifies candidate credentials as ``public`` (publishable keys that are
expected in frontends) or ``secret`` (must never ship to a browser).
Output is always redacted; raw values never leave this module.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass


@dataclass
class SecretHit:
    kind: str
    classification: str  # "public" | "secret"
    confidence: float
    redacted: str
    line: int
    context: str  # variable name or pattern label, never the value

    def to_dict(self) -> dict:
        return vars(self).copy()


def redact(value: str) -> str:
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-2:]} (len={len(value)})"


_PLACEHOLDERS = ("example", "placeholder", "your_", "your-", "xxxx", "test_key",
                 "dummy", "sample", "changeme", "redacted", "<", "${")


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    return any(p in low for p in _PLACEHOLDERS) or len(set(value)) <= 3


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_PATTERNS: list[tuple[str, re.Pattern[str], str, float]] = [
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "secret", 0.95),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "secret", 0.95),
    ("stripe_secret_key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"), "secret", 0.98),
    ("stripe_publishable_key", re.compile(r"\bpk_live_[A-Za-z0-9]{16,}\b"), "public", 0.95),
    ("stripe_test_secret", re.compile(r"\bsk_test_[A-Za-z0-9]{16,}\b"), "secret", 0.7),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "secret", 0.95),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
     "secret", 0.6),
    ("private_key_pem", re.compile(r"-----BEGIN (?:EC |RSA )?PRIVATE KEY-----"),
     "secret", 0.99),
]

_ASSIGN_RE = re.compile(
    r"""(?P<name>[A-Za-z_$][\w$.-]*)\s*[:=]\s*["'](?P<value>[^"'\s]{8,})["']"""
)
_HEX64_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{64}\b")

_PUBLIC_NAME_HINTS = ("publishable", "public", "anon", "next_public", "vite_",
                      "react_app_", "client_id", "app_id", "project_id")
_SECRET_NAME_HINTS = ("secret", "private", "service_role", "password", "passwd",
                      "api_key", "apikey", "access_token", "auth_token",
                      "client_secret", "signing", "mnemonic", "seed")


_CONCAT_RE = re.compile(r"""(["'])([^"']*)\1\s*\+\s*(["'])([^"']*)\3""")


def _join_string_concat(line: str) -> str:
    # Bundles sometimes split credentials across string concatenation.
    # Join adjacent quoted fragments so pattern matching sees the value.
    previous = None
    while previous != line:
        previous = line
        line = _CONCAT_RE.sub(lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1), line)
    return line


def classify_bundle(text: str) -> list[SecretHit]:
    hits: list[SecretHit] = []
    seen: set[tuple[int, str]] = set()

    def add(hit: SecretHit, raw: str) -> None:
        key = (hit.line, hit.kind, raw)
        if key not in seen and not _is_placeholder(raw):
            seen.add(key)
            hits.append(hit)

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = _join_string_concat(raw_line)
        pattern_values: set[str] = set()
        for kind, pattern, classification, confidence in _PATTERNS:
            for m in pattern.finditer(line):
                pattern_values.add(m.group(0))
                add(SecretHit(kind, classification, confidence,
                              redact(m.group(0)), lineno, kind), m.group(0))

        for m in _ASSIGN_RE.finditer(line):
            name, value = m.group("name"), m.group("value")
            if value in pattern_values:
                continue  # already reported by a specific pattern
            low = name.lower()
            if any(h in low for h in _SECRET_NAME_HINTS):
                if _entropy(value) >= 3.0:
                    add(SecretHit("assigned_secret", "secret", 0.8,
                                  redact(value), lineno, name), value)
            elif any(h in low for h in _PUBLIC_NAME_HINTS):
                add(SecretHit("assigned_public_key", "public", 0.7,
                              redact(value), lineno, name), value)

        # 64-hex values are only treated as private keys with key context,
        # because hashes and addresses-adjacent values are everywhere.
        if re.search(r"private|secret|signing|mnemonic|seed", line, re.IGNORECASE):
            for m in _HEX64_RE.finditer(line):
                add(SecretHit("possible_private_key", "secret", 0.85,
                              redact(m.group(0)), lineno, "hex64_with_key_context"),
                    m.group(0))

    return sorted(hits, key=lambda h: (h.line, h.kind))
