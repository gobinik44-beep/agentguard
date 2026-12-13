"""Shannon entropy and secret pattern matching utilities."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

_ENV_PLACEHOLDER_RE = re.compile(
    r"^\s*(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[A-Za-z0-9_.-]+>|YOUR_[A-Z0-9_]+|REPLACE_ME|CHANGEME|TODO|EXAMPLE|DUMMY|TEST[_-]|xxx+)\s*$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class SecretPattern:
    provider: str
    regex: re.Pattern[str]


KNOWN_SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    SecretPattern("Anthropic API key", re.compile(r"\bsk-ant-(?:api03-)?[A-Za-z0-9_-]{20,}\b")),
    SecretPattern("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    SecretPattern("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    SecretPattern("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    SecretPattern("Stripe live secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    SecretPattern("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    SecretPattern("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    SecretPattern("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{24,}\b")),
    SecretPattern(
        "Private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
)

SECRET_KEY_HINT_RE = re.compile(
    r"(?:api[_-]?key|secret|token|password|passwd|pwd|auth(?:orization)?|bearer|private[_-]?key|access[_-]?key)",
    re.IGNORECASE,
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def is_placeholder_value(value: str) -> bool:
    """Return True if a credential value looks like an env indirection or placeholder."""
    stripped = value.strip().strip('"').strip("'")
    if not stripped:
        return True
    if stripped.startswith(("env:", "op://", "vault:", "${", "$env:")):
        return True
    if "${{" in stripped and "}}" in stripped:
        return True
    if _ENV_PLACEHOLDER_RE.match(stripped):
        return True
    lower = stripped.lower()
    return any(
        marker in lower
        for marker in ("your-api-key", "your_api_key", "replace-me", "placeholder", "example", "changeme")
    )


def redact_secret(value: str) -> str:
    """Mask sensitive token interiors before displaying in findings or SARIF."""
    clean = value.strip()
    if len(clean) <= 8:
        return "****"
    return f"{clean[:4]}...{clean[-4:]}"


def match_known_secret(text: str) -> tuple[str, int, str] | None:
    """Search text for known provider credentials. Returns (provider, col_1based, matched)."""
    for pattern in KNOWN_SECRET_PATTERNS:
        m = pattern.regex.search(text)
        if m:
            matched = m.group(0)
            if not is_placeholder_value(matched):
                return (pattern.provider, m.start() + 1, matched)
    return None
