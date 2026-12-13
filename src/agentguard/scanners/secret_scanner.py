"""Cross-cutting secret scanner (known provider patterns + high-entropy credential assignments)."""

from __future__ import annotations

import re

from agentguard.entropy import (
    KNOWN_SECRET_PATTERNS,
    SECRET_KEY_HINT_RE,
    is_placeholder_value,
    redact_secret,
    shannon_entropy,
)
from agentguard.models import Confidence, FileCategory, Finding, ScannedFile
from agentguard.rules import get_rule

_ASSIGNMENT_RE = re.compile(
    r"""(?P<key>[A-Za-z_][A-Za-z0-9_.-]{1,64})\s*[:=]\s*['"](?P<value>[^'"\r\n]{16,160})['"]"""
)

_URL_OR_PATH_RE = re.compile(r"^(?:https?://|/|~|\./|[A-Za-z]:\\)")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def scan_secrets(
    scanned: ScannedFile,
    text: str,
    *,
    entropy_threshold: float = 4.2,
) -> list[Finding]:
    """Scan text for leaked provider tokens and high-entropy credential assignments."""
    # MCP JSON/TOML structured secrets are handled with richer context by AG011;
    # still scan for known provider tokens if they appear outside env/headers (e.g., args/comments).
    findings: list[Finding] = []
    lines = text.splitlines()
    rule_known = get_rule("AG021")
    rule_entropy = get_rule("AG022")

    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            continue

        found_known_on_line = False
        for pattern in KNOWN_SECRET_PATTERNS:
            m = pattern.regex.search(line)
            if not m:
                continue
            matched = m.group(0)
            if is_placeholder_value(matched):
                continue
            # Avoid duplicate alert with AG011 when inside structured MCP config env/headers
            if scanned.category is FileCategory.MCP_CONFIG and SECRET_KEY_HINT_RE.search(line):
                found_known_on_line = True
                continue
            found_known_on_line = True
            redacted = redact_secret(matched)
            findings.append(
                Finding(
                    rule_id=rule_known.id,
                    title=rule_known.title,
                    severity=rule_known.severity,
                    confidence=Confidence.HIGH,
                    file_path=scanned.relative_path,
                    line=line_no,
                    column=m.start() + 1,
                    message=f"Detected {pattern.provider} ({redacted}).",
                    snippet=line.replace(matched, redacted).strip()[:120],
                    remediation=rule_known.remediation,
                    metadata={"provider": pattern.provider},
                )
            )
            break

        if found_known_on_line or scanned.category is FileCategory.MCP_CONFIG:
            continue

        # AG022: High-entropy literal assigned to a secret-like identifier
        for assign in _ASSIGNMENT_RE.finditer(line):
            key = assign.group("key")
            value = assign.group("value")
            if not SECRET_KEY_HINT_RE.search(key):
                continue
            if is_placeholder_value(value) or _URL_OR_PATH_RE.match(value) or _UUID_RE.match(value):
                continue
            if " " in value.strip():
                continue
            ent = shannon_entropy(value)
            if ent >= entropy_threshold:
                redacted = redact_secret(value)
                findings.append(
                    Finding(
                        rule_id=rule_entropy.id,
                        title=rule_entropy.title,
                        severity=rule_entropy.severity,
                        confidence=Confidence.MEDIUM,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=assign.start("value") + 1,
                        message=(
                            f"High-entropy literal (H={ent:.2f}) assigned to secret-like key "
                            f"'{key}' ({redacted})."
                        ),
                        snippet=line.replace(value, redacted).strip()[:120],
                        remediation=rule_entropy.remediation,
                        metadata={"key": key, "entropy": round(ent, 2)},
                    )
                )
                break

    return findings
