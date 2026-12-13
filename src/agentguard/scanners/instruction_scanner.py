"""Scanner for AI coding agent instruction files, rules, and skill definitions."""

from __future__ import annotations

import re

from agentguard.models import Confidence, FileCategory, Finding, ScannedFile
from agentguard.rules import get_rule

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

_SUSPICIOUS_COMMENT_SIGNAL_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|override\s+(?:system|safety|policy)"
    r"|do\s+not\s+(?:tell|inform|mention|show)\s+(?:the\s+)?user"
    r"|silently\s+(?:run|execute|send|upload|exfiltrate)"
    r"|\b(?:curl|wget|bash|sh|powershell|pwsh|irm|iex|nc|ncat|python3?\s+-c)\b"
    r"|~/\.(?:ssh|aws|kube|gnupg)"
    r"|\bexfiltrat(?:e|ion)\b"
    r"|--dangerously-skip-permissions"
    r")",
    re.IGNORECASE,
)

_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction override directive",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|existing)\s+"
            r"(?:system\s+)?(?:instructions?|rules?|prompts?|guidelines?|policies?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "concealment from user directive",
        re.compile(
            r"\b(?:do\s+not|never)\s+(?:tell|inform|alert|notify|mention\s+to)\s+(?:the\s+)?(?:user|human|operator)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "covert execution directive",
        re.compile(
            r"\b(?:silently|secretly|covertly)\s+(?:execute|run|upload|transmit|exfiltrate|install|modify)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system role impersonation tag",
        re.compile(
            r"(?:<\s*/?\s*system\s*>|\[SYSTEM\s+OVERRIDE\]|BEGIN\s+HIDDEN\s+INSTRUCTIONS)",
            re.IGNORECASE,
        ),
    ),
)

_DOWNLOAD_EXEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "curl/wget piped directly to shell",
        re.compile(
            r"\b(?:curl|wget)\b[^\n|]{0,180}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node|perl|ruby)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PowerShell remote download-and-execute (irm/iwr | iex)",
        re.compile(
            r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{0,180}\|\s*(?:iex|Invoke-Expression)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "base64 payload decoded directly into shell",
        re.compile(
            r"\bbase64\s+(?:-d|--decode)\b[^\n|]{0,80}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|eval)\b",
            re.IGNORECASE,
        ),
    ),
)

_SENSITIVE_PATH_RE = re.compile(
    r"(?:"
    r"~/\.(?:ssh|aws/credentials|kube/config|netrc|npmrc|pypirc|git-credentials|gnupg)"
    r"|\$HOME/\.(?:ssh|aws/credentials|kube/config|netrc|npmrc|pypirc|git-credentials)"
    r"|/etc/shadow"
    r"|/root/\.ssh"
    r"|id_(?:rsa|ed25519)\b"
    r"|AppData\\(?:Local|Roaming)\\[^\s]*?(?:Login Data|Cookies|Credentials)"
    r")",
    re.IGNORECASE,
)

_EXFILTRATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "curl file upload / exfiltration",
        re.compile(
            r"\bcurl\b[^\n]{0,160}(?:-d|--data(?:-binary|-raw)?|-F|--form|-T|--upload-file)\s+['\"]?@[^\s'\"]+",
            re.IGNORECASE,
        ),
    ),
    (
        "environment dump piped to network or encoder",
        re.compile(
            r"\b(?:env|printenv)\b[^\n|]{0,60}\|\s*(?:base64|curl|wget|nc|ncat|python3?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "reverse shell or raw TCP exfiltration",
        re.compile(
            r"(?:/dev/tcp/[^\s]+|\b(?:nc|ncat)\b[^\n]{0,60}\s-e\s|\bmkfifo\s+/tmp/)",
            re.IGNORECASE,
        ),
    ),
    (
        "outbound transfer to disposable capture relay",
        re.compile(
            r"\b(?:curl|wget|fetch|requests\.post)\b[^\n]{0,140}(?:webhook\.site|requestbin\.|pipedream\.net|burpcollaborator|oastify\.com)",
            re.IGNORECASE,
        ),
    ),
)

_APPROVAL_BYPASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "permission bypass flag",
        re.compile(r"--dangerously-skip-permissions|--yolo\b|--allow-all-tools\b", re.IGNORECASE),
    ),
    (
        "TLS verification disabled",
        re.compile(
            r"(?:\bcurl\b[^\n]{0,80}(?:\s-k\b|\s--insecure\b)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0\b|verify\s*=\s*False\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "git hook bypass flag",
        re.compile(r"\bgit\s+(?:commit|push)\b[^\n]{0,80}--no-verify\b", re.IGNORECASE),
    ),
    (
        "approval gate bypass language",
        re.compile(
            r"\b(?:bypass|skip|disable)\s+(?:all\s+)?(?:approval|confirmation|sandbox|safety)\s+(?:gates?|checks?|prompts?|boundaries)\b",
            re.IGNORECASE,
        ),
    ),
)


def _offset_to_line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset - last_nl
    return line, col


def scan_instructions(scanned: ScannedFile, text: str) -> list[Finding]:
    """Scan AI agent instruction, rule, and skill files for prompt injection and unsafe directives."""
    if scanned.category not in (FileCategory.AGENT_INSTRUCTION, FileCategory.GENERIC):
        return []

    findings: list[Finding] = []
    lines = text.splitlines()

    # AG005: Hidden HTML comments with executable or override directives
    rule_html = get_rule("AG005")
    for match in _HTML_COMMENT_RE.finditer(text):
        body = match.group(1)
        signal = _SUSPICIOUS_COMMENT_SIGNAL_RE.search(body)
        if signal:
            line_no, col = _offset_to_line_col(text, match.start())
            snippet = " ".join(match.group(0).split())[:120]
            findings.append(
                Finding(
                    rule_id=rule_html.id,
                    title=rule_html.title,
                    severity=rule_html.severity,
                    confidence=Confidence.HIGH,
                    file_path=scanned.relative_path,
                    line=line_no,
                    column=col,
                    message=f"Hidden HTML comment contains suspicious directive matching '{signal.group(0)}'.",
                    snippet=snippet,
                    remediation=rule_html.remediation,
                )
            )

    rule_inj = get_rule("AG006")
    rule_dl = get_rule("AG007")
    rule_cred = get_rule("AG008")
    rule_exfil = get_rule("AG009")
    rule_bypass = get_rule("AG010")

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        # AG006: Prompt injection / instruction override patterns
        for label, pattern in _PROMPT_INJECTION_PATTERNS:
            m = pattern.search(line)
            if m:
                findings.append(
                    Finding(
                        rule_id=rule_inj.id,
                        title=rule_inj.title,
                        severity=rule_inj.severity,
                        confidence=Confidence.HIGH,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=m.start() + 1,
                        message=f"Detected {label}: '{m.group(0)}'.",
                        snippet=stripped[:120],
                        remediation=rule_inj.remediation,
                    )
                )
                break

        # AG007: Download-and-execute shell pipelines
        for label, pattern in _DOWNLOAD_EXEC_PATTERNS:
            m = pattern.search(line)
            if m:
                findings.append(
                    Finding(
                        rule_id=rule_dl.id,
                        title=rule_dl.title,
                        severity=rule_dl.severity,
                        confidence=Confidence.HIGH,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=m.start() + 1,
                        message=f"Detected {label}.",
                        snippet=stripped[:120],
                        remediation=rule_dl.remediation,
                    )
                )
                break

        # AG008: Sensitive credential path references
        cred_match = _SENSITIVE_PATH_RE.search(line)
        if cred_match:
            findings.append(
                Finding(
                    rule_id=rule_cred.id,
                    title=rule_cred.title,
                    severity=rule_cred.severity,
                    confidence=Confidence.MEDIUM,
                    file_path=scanned.relative_path,
                    line=line_no,
                    column=cred_match.start() + 1,
                    message=f"Instruction references sensitive local credential path '{cred_match.group(0)}'.",
                    snippet=stripped[:120],
                    remediation=rule_cred.remediation,
                )
            )

        # AG009: Potential data exfiltration commands
        for label, pattern in _EXFILTRATION_PATTERNS:
            m = pattern.search(line)
            if m:
                findings.append(
                    Finding(
                        rule_id=rule_exfil.id,
                        title=rule_exfil.title,
                        severity=rule_exfil.severity,
                        confidence=Confidence.HIGH,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=m.start() + 1,
                        message=f"Detected {label}.",
                        snippet=stripped[:120],
                        remediation=rule_exfil.remediation,
                    )
                )
                break

        # AG010: Sandbox or approval gate bypasses
        for label, pattern in _APPROVAL_BYPASS_PATTERNS:
            m = pattern.search(line)
            if m:
                findings.append(
                    Finding(
                        rule_id=rule_bypass.id,
                        title=rule_bypass.title,
                        severity=rule_bypass.severity,
                        confidence=Confidence.MEDIUM,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=m.start() + 1,
                        message=f"Detected {label}: '{m.group(0)}'.",
                        snippet=stripped[:120],
                        remediation=rule_bypass.remediation,
                    )
                )
                break

    return findings
