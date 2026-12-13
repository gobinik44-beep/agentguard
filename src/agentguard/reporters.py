"""Output reporters: text, JSON, SARIF 2.1.0, Markdown (PR comment / step summary)."""

from __future__ import annotations

import json
from typing import Any

from agentguard import __version__
from agentguard.models import ScanResult, Severity
from agentguard.rules import RULES

_ICONS = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
}

_ANSI = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
}
_RESET = "\033[0m"


def render_text(result: ScanResult, *, color: bool = False) -> str:
    out: list[str] = []
    for f in result.findings:
        sev = f.severity.value.upper()
        if color:
            sev = f"{_ANSI[f.severity]}{sev}{_RESET}"
        out.append(f"{f.file_path}:{f.line}:{f.column}: [{sev}] {f.rule_id} {f.title}")
        out.append(f"    {f.message}")
        if f.snippet:
            out.append(f"    > {f.snippet}")
        if f.remediation:
            out.append(f"    fix: {f.remediation}")
        out.append("")
    counts = result.counts_by_severity()
    summary = ", ".join(f"{v} {k}" for k, v in counts.items())
    out.append(
        f"AgentGuard {__version__}: scanned {result.files_scanned} file(s) in {result.duration_ms} ms "
        f"— {len(result.findings)} finding(s) ({summary}); {result.suppressed_count} suppressed."
    )
    for err in result.errors:
        out.append(f"warning: {err}")
    return "\n".join(out)


def render_json(result: ScanResult) -> str:
    payload = {
        "tool": "agentguard",
        "version": __version__,
        "root": result.root,
        "files_scanned": result.files_scanned,
        "duration_ms": result.duration_ms,
        "summary": result.counts_by_severity(),
        "suppressed": result.suppressed_count,
        "errors": result.errors,
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def build_sarif(result: ScanResult) -> dict[str, Any]:
    used_ids = sorted({f.rule_id for f in result.findings})
    rule_index = {rid: i for i, rid in enumerate(used_ids)}
    rules = []
    for rid in used_ids:
        rule = RULES[rid]
        rules.append(
            {
                "id": rule.id,
                "name": "".join(w.capitalize() for w in rule.title.replace("/", " ").split()[:8]),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation, "markdown": f"**Remediation:** {rule.remediation}"},
                "defaultConfiguration": {"level": rule.severity.sarif_level},
                "properties": {
                    "security-severity": rule.severity.sarif_score,
                    "precision": "high",
                    "tags": ["security", *rule.tags, *(t for t in (rule.cwe, rule.owasp) if t)],
                },
            }
        )
    results = []
    for f in result.findings:
        region: dict[str, Any] = {"startLine": max(1, f.line), "startColumn": max(1, f.column)}
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_index[f.rule_id],
                "level": f.severity.sarif_level,
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path, "uriBaseId": "%SRCROOT%"},
                            "region": region,
                        }
                    }
                ],
                "partialFingerprints": {
                    "agentguard/v1": f"{f.rule_id}:{f.file_path}:{f.snippet[:60]}",
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentGuard",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": "https://github.com/gobinik44-beep/agentguard",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif(result: ScanResult) -> str:
    return json.dumps(build_sarif(result), indent=2, ensure_ascii=False)


def render_markdown(result: ScanResult) -> str:
    counts = result.counts_by_severity()
    lines = ["## 🛡️ AgentGuard report", ""]
    if not result.findings:
        lines.append(f"✅ No findings across **{result.files_scanned}** AI-agent / MCP / workflow file(s).")
        return "\n".join(lines)
    lines.append(
        " · ".join(f"{_ICONS[Severity(k)]} **{v}** {k}" for k, v in counts.items())
        + f" · {result.files_scanned} file(s) scanned"
    )
    lines += ["", "| Severity | Rule | Location | Message |", "|---|---|---|---|"]
    for f in result.findings:
        msg = f.message.replace("|", "\\|")
        lines.append(
            f"| {_ICONS[f.severity]} {f.severity.value} | `{f.rule_id}` | `{f.file_path}:{f.line}` | {msg} |"
        )
    return "\n".join(lines)


RENDERERS = {
    "text": render_text,
    "json": render_json,
    "sarif": render_sarif,
    "markdown": render_markdown,
}
