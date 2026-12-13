"""Scanner for GitHub Actions workflows (PR automation, Codex/AI CI pipelines)."""

from __future__ import annotations

import re

from agentguard.models import Confidence, FileCategory, Finding, ScannedFile
from agentguard.rules import get_rule

_PR_TARGET_RE = re.compile(r"^\s*(?:-\s*)?pull_request_target\b|on\s*:\s*\[[^\]]*\bpull_request_target\b")

_UNTRUSTED_HEAD_REF_RE = re.compile(
    r"ref\s*:\s*['\"]?\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}['\"]?",
    re.IGNORECASE,
)

_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*("
    r"github\.event\.(?:issue|pull_request|discussion)\.(?:title|body)"
    r"|github\.event\.(?:comment|review|review_comment)\.body"
    r"|github\.event\.head_commit\.message"
    r"|github\.event\.commits\[[^\]]+\]\.message"
    r"|github\.event\.pull_request\.head\.(?:ref|label)"
    r"|github\.head_ref"
    r")\s*\}\}",
    re.IGNORECASE,
)

_WRITE_ALL_RE = re.compile(r"^\s*permissions\s*:\s*write-all\b", re.IGNORECASE)

_USES_ACTION_RE = re.compile(
    r"^\s*(?:-\s*)?uses\s*:\s*['\"]?(?P<action>[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@(?P<ref>[^\s'\"#]+)['\"]?"
)

_MUTABLE_REFS: frozenset[str] = frozenset({"main", "master", "dev", "develop", "latest", "head", "trunk"})
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)


def _iter_run_block_lines(lines: list[str]) -> list[tuple[int, str]]:
    """Extract (1-based line_no, text) pairs that belong to YAML `run:` script steps."""
    result: list[tuple[int, str]] = []
    in_block = False
    block_indent = 0

    for idx, line in enumerate(lines, start=1):
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)

        if in_block:
            if stripped == "" or stripped.startswith("#"):
                continue
            if indent > block_indent:
                result.append((idx, line))
                continue
            in_block = False

        run_match = re.match(r"^(?:-\s*)?run\s*:\s*(.*)$", stripped)
        if run_match:
            remainder = run_match.group(1).strip()
            if remainder.startswith(("|", ">")):
                in_block = True
                block_indent = indent
            elif remainder:
                result.append((idx, line))

    return result


def scan_workflow(scanned: ScannedFile, text: str) -> list[Finding]:
    """Audit GitHub Actions workflow YAML files for critical CI/CD & PR-bot vulnerabilities."""
    if scanned.category is not FileCategory.GITHUB_WORKFLOW:
        return []

    findings: list[Finding] = []
    lines = text.splitlines()

    rule_prt = get_rule("AG017")
    rule_inj = get_rule("AG018")
    rule_perm = get_rule("AG019")
    rule_pin = get_rule("AG020")

    has_pull_request_target = any(_PR_TARGET_RE.search(line) for line in lines)

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # AG017: pull_request_target + untrusted PR head checkout
        if has_pull_request_target:
            ref_match = _UNTRUSTED_HEAD_REF_RE.search(line)
            if ref_match:
                findings.append(
                    Finding(
                        rule_id=rule_prt.id,
                        title=rule_prt.title,
                        severity=rule_prt.severity,
                        confidence=Confidence.HIGH,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=ref_match.start() + 1,
                        message=(
                            "Workflow triggered by `pull_request_target` checks out untrusted "
                            "PR head code, exposing repository secrets to fork authors."
                        ),
                        snippet=stripped[:120],
                        remediation=rule_prt.remediation,
                    )
                )

        # AG019: permissions: write-all
        perm_match = _WRITE_ALL_RE.search(line)
        if perm_match:
            findings.append(
                Finding(
                    rule_id=rule_perm.id,
                    title=rule_perm.title,
                    severity=rule_perm.severity,
                    confidence=Confidence.HIGH,
                    file_path=scanned.relative_path,
                    line=line_no,
                    column=1,
                    message="Workflow grants unrestricted `permissions: write-all` to GITHUB_TOKEN.",
                    snippet=stripped[:120],
                    remediation=rule_perm.remediation,
                )
            )

        # AG020: Unpinned third-party GitHub Action referencing mutable branch
        uses_match = _USES_ACTION_RE.match(line)
        if uses_match:
            action = uses_match.group("action")
            ref = uses_match.group("ref")
            if ref.lower() in _MUTABLE_REFS and not _SHA40_RE.match(ref):
                findings.append(
                    Finding(
                        rule_id=rule_pin.id,
                        title=rule_pin.title,
                        severity=rule_pin.severity,
                        confidence=Confidence.HIGH,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=uses_match.start("ref") + 1,
                        message=(
                            f"Third-party action '{action}@{ref}' is pinned to mutable branch '{ref}' "
                            "instead of an immutable commit SHA or release tag."
                        ),
                        snippet=stripped[:120],
                        remediation=rule_pin.remediation,
                        metadata={"action": action, "ref": ref},
                    )
                )

    # AG018: Untrusted GitHub event expression interpolated inside run: blocks
    for line_no, line in _iter_run_block_lines(lines):
        for expr_match in _UNTRUSTED_EXPR_RE.finditer(line):
            expr = expr_match.group(1)
            findings.append(
                Finding(
                    rule_id=rule_inj.id,
                    title=rule_inj.title,
                    severity=rule_inj.severity,
                    confidence=Confidence.HIGH,
                    file_path=scanned.relative_path,
                    line=line_no,
                    column=expr_match.start() + 1,
                    message=(
                        f"Untrusted event field '${{{{ {expr} }}}}' is interpolated directly inside a "
                        "shell `run:` block, allowing command injection."
                    ),
                    snippet=line.strip()[:120],
                    remediation=rule_inj.remediation,
                    metadata={"expression": expr},
                )
            )

    return findings
