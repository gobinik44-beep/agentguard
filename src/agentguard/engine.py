"""Scan orchestration engine: discovery -> scanners -> suppression -> filtering."""

from __future__ import annotations

import time

from agentguard.config import is_line_suppressed, parse_inline_suppressions
from agentguard.discovery import discover_files
from agentguard.models import FileCategory, Finding, ScanConfig, ScannedFile, ScanResult
from agentguard.scanners import (
    scan_instructions,
    scan_mcp_config,
    scan_secrets,
    scan_unicode,
    scan_workflow,
)


def read_text(path) -> str:
    """Read a file as UTF-8, replacing undecodable bytes (never crash on binary-ish input)."""
    raw = path.read_bytes()
    if b"\x00" in raw[:4096]:
        raise ValueError("binary file")
    return raw.decode("utf-8", errors="replace")


def scan_text(scanned: ScannedFile, text: str, config: ScanConfig) -> tuple[list[Finding], int]:
    """Run all applicable scanners on in-memory text. Returns (findings, suppressed_count)."""
    raw: list[Finding] = []
    raw.extend(scan_unicode(scanned, text))
    raw.extend(scan_secrets(scanned, text, entropy_threshold=config.entropy_threshold))
    if scanned.category in (FileCategory.AGENT_INSTRUCTION, FileCategory.GENERIC):
        raw.extend(scan_instructions(scanned, text))
    if scanned.category is FileCategory.MCP_CONFIG:
        raw.extend(scan_mcp_config(scanned, text, entropy_threshold=config.entropy_threshold))
    if scanned.category is FileCategory.GITHUB_WORKFLOW:
        raw.extend(scan_workflow(scanned, text))

    suppressions = parse_inline_suppressions(text)
    kept: list[Finding] = []
    suppressed = 0
    seen: set[tuple[str, str, int]] = set()
    for finding in raw:
        key = (finding.rule_id, finding.file_path, finding.line)
        if key in seen:
            continue
        seen.add(key)
        if finding.rule_id in config.ignore_rules or is_line_suppressed(
            suppressions, finding.line, finding.rule_id
        ):
            suppressed += 1
            continue
        if finding.severity.rank < config.min_severity.rank:
            continue
        kept.append(finding)
    return kept, suppressed


def run_scan(config: ScanConfig) -> ScanResult:
    """Execute a full repository scan."""
    started = time.perf_counter()
    errors: list[str] = []
    try:
        files = discover_files(config)
    except RuntimeError as exc:
        return ScanResult(root=str(config.root), files_scanned=0, findings=[], errors=[str(exc)])

    findings: list[Finding] = []
    suppressed_total = 0
    scanned_count = 0
    for scanned in files:
        try:
            text = read_text(scanned.path)
        except (OSError, ValueError) as exc:
            errors.append(f"{scanned.relative_path}: {exc}")
            continue
        scanned_count += 1
        file_findings, suppressed = scan_text(scanned, text, config)
        findings.extend(file_findings)
        suppressed_total += suppressed

    findings.sort(key=lambda f: f.sort_key())
    return ScanResult(
        root=str(config.root),
        files_scanned=scanned_count,
        findings=findings,
        suppressed_count=suppressed_total,
        errors=errors,
        duration_ms=round((time.perf_counter() - started) * 1000, 2),
    )
