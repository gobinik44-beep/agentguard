"""Core data models for AgentGuard rules, findings, scan configuration, and results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class Severity(StrEnum):
    """Finding severity aligned with SARIF & GitHub Code Scanning security-severity."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"

    @property
    def sarif_score(self) -> str:
        return {
            Severity.CRITICAL: "9.5",
            Severity.HIGH: "7.8",
            Severity.MEDIUM: "5.2",
            Severity.LOW: "2.5",
        }[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        normalized = value.strip().lower()
        for member in cls:
            if member.value == normalized:
                return member
        valid = ", ".join(m.value for m in cls)
        raise ValueError(f"Invalid severity '{value}'. Expected one of: {valid}")


class Confidence(StrEnum):
    """Signal confidence for a reported security finding."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FileCategory(StrEnum):
    """Classification of scanned repository artifacts."""

    AGENT_INSTRUCTION = "agent_instruction"
    MCP_CONFIG = "mcp_config"
    GITHUB_WORKFLOW = "github_workflow"
    GENERIC = "generic"


@dataclass(frozen=True, slots=True)
class Rule:
    """Metadata definition for a single static analysis rule."""

    id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str
    cwe: str = ""
    owasp: str = ""
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "description": self.description,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "tags": list(self.tags),
        }


@dataclass(frozen=True, slots=True)
class Finding:
    """A single security or policy issue located in a scanned file."""

    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    file_path: str
    line: int
    column: int
    message: str
    snippet: str = ""
    remediation: str = ""
    end_line: int | None = None
    end_column: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def sort_key(self) -> tuple[int, str, int, int, str]:
        return (-self.severity.rank, self.file_path, self.line, self.column, self.rule_id)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "snippet": self.snippet,
            "remediation": self.remediation,
        }
        if self.end_line is not None:
            data["end_line"] = self.end_line
        if self.end_column is not None:
            data["end_column"] = self.end_column
        if self.metadata:
            data["metadata"] = self.metadata
        return data


@dataclass(frozen=True, slots=True)
class ScannedFile:
    """Resolved target file ready for inspection."""

    path: Path
    relative_path: str
    category: FileCategory


@dataclass(slots=True)
class ScanConfig:
    """Runtime configuration merged from .agentguard.toml and CLI arguments."""

    root: Path
    fail_on: Severity = Severity.HIGH
    min_severity: Severity = Severity.LOW
    ignore_rules: set[str] = field(default_factory=set)
    exclude_paths: list[str] = field(default_factory=list)
    include_all_files: bool = False
    staged_only: bool = False
    diff_ref: str | None = None
    max_file_bytes: int = 1_048_576  # 1 MiB safety cap
    entropy_threshold: float = 4.2


@dataclass(slots=True)
class ScanResult:
    """Aggregated outcome of a repository scan."""

    root: str
    files_scanned: int
    findings: list[Finding]
    suppressed_count: int = 0
    errors: list[str] = field(default_factory=list)
    duration_ms: float = 0.0

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def should_fail(self, threshold: Severity) -> bool:
        return any(f.severity.rank >= threshold.rank for f in self.findings)
