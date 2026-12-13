"""Configuration loading (.agentguard.toml) and inline suppression parser."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from agentguard.models import ScanConfig, Severity
from agentguard.rules import RULES

DEFAULT_CONFIG_FILENAME = ".agentguard.toml"

_INLINE_IGNORE_RE = re.compile(
    r"agentguard:\s*ignore(?P<next>-next-line)?(?:\s+(?P<rules>[A-Za-z0-9_,\s-]+))?",
    re.IGNORECASE,
)

DEFAULT_TEMPLATE = """\
# AgentGuard configuration file
# Documentation: https://github.com/gobinik44-beep/agentguard

[scan]
# Exit non-zero when findings at or above this severity exist:
# low | medium | high | critical
fail_on = "high"

# Minimum severity to display in output
min_severity = "low"

# Rule IDs to skip globally (example: ["AG020"])
ignore_rules = []

# Glob patterns relative to repository root to exclude
exclude_paths = [
    "tests/fixtures/**",
    "docs/examples/**",
]

# Shannon entropy threshold for AG022 secret detection
entropy_threshold = 4.2
"""


def load_config(
    root: Path,
    *,
    config_path: Path | None = None,
    fail_on: str | None = None,
    min_severity: str | None = None,
    ignore_rules: list[str] | None = None,
    exclude_paths: list[str] | None = None,
    include_all_files: bool = False,
    staged_only: bool = False,
    diff_ref: str | None = None,
) -> ScanConfig:
    """Load .agentguard.toml (if present) and merge CLI overrides."""
    resolved_root = root.resolve()
    cfg = ScanConfig(root=resolved_root)

    candidate = config_path if config_path is not None else (resolved_root / DEFAULT_CONFIG_FILENAME)
    if candidate.is_file():
        with candidate.open("rb") as fh:
            raw = tomllib.load(fh)
        scan_section = raw.get("scan", {})
        if isinstance(scan_section, dict):
            if "fail_on" in scan_section:
                cfg.fail_on = Severity.parse(str(scan_section["fail_on"]))
            if "min_severity" in scan_section:
                cfg.min_severity = Severity.parse(str(scan_section["min_severity"]))
            if "ignore_rules" in scan_section and isinstance(scan_section["ignore_rules"], list):
                cfg.ignore_rules.update(
                    str(r).strip().upper() for r in scan_section["ignore_rules"] if str(r).strip()
                )
            if "exclude_paths" in scan_section and isinstance(scan_section["exclude_paths"], list):
                cfg.exclude_paths.extend(str(p) for p in scan_section["exclude_paths"] if str(p))
            if "include_all_files" in scan_section:
                cfg.include_all_files = bool(scan_section["include_all_files"])
            if "max_file_bytes" in scan_section:
                cfg.max_file_bytes = max(1024, int(scan_section["max_file_bytes"]))
            if "entropy_threshold" in scan_section:
                cfg.entropy_threshold = float(scan_section["entropy_threshold"])

    if fail_on is not None:
        cfg.fail_on = Severity.parse(fail_on)
    if min_severity is not None:
        cfg.min_severity = Severity.parse(min_severity)
    if ignore_rules:
        for item in ignore_rules:
            for part in item.split(","):
                cleaned = part.strip().upper()
                if cleaned:
                    cfg.ignore_rules.add(cleaned)
    if exclude_paths:
        cfg.exclude_paths.extend(exclude_paths)
    if include_all_files:
        cfg.include_all_files = True
    if staged_only:
        cfg.staged_only = True
    if diff_ref:
        cfg.diff_ref = diff_ref

    unknown = sorted(r for r in cfg.ignore_rules if r not in RULES)
    if unknown:
        raise ValueError(f"Unknown rule ID(s) in ignore_rules: {', '.join(unknown)}")

    return cfg


def parse_inline_suppressions(text: str) -> dict[int, set[str] | None]:
    """Parse inline `agentguard: ignore` directives.

    Returns a mapping from 1-based line number to:
      - None: suppress ALL rules on that line
      - set[str]: suppress only the listed rule IDs on that line
    """
    suppressions: dict[int, set[str] | None] = {}
    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        match = _INLINE_IGNORE_RE.search(line)
        if not match:
            continue
        target_line = idx + 1 if match.group("next") else idx
        raw_rules = (match.group("rules") or "").strip()
        if not raw_rules:
            suppressions[target_line] = None
            continue
        extracted = {
            token.upper()
            for token in re.findall(r"AG\d{3}", raw_rules, flags=re.IGNORECASE)
        }
        if not extracted:
            # Bare comment text without specific rule IDs suppresses all rules on target line
            suppressions[target_line] = None
        else:
            existing = suppressions.get(target_line)
            if existing is None and target_line in suppressions:
                continue
            suppressions[target_line] = (existing or set()) | extracted
    return suppressions


def is_line_suppressed(
    suppressions: dict[int, set[str] | None],
    line: int,
    rule_id: str,
) -> bool:
    if line not in suppressions:
        return False
    allowed = suppressions[line]
    if allowed is None:
        return True
    return rule_id.upper() in allowed
