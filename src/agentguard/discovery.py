"""File discovery, artifact classification, and git-diff scoping."""

from __future__ import annotations

import fnmatch
import os
import subprocess
from pathlib import Path

from agentguard.models import FileCategory, ScanConfig, ScannedFile

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        ".tox",
        ".nox",
        ".next",
        ".nuxt",
        "target",
    }
)

AGENT_INSTRUCTION_NAMES: frozenset[str] = frozenset(
    {
        "agents.md",
        "agents.local.md",
        "claude.md",
        "claude.local.md",
        "gemini.md",
        "codex.md",
        "skill.md",
        "copilot-instructions.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".aider.conf.yml",
        ".roorules",
    }
)

MCP_CONFIG_NAMES: frozenset[str] = frozenset(
    {
        ".mcp.json",
        "mcp.json",
        "mcp_config.json",
        "mcp.config.json",
        "claude_desktop_config.json",
        "codex.toml",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".7z",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".wasm",
        ".pyc",
        ".pyo",
        ".mp4",
        ".mp3",
        ".wav",
        ".ttf",
        ".woff",
        ".woff2",
        ".sqlite",
        ".db",
    }
)


def classify_file(relative_posix: str) -> FileCategory | None:
    """Classify a relative POSIX path into an AgentGuard scan category.

    Returns None when the path is not an agent/MCP/workflow artifact.
    """
    lower = relative_posix.lower()
    name = lower.rsplit("/", 1)[-1]

    # GitHub Actions workflows
    if lower.startswith(".github/workflows/") and (lower.endswith(".yml") or lower.endswith(".yaml")):
        return FileCategory.GITHUB_WORKFLOW

    # MCP server & agent runtime configurations
    if name in MCP_CONFIG_NAMES:
        return FileCategory.MCP_CONFIG
    if lower in (".codex/config.toml", ".vscode/mcp.json", ".cursor/mcp.json", ".windsurf/mcp.json"):
        return FileCategory.MCP_CONFIG
    if "/mcp/" in f"/{lower}" and (lower.endswith(".json") or lower.endswith(".toml")):
        return FileCategory.MCP_CONFIG

    # Agent instructions, prompts, rules, and skills
    if name in AGENT_INSTRUCTION_NAMES:
        return FileCategory.AGENT_INSTRUCTION
    if lower.startswith(".cursor/rules/") and lower.endswith((".mdc", ".md")):
        return FileCategory.AGENT_INSTRUCTION
    if lower.startswith(".github/instructions/") and lower.endswith(".md"):
        return FileCategory.AGENT_INSTRUCTION
    if ("/skills/" in f"/{lower}" or "/.agents/" in f"/{lower}") and lower.endswith(
        (".md", ".mdc", ".txt")
    ):
        return FileCategory.AGENT_INSTRUCTION

    return None


def _matches_exclude(relative_posix: str, patterns: list[str]) -> bool:
    for raw_pattern in patterns:
        pattern = raw_pattern.replace("\\", "/").lstrip("./")
        if fnmatch.fnmatch(relative_posix, pattern):
            return True
        if pattern.endswith("/**"):
            prefix = pattern[:-3].rstrip("/")
            if relative_posix == prefix or relative_posix.startswith(f"{prefix}/"):
                return True
    return False


def _git_changed_files(root: Path, *, staged_only: bool, diff_ref: str | None) -> list[Path]:
    cmd = ["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMR"]
    if staged_only:
        cmd.append("--cached")
    elif diff_ref:
        cmd.append(diff_ref)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"git diff exited with {proc.returncode}"
        raise RuntimeError(f"Failed to resolve git diff files: {detail}")
    paths: list[Path] = []
    for line in proc.stdout.splitlines():
        rel = line.strip()
        if not rel:
            continue
        candidate = (root / rel).resolve()
        if candidate.is_file():
            paths.append(candidate)
    return paths


def discover_files(config: ScanConfig) -> list[ScannedFile]:
    """Discover scannable files under config.root respecting exclusions and git scoping."""
    root = config.root.resolve()
    candidates: list[Path] = []

    if root.is_file():
        candidates = [root]
        base_root = root.parent
    elif config.staged_only or config.diff_ref:
        candidates = _git_changed_files(
            root,
            staged_only=config.staged_only,
            diff_ref=config.diff_ref,
        )
        base_root = root
    else:
        base_root = root
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_IGNORED_DIRS)
            for fname in sorted(filenames):
                candidates.append(Path(dirpath) / fname)

    discovered: list[ScannedFile] = []
    for path in candidates:
        if path.suffix.lower() in BINARY_EXTENSIONS:
            continue
        try:
            rel_posix = path.relative_to(base_root).as_posix()
        except ValueError:
            rel_posix = path.name

        if _matches_exclude(rel_posix, config.exclude_paths):
            continue

        try:
            if path.stat().st_size > config.max_file_bytes:
                continue
        except OSError:
            continue

        category = classify_file(rel_posix)
        if category is None:
            if not config.include_all_files and not root.is_file():
                continue
            category = FileCategory.GENERIC

        discovered.append(ScannedFile(path=path, relative_path=rel_posix, category=category))

    discovered.sort(key=lambda sf: sf.relative_path)
    return discovered
