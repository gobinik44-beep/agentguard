"""Scanner for MCP server configurations (JSON and TOML, including .codex/config.toml)."""

from __future__ import annotations

import json
import re
import tomllib
from typing import Any
from urllib.parse import urlparse

from agentguard.entropy import (
    SECRET_KEY_HINT_RE,
    is_placeholder_value,
    match_known_secret,
    redact_secret,
    shannon_entropy,
)
from agentguard.models import Confidence, FileCategory, Finding, ScannedFile
from agentguard.rules import get_rule

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})

_SHELL_BINARIES: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
)

_BROAD_FS_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/*",
        "~",
        "~/",
        "$HOME",
        "${HOME}",
        "%USERPROFILE%",
        "C:\\",
        "C:/",
        "/Users",
        "/home",
        "/root",
    }
)

_NPX_VERSION_RE = re.compile(r"^(@[^/\s]+/[^@\s]+|[^@\s]+)@(.+)$")
_UVX_VERSION_RE = re.compile(r"^[A-Za-z0-9._-]+(?:==|@).+$")


def _find_line(lines: list[str], needle: str, fallback: int = 1) -> int:
    if not needle:
        return fallback
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return fallback


def _extract_servers(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    servers: dict[str, dict[str, Any]] = {}
    for container_key in ("mcpServers", "servers", "mcp_servers"):
        block = data.get(container_key)
        if isinstance(block, dict):
            for name, cfg in block.items():
                if isinstance(cfg, dict):
                    servers[str(name)] = cfg
    return servers


def _is_npx_package_pinned(pkg: str) -> bool:
    m = _NPX_VERSION_RE.match(pkg)
    if not m:
        return False
    version = m.group(2).strip().lower()
    return version not in ("latest", "next", "canary", "*")


def _is_uvx_package_pinned(pkg: str) -> bool:
    if "==" in pkg:
        return True
    if "@" in pkg and not pkg.endswith("@latest"):
        return True
    return bool(_UVX_VERSION_RE.match(pkg)) and not pkg.endswith("@latest")


def _first_positional_arg(args: list[str], flags_with_value: frozenset[str]) -> str | None:
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in flags_with_value:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def _check_unpinned_command(command: str, args: list[str]) -> str | None:
    exe = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if exe in ("npx", "npx.cmd"):
        pkg = _first_positional_arg(args, frozenset({"-p", "--package", "-c", "--call"}))
        if pkg and not _is_npx_package_pinned(pkg):
            return f"npx executes unpinned package '{pkg}'"
    elif exe in ("uvx", "uvx.exe"):
        pkg = _first_positional_arg(args, frozenset({"--from", "--with", "--python"}))
        if pkg and not _is_uvx_package_pinned(pkg):
            return f"uvx executes unpinned package '{pkg}'"
    elif exe in ("docker", "podman") and args and args[0] == "run":
        img = _first_positional_arg(
            args[1:],
            frozenset({"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "-w", "--workdir"}),
        )
        if img and "@sha256:" not in img and (":" not in img or img.endswith(":latest")):
            return f"{exe} run uses mutable container image '{img}'"
    return None


def _check_shell_wrapper(command: str, args: list[str]) -> str | None:
    exe = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if exe not in _SHELL_BINARIES:
        return None
    lower_args = {a.lower() for a in args}
    dangerous_flags = {"-c", "/c", "-command", "-encodedcommand", "-enc", "-e"}
    if lower_args & dangerous_flags:
        return f"MCP server invokes shell wrapper '{command}' with execution flag"
    return None


def _is_broad_path(arg: str) -> bool:
    cleaned = arg.strip().strip('"').strip("'")
    if cleaned in _BROAD_FS_PATHS:
        return True
    if re.match(r"^[A-Za-z]:[/\\]?$", cleaned):
        return True
    return bool(re.match(r"^/(?:Users|home)/[^/\s]+/?$", cleaned))


def scan_mcp_config(
    scanned: ScannedFile,
    text: str,
    *,
    entropy_threshold: float = 4.2,
) -> list[Finding]:
    """Parse and audit MCP server configuration files (JSON or TOML)."""
    if scanned.category is not FileCategory.MCP_CONFIG:
        return []

    lines = text.splitlines()
    suffix = scanned.path.suffix.lower()
    try:
        parsed = tomllib.loads(text) if suffix == ".toml" else json.loads(text)
    except (json.JSONDecodeError, tomllib.TOMLDecodeError):
        return []

    if not isinstance(parsed, dict):
        return []

    servers = _extract_servers(parsed)
    if not servers:
        return []

    findings: list[Finding] = []
    rule_secret = get_rule("AG011")
    rule_pin = get_rule("AG012")
    rule_http = get_rule("AG013")
    rule_bind = get_rule("AG014")
    rule_shell = get_rule("AG015")
    rule_fs = get_rule("AG016")

    for server_name, cfg in servers.items():
        server_line = _find_line(lines, server_name, fallback=1)
        command = str(cfg.get("command", "") or "").strip()
        raw_args = cfg.get("args", [])
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        url = str(cfg.get("url", "") or cfg.get("serverUrl", "") or "").strip()

        # AG011: Hardcoded secrets in env or headers
        for mapping_key in ("env", "headers"):
            mapping = cfg.get(mapping_key)
            if not isinstance(mapping, dict):
                continue
            for key, raw_val in mapping.items():
                val = str(raw_val or "")
                if is_placeholder_value(val):
                    continue
                val_to_check = val
                if val.lower().startswith("bearer "):
                    val_to_check = val[7:].strip()
                    if is_placeholder_value(val_to_check):
                        continue

                known = match_known_secret(val_to_check)
                is_high_entropy_secret = (
                    bool(SECRET_KEY_HINT_RE.search(str(key)))
                    and len(val_to_check) >= 16
                    and shannon_entropy(val_to_check) >= entropy_threshold
                )
                if known or is_high_entropy_secret:
                    line_no = _find_line(lines, str(key), fallback=server_line)
                    detail = (
                        f"hardcoded {known[0]}"
                        if known
                        else f"high-entropy credential (H={shannon_entropy(val_to_check):.2f})"
                    )
                    findings.append(
                        Finding(
                            rule_id=rule_secret.id,
                            title=rule_secret.title,
                            severity=rule_secret.severity,
                            confidence=Confidence.HIGH if known else Confidence.MEDIUM,
                            file_path=scanned.relative_path,
                            line=line_no,
                            column=1,
                            message=(
                                f"MCP server '{server_name}' embeds {detail} in {mapping_key}.{key} "
                                f"({redact_secret(val_to_check)})."
                            ),
                            snippet=f'"{key}": "{redact_secret(val_to_check)}"',
                            remediation=rule_secret.remediation,
                            metadata={"server": server_name, "field": f"{mapping_key}.{key}"},
                        )
                    )

        # AG012: Unpinned npx / uvx / docker execution
        if command:
            unpinned_reason = _check_unpinned_command(command, args)
            if unpinned_reason:
                line_no = _find_line(lines, command, fallback=server_line)
                findings.append(
                    Finding(
                        rule_id=rule_pin.id,
                        title=rule_pin.title,
                        severity=rule_pin.severity,
                        confidence=Confidence.HIGH,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=1,
                        message=f"MCP server '{server_name}': {unpinned_reason}.",
                        snippet=f"{command} {' '.join(args)}"[:120],
                        remediation=rule_pin.remediation,
                        metadata={"server": server_name, "command": command},
                    )
                )

            # AG015: Shell wrapper entrypoint
            shell_reason = _check_shell_wrapper(command, args)
            if shell_reason:
                line_no = _find_line(lines, command, fallback=server_line)
                findings.append(
                    Finding(
                        rule_id=rule_shell.id,
                        title=rule_shell.title,
                        severity=rule_shell.severity,
                        confidence=Confidence.HIGH,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=1,
                        message=f"MCP server '{server_name}': {shell_reason}.",
                        snippet=f"{command} {' '.join(args)}"[:120],
                        remediation=rule_shell.remediation,
                        metadata={"server": server_name, "command": command},
                    )
                )

        # AG013: Plaintext HTTP remote MCP endpoint
        if url:
            parsed_url = urlparse(url)
            host = (parsed_url.hostname or "").lower()
            if parsed_url.scheme.lower() == "http" and host and host not in _LOOPBACK_HOSTS:
                line_no = _find_line(lines, url, fallback=server_line)
                findings.append(
                    Finding(
                        rule_id=rule_http.id,
                        title=rule_http.title,
                        severity=rule_http.severity,
                        confidence=Confidence.HIGH,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=1,
                        message=f"MCP server '{server_name}' connects to remote endpoint '{url}' over plaintext HTTP.",
                        snippet=url[:120],
                        remediation=rule_http.remediation,
                        metadata={"server": server_name, "url": url},
                    )
                )

        # AG014: Wildcard bind 0.0.0.0
        bind_sources = [url, *args]
        env_map = cfg.get("env")
        if isinstance(env_map, dict):
            bind_sources.extend(str(v) for v in env_map.values())
        if any("0.0.0.0" in item for item in bind_sources if item):
            line_no = _find_line(lines, "0.0.0.0", fallback=server_line)
            findings.append(
                Finding(
                    rule_id=rule_bind.id,
                    title=rule_bind.title,
                    severity=rule_bind.severity,
                    confidence=Confidence.HIGH,
                    file_path=scanned.relative_path,
                    line=line_no,
                    column=1,
                    message=f"MCP server '{server_name}' binds or listens on wildcard address 0.0.0.0.",
                    snippet=lines[line_no - 1].strip()[:120] if line_no <= len(lines) else "0.0.0.0",
                    remediation=rule_bind.remediation,
                    metadata={"server": server_name},
                )
            )

        # AG016: Overly broad root or home filesystem mount
        for arg in args:
            if _is_broad_path(arg):
                line_no = _find_line(lines, arg, fallback=server_line)
                findings.append(
                    Finding(
                        rule_id=rule_fs.id,
                        title=rule_fs.title,
                        severity=rule_fs.severity,
                        confidence=Confidence.HIGH,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=1,
                        message=f"MCP server '{server_name}' exposes broad directory '{arg}' via command arguments.",
                        snippet=f"{command} {' '.join(args)}"[:120],
                        remediation=rule_fs.remediation,
                        metadata={"server": server_name, "path_arg": arg},
                    )
                )
                break

    return findings
