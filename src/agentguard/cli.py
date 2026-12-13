"""Command-line interface for AgentGuard."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from agentguard import __version__
from agentguard.config import DEFAULT_CONFIG_FILENAME, DEFAULT_TEMPLATE, load_config
from agentguard.engine import run_scan
from agentguard.reporters import RENDERERS, render_text
from agentguard.rules import get_rule, list_rules

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentguard",
        description="Static security scanner for AI coding agent configs, MCP servers, skills and CI workflows.",
    )
    parser.add_argument("--version", action="version", version=f"agentguard {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan a repository or file.")
    scan.add_argument("path", nargs="?", default=".", help="Repository root or single file (default: .)")
    scan.add_argument("-f", "--format", choices=sorted(RENDERERS), default="text")
    scan.add_argument("-o", "--output", help="Write report to file instead of stdout.")
    scan.add_argument("--fail-on", help="Exit 1 if findings >= severity (low|medium|high|critical).")
    scan.add_argument("--min-severity", help="Hide findings below this severity.")
    scan.add_argument("--ignore", action="append", default=[], help="Rule IDs to ignore (repeatable, comma-separated).")
    scan.add_argument("--exclude", action="append", default=[], help="Glob paths to exclude (repeatable).")
    scan.add_argument("--config", help=f"Path to config file (default: {DEFAULT_CONFIG_FILENAME}).")
    scan.add_argument("--all-files", action="store_true", help="Also scan generic text files (secrets/unicode/instructions).")
    scan.add_argument("--staged", action="store_true", help="Scan only git-staged files (pre-commit).")
    scan.add_argument("--diff", metavar="REF", help="Scan only files changed vs a git ref (e.g. origin/main).")
    scan.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")

    rules = sub.add_parser("rules", help="List all rules.")
    rules.add_argument("--category", help="Filter by category (unicode|instructions|mcp|workflow|secrets).")

    explain = sub.add_parser("explain", help="Show full details for a rule.")
    explain.add_argument("rule_id")

    init = sub.add_parser("init", help=f"Create a {DEFAULT_CONFIG_FILENAME} template.")
    init.add_argument("--force", action="store_true")
    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"error: path not found: {root}", file=sys.stderr)
        return EXIT_USAGE
    try:
        config = load_config(
            root if root.is_dir() else root.parent,
            config_path=Path(args.config) if args.config else None,
            fail_on=args.fail_on,
            min_severity=args.min_severity,
            ignore_rules=args.ignore,
            exclude_paths=args.exclude,
            include_all_files=args.all_files,
            staged_only=args.staged,
            diff_ref=args.diff,
        )
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if root.is_file():
        config.root = root.resolve()

    result = run_scan(config)
    if args.format == "text":
        use_color = (
            not args.no_color and not args.output and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        )
        report = render_text(result, color=use_color)
    else:
        report = RENDERERS[args.format](result)

    if args.output:
        Path(args.output).write_text(report + "\n", encoding="utf-8")
        print(f"Report written to {args.output} ({len(result.findings)} finding(s)).")
    else:
        sys.stdout.buffer.write((report + "\n").encode("utf-8"))
        sys.stdout.flush()

    if result.errors and result.files_scanned == 0 and any("git diff" in e for e in result.errors):
        return EXIT_USAGE
    return EXIT_FINDINGS if result.should_fail(config.fail_on) else EXIT_OK


def _cmd_rules(args: argparse.Namespace) -> int:
    for rule in list_rules(args.category):
        print(f"{rule.id}  {rule.severity.value:<8}  {rule.category:<12}  {rule.title}")
    return EXIT_OK


def _cmd_explain(args: argparse.Namespace) -> int:
    try:
        rule = get_rule(args.rule_id)
    except KeyError as exc:
        print(f"error: {exc.args[0]}", file=sys.stderr)
        return EXIT_USAGE
    print(f"{rule.id} — {rule.title}")
    print(f"Severity: {rule.severity.value}   Category: {rule.category}   {rule.cwe}   OWASP {rule.owasp}")
    print(f"\n{rule.description}\n\nRemediation: {rule.remediation}")
    return EXIT_OK


def _cmd_init(args: argparse.Namespace) -> int:
    target = Path.cwd() / DEFAULT_CONFIG_FILENAME
    if target.exists() and not args.force:
        print(f"error: {target.name} already exists (use --force)", file=sys.stderr)
        return EXIT_USAGE
    target.write_text(DEFAULT_TEMPLATE, encoding="utf-8")
    print(f"Created {target.name}")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_USAGE
    handlers = {"scan": _cmd_scan, "rules": _cmd_rules, "explain": _cmd_explain, "init": _cmd_init}
    return handlers[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
