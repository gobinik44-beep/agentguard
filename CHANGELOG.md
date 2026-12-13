# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/), versioning: [SemVer](https://semver.org/).

## [1.0.0] - 2026-12-13

### Added
- 22 rules across five categories: hidden Unicode (AG001-AG004), agent instructions & skills (AG005-AG010), MCP server configs (AG011-AG016), GitHub Actions AI/PR workflows (AG017-AG020), secrets (AG021-AG022).
- Auto-discovery of `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `SKILL.md`, `.mcp.json`, `.vscode/mcp.json`, `.codex/config.toml`, `claude_desktop_config.json`, `.github/workflows/*.yml`.
- Output formats: text, JSON, SARIF 2.1.0 (GitHub Code Scanning), Markdown (PR comment / step summary).
- `--staged` (pre-commit) and `--diff REF` (PR-only) scanning modes.
- Inline suppressions (`agentguard: ignore AG00X`, `agentguard: ignore-next-line`) and `.agentguard.toml` config.
- Composite GitHub Action (`action.yml`) and pre-commit hook.
- Zero runtime dependencies; Python 3.11+.
