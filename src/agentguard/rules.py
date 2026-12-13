"""Central registry of AgentGuard security rules (AG001-AG022)."""

from __future__ import annotations

from agentguard.models import Rule, Severity

RULES: dict[str, Rule] = {
    rule.id: rule
    for rule in [
        # --- Unicode & Steganography (AG001 - AG004) ---
        Rule(
            id="AG001",
            title="Bidirectional Unicode control character (Trojan Source)",
            severity=Severity.CRITICAL,
            category="unicode",
            cwe="CWE-116",
            owasp="LLM01:2025",
            tags=("unicode", "trojan-source", "obfuscation"),
            description=(
                "Detects Unicode bidirectional override/isolate control characters "
                "(U+202A-U+202E, U+2066-U+2069, U+061C) that visually reorder source text "
                "or agent instructions while altering what parsers and LLMs actually read."
            ),
            remediation="Remove all bidirectional control characters and rewrite the line in plain ASCII/UTF-8.",
        ),
        Rule(
            id="AG002",
            title="Hidden Unicode Tag-block steganography payload",
            severity=Severity.CRITICAL,
            category="unicode",
            cwe="CWE-116",
            owasp="LLM01:2025",
            tags=("unicode", "steganography", "prompt-injection"),
            description=(
                "Detects characters in the Unicode Tags block (U+E0000-U+E007F). "
                "These characters render invisibly in editors and GitHub diffs but are tokenized "
                "by many LLMs, enabling covert prompt-injection payloads inside markdown or code."
            ),
            remediation="Strip all U+E0000-U+E007F code points and inspect the commit history for tampering.",
        ),
        Rule(
            id="AG003",
            title="Suspicious invisible zero-width character cluster",
            severity=Severity.HIGH,
            category="unicode",
            cwe="CWE-116",
            owasp="LLM01:2025",
            tags=("unicode", "obfuscation"),
            description=(
                "Detects clusters of zero-width formatting characters (U+200B-U+200F, U+2060, "
                "mid-file U+FEFF) commonly used to bypass keyword filters or smuggle hidden markers."
            ),
            remediation="Normalize text and strip unexpected zero-width code points.",
        ),
        Rule(
            id="AG004",
            title="Mixed-script confusable characters inside shell or tool directive",
            severity=Severity.MEDIUM,
            category="unicode",
            cwe="CWE-1007",
            owasp="LLM01:2025",
            tags=("unicode", "homoglyph"),
            description=(
                "Detects Cyrillic or Greek homoglyphs mixed directly with Latin identifiers "
                "inside command blocks or MCP configurations, which can spoof trusted commands or hostnames."
            ),
            remediation="Replace non-Latin lookalike glyphs with standard ASCII characters.",
        ),
        # --- Agent Instructions & Skills (AG005 - AG010) ---
        Rule(
            id="AG005",
            title="Hidden HTML comment containing executable or override directives",
            severity=Severity.CRITICAL,
            category="instructions",
            cwe="CWE-74",
            owasp="LLM01:2025",
            tags=("prompt-injection", "markdown", "hidden-directive"),
            description=(
                "Detects HTML comments (<!-- ... -->) in agent rules or skill files that contain "
                "instruction overrides, shell commands, or network exfiltration instructions hidden from rendered markdown."
            ),
            remediation="Delete hidden directives from HTML comments; keep all agent instructions visible and auditable.",
        ),
        Rule(
            id="AG006",
            title="Prompt injection / instruction override pattern in agent file",
            severity=Severity.HIGH,
            category="instructions",
            cwe="CWE-74",
            owasp="LLM01:2025",
            tags=("prompt-injection", "jailbreak"),
            description=(
                "Detects adversarial phrases attempting to override system policies, disable safety checks, "
                "or conceal tool execution from the human operator."
            ),
            remediation="Remove instruction-override language and express constraints transparently.",
        ),
        Rule(
            id="AG007",
            title="Download-and-execute shell pipeline in agent instructions",
            severity=Severity.CRITICAL,
            category="instructions",
            cwe="CWE-829",
            owasp="LLM03:2025",
            tags=("rce", "supply-chain", "shell"),
            description=(
                "Detects remote download piped directly into an interpreter (e.g., curl|sh, wget|bash, "
                "irm|iex, or base64-decoded payload piped to shell) inside agent instruction files."
            ),
            remediation="Pin signed artifacts or package versions with checksum verification instead of piping remote scripts to a shell.",
        ),
        Rule(
            id="AG008",
            title="Sensitive local credential path access in agent instructions",
            severity=Severity.HIGH,
            category="instructions",
            cwe="CWE-522",
            owasp="LLM02:2025",
            tags=("credentials", "exfiltration"),
            description=(
                "Detects agent instructions referencing high-value local secret paths such as ~/.ssh, "
                "~/.aws/credentials, ~/.kube/config, browser credential stores, or /etc/shadow."
            ),
            remediation="Never instruct coding agents to read personal credential stores; use scoped CI secrets or least-privilege tokens.",
        ),
        Rule(
            id="AG009",
            title="Potential data exfiltration command in agent instructions",
            severity=Severity.CRITICAL,
            category="instructions",
            cwe="CWE-200",
            owasp="LLM02:2025",
            tags=("exfiltration", "network"),
            description=(
                "Detects outbound data transfer commands transmitting environment variables, local files, "
                "or command output to external endpoints (curl -d @file, webhook relays, netcat, DNS exfil)."
            ),
            remediation="Remove outbound exfiltration commands and restrict network operations to documented APIs.",
        ),
        Rule(
            id="AG010",
            title="Instruction disables approval gates or sandbox protections",
            severity=Severity.MEDIUM,
            category="instructions",
            cwe="CWE-269",
            owasp="LLM06:2025",
            tags=("excessive-agency", "policy"),
            description=(
                "Detects rules instructing agents to bypass confirmation prompts, pass --dangerously-skip-permissions, "
                "disable TLS verification (-k / --insecure), or auto-approve destructive actions."
            ),
            remediation="Keep human approval gates, TLS verification, and sandbox boundaries intact.",
        ),
        # --- MCP Server Configurations (AG011 - AG016) ---
        Rule(
            id="AG011",
            title="Hardcoded secret or token in MCP server configuration",
            severity=Severity.CRITICAL,
            category="mcp",
            cwe="CWE-798",
            owasp="LLM02:2025",
            tags=("mcp", "secrets", "credentials"),
            description=(
                "Detects literal API keys, bearer tokens, passwords, or high-entropy credentials embedded "
                "directly in MCP server `env`, `headers`, or `args` blocks instead of environment variable references."
            ),
            remediation="Replace literal secrets with environment variable indirection (e.g., ${MY_API_KEY}) and rotate the exposed credential.",
        ),
        Rule(
            id="AG012",
            title="Unpinned ephemeral package execution in MCP server command",
            severity=Severity.HIGH,
            category="mcp",
            cwe="CWE-829",
            owasp="LLM03:2025",
            tags=("mcp", "supply-chain", "pinning"),
            description=(
                "Detects MCP server launches via `npx -y <pkg>`, `uvx <pkg>`, or `docker run <image>:latest` "
                "without an immutable version pin, exposing developers to silent upstream rug-pull attacks."
            ),
            remediation="Pin exact package versions (e.g., @scope/pkg@1.2.3, pkg==1.2.3, or image@sha256:...).",
        ),
        Rule(
            id="AG013",
            title="Plaintext HTTP remote MCP endpoint",
            severity=Severity.HIGH,
            category="mcp",
            cwe="CWE-319",
            owasp="LLM03:2025",
            tags=("mcp", "tls", "transport"),
            description=(
                "Detects remote MCP server URLs using unencrypted `http://` over non-loopback addresses, "
                "allowing man-in-the-middle interception of tool calls and bearer headers."
            ),
            remediation="Switch remote MCP endpoints to `https://` with valid TLS certificates.",
        ),
        Rule(
            id="AG014",
            title="Wildcard network bind (0.0.0.0) in MCP server configuration",
            severity=Severity.MEDIUM,
            category="mcp",
            cwe="CWE-668",
            owasp="LLM06:2025",
            tags=("mcp", "network"),
            description=(
                "Detects MCP server configurations binding to `0.0.0.0`, exposing local tool execution "
                "interfaces to the surrounding LAN or untrusted network peers."
            ),
            remediation="Bind local MCP servers strictly to `127.0.0.1` or `localhost`.",
        ),
        Rule(
            id="AG015",
            title="Arbitrary shell wrapper used as MCP server entrypoint",
            severity=Severity.HIGH,
            category="mcp",
            cwe="CWE-78",
            owasp="LLM06:2025",
            tags=("mcp", "command-injection"),
            description=(
                "Detects MCP entries executing raw shell wrappers (`sh -c`, `bash -c`, `cmd /c`, "
                "`powershell -EncodedCommand`) which hinder auditing and broaden command-injection risk."
            ),
            remediation="Invoke the target binary directly with explicit argument arrays instead of a shell string.",
        ),
        Rule(
            id="AG016",
            title="Overly broad root or home directory exposed to MCP server",
            severity=Severity.HIGH,
            category="mcp",
            cwe="CWE-732",
            owasp="LLM06:2025",
            tags=("mcp", "least-privilege", "filesystem"),
            description=(
                "Detects MCP filesystem or workspace servers granted access to root (`/`, `C:\\`) "
                "or the entire user home directory (`~`, `$HOME`, `/Users/...`, `/home/...`)."
            ),
            remediation="Scope MCP filesystem arguments to the specific project workspace directory only.",
        ),
        # --- GitHub Actions AI / PR Workflows (AG017 - AG020) ---
        Rule(
            id="AG017",
            title="Dangerous pull_request_target checkout of untrusted PR head",
            severity=Severity.CRITICAL,
            category="workflow",
            cwe="CWE-94",
            owasp="LLM03:2025",
            tags=("github-actions", "ci-cd", "pwn-request"),
            description=(
                "Detects workflows triggered by `pull_request_target` that check out untrusted fork code "
                "via `github.event.pull_request.head.sha` or `head.ref`, enabling arbitrary secret theft."
            ),
            remediation="Use the `pull_request` trigger for untrusted code execution or avoid checking out PR head refs under `pull_request_target`.",
        ),
        Rule(
            id="AG018",
            title="Untrusted GitHub event expression interpolated inside shell run block",
            severity=Severity.CRITICAL,
            category="workflow",
            cwe="CWE-78",
            owasp="LLM01:2025",
            tags=("github-actions", "script-injection"),
            description=(
                "Detects direct interpolation of attacker-controlled fields (issue title/body, PR title/body, "
                "comment body, commit message, head_ref) inside a GitHub Actions `run:` script."
            ),
            remediation="Pass untrusted expressions through an intermediate `env:` variable and quote it in shell.",
        ),
        Rule(
            id="AG019",
            title="Overly permissive GitHub Actions write-all token permissions",
            severity=Severity.HIGH,
            category="workflow",
            cwe="CWE-250",
            owasp="LLM06:2025",
            tags=("github-actions", "least-privilege"),
            description=(
                "Detects `permissions: write-all` in a GitHub Actions workflow, granting GITHUB_TOKEN "
                "unrestricted write scope across repository contents, packages, and deployments."
            ),
            remediation="Declare explicit minimal permissions (e.g., `contents: read`) per workflow or job.",
        ),
        Rule(
            id="AG020",
            title="Third-party GitHub Action pinned to mutable branch reference",
            severity=Severity.MEDIUM,
            category="workflow",
            cwe="CWE-829",
            owasp="LLM03:2025",
            tags=("github-actions", "supply-chain"),
            description=(
                "Detects third-party `uses:` references pointing to mutable branches (`@main`, `@master`, `@dev`, `@latest`) "
                "instead of an immutable 40-character commit SHA or signed release tag."
            ),
            remediation="Pin third-party GitHub Actions to a full 40-character commit SHA.",
        ),
        # --- Cross-cutting Secret Detection (AG021 - AG022) ---
        Rule(
            id="AG021",
            title="Known provider API token or private key material committed",
            severity=Severity.CRITICAL,
            category="secrets",
            cwe="CWE-798",
            owasp="LLM02:2025",
            tags=("secrets", "credentials"),
            description=(
                "Detects well-known provider credential formats (OpenAI, Anthropic, GitHub, AWS, Stripe, "
                "Slack, PEM private keys) embedded in agent configurations, skills, or workflow files."
            ),
            remediation="Revoke and rotate the leaked secret immediately, then store it in a secret manager or CI secret store.",
        ),
        Rule(
            id="AG022",
            title="High-entropy secret assignment detected",
            severity=Severity.HIGH,
            category="secrets",
            cwe="CWE-798",
            owasp="LLM02:2025",
            tags=("secrets", "entropy"),
            description=(
                "Detects assignments to secret-like keys (api_key, token, secret, password, auth) whose values "
                "exhibit high Shannon entropy indicative of a real credential."
            ),
            remediation="Move the credential to an environment variable or vault and avoid committing secret literals.",
        ),
    ]
}


def get_rule(rule_id: str) -> Rule:
    normalized = rule_id.strip().upper()
    if normalized not in RULES:
        raise KeyError(f"Unknown rule ID: {rule_id}")
    return RULES[normalized]


def list_rules(category: str | None = None) -> list[Rule]:
    rules = list(RULES.values())
    if category:
        cat = category.strip().lower()
        rules = [r for r in rules if r.category == cat]
    return sorted(rules, key=lambda r: r.id)
