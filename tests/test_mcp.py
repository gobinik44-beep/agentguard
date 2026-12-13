from __future__ import annotations

from conftest import fake_token


def _servers(**servers):
    return {"mcpServers": servers}


def test_hardcoded_known_token_in_env(repo):
    token = fake_token("gh" + "p_")
    repo.write(".mcp.json", _servers(github={"command": "gh-mcp", "env": {"GITHUB_TOKEN": token}}))
    findings = repo.scan().findings
    f = next(f for f in findings if f.rule_id == "AG011")
    assert token not in f.message and token not in f.snippet  # redacted
    assert "AG021" not in [x.rule_id for x in findings]  # no duplicate alert


def test_env_placeholders_are_ok(repo):
    repo.write(
        ".mcp.json",
        _servers(
            gh={"command": "gh-mcp", "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}},
            api={"url": "https://api.example.com/mcp", "headers": {"Authorization": "Bearer ${API_KEY}"}},
        ),
    )
    assert repo.rule_ids() == []


def test_high_entropy_header(repo):
    repo.write(
        ".vscode/mcp.json",
        {"servers": {"x": {"url": "https://a.example", "headers": {"Authorization": "Bearer Zq8vT2kLm9Rx4Wp7Yc1Nb6Hd3Fg5Js0A"}}}},
    )
    assert "AG011" in repo.rule_ids()


def test_unpinned_npx_uvx_docker(repo):
    repo.write(
        ".mcp.json",
        _servers(
            a={"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]},
            b={"command": "uvx", "args": ["mcp-server-fetch"]},
            c={"command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/acme/mcp:latest"]},
        ),
    )
    assert repo.rule_ids().count("AG012") == 3


def test_pinned_packages_are_ok(repo):
    repo.write(
        ".mcp.json",
        _servers(
            a={"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"]},
            b={"command": "uvx", "args": ["mcp-server-fetch==2025.4.7"]},
            c={"command": "docker", "args": ["run", "-i", "ghcr.io/acme/mcp@sha256:" + "a" * 64]},
        ),
    )
    assert repo.rule_ids() == []


def test_plain_http_remote_and_loopback(repo):
    repo.write(
        ".mcp.json",
        _servers(remote={"url": "http://mcp.example.com/sse"}, local={"url": "http://127.0.0.1:8080/sse"}),
    )
    assert repo.rule_ids() == ["AG013"]


def test_wildcard_bind_shell_wrapper_broad_fs(repo):
    repo.write(
        ".mcp.json",
        _servers(
            a={"command": "bash", "args": ["-c", "node server.js --host 0.0.0.0"]},
            fs={"command": "mcp-fs", "args": ["/"]},
        ),
    )
    ids = repo.rule_ids()
    assert {"AG014", "AG015", "AG016"} <= set(ids)


def test_codex_config_toml(repo):
    repo.write(
        ".codex/config.toml",
        '[mcp_servers.docs]\ncommand = "npx"\nargs = ["-y", "some-docs-mcp"]\n',
    )
    assert repo.rule_ids() == ["AG012"]


def test_invalid_json_does_not_crash(repo):
    repo.write(".mcp.json", "{ not json")
    result = repo.scan()
    assert result.files_scanned == 1 and result.findings == []
