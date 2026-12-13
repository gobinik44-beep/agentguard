from __future__ import annotations

import pytest

from agentguard.entropy import is_placeholder_value, redact_secret, shannon_entropy
from conftest import fake_token


@pytest.mark.parametrize(
    "token",
    [
        fake_token("sk-" + "proj-", 48),
        fake_token("sk-" + "ant-api03-", 40),
        fake_token("gh" + "p_"),
        fake_token("AK" + "IA", 16, "ABCDEFGHIJKLMNOP0123456789"),
        fake_token("x" + "oxb-", 30, "1234567890abcdef-"),
        "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
    ],
)
def test_known_provider_tokens(repo, token):
    repo.write("AGENTS.md", f"Use this key: {token}\n")
    findings = repo.scan().findings
    assert any(f.rule_id == "AG021" for f in findings)
    assert all(token not in f.snippet for f in findings if len(token) > 30)


def test_high_entropy_assignment(repo):
    repo.write("CLAUDE.md", 'api_key = "Zq8vT2kLm9Rx4Wp7Yc1Nb6Hd3Fg5Js0A"\n')
    assert repo.rule_ids() == ["AG022"]


def test_low_entropy_and_placeholders_ignored(repo):
    repo.write(
        "CLAUDE.md",
        'token = "aaaaaaaaaaaaaaaaaaaaaaaa"\napi_key = "${OPENAI_API_KEY}"\npassword = "your-api-key-goes-here"\n',
    )
    assert repo.rule_ids() == []


def test_entropy_helpers():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    assert redact_secret("abcdefghijkl") == "abcd...ijkl"
    assert redact_secret("short") == "****"
    assert is_placeholder_value("${{ secrets.TOKEN }}")
    assert not is_placeholder_value("Zq8vT2kLm9Rx4Wp7")
