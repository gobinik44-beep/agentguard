"""Shared test helpers. Fake credentials are assembled at runtime so no literal
secret-shaped string is ever committed (keeps GitHub push protection happy)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentguard.config import load_config
from agentguard.engine import run_scan


def fake_token(prefix: str, length: int = 36, alphabet: str = "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zC") -> str:
    body = (alphabet * ((length // len(alphabet)) + 1))[:length]
    return prefix + body


@pytest.fixture
def repo(tmp_path: Path):
    """Factory that writes files into a temp repo and returns a scan helper."""

    class Repo:
        root = tmp_path

        def write(self, rel: str, content: str | dict) -> Path:
            path = tmp_path / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, dict):
                content = json.dumps(content, indent=2)
            path.write_text(content, encoding="utf-8")
            return path

        def scan(self, **kwargs):
            return run_scan(load_config(tmp_path, **kwargs))

        def rule_ids(self, **kwargs) -> list[str]:
            return [f.rule_id for f in self.scan(**kwargs).findings]

    return Repo()
