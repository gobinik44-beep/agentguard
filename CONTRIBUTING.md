# Contributing to AgentGuard

Thanks for helping make AI-assisted development safer!

## Dev setup

```bash
git clone https://github.com/gobinik44-beep/agentguard
cd agentguard
python -m pip install -e ".[dev]"
python -m pytest -q
ruff check .
```

## Adding a rule

1. Register metadata in `src/agentguard/rules.py` (next free `AGxxx` id, severity, CWE, OWASP LLM Top 10 mapping, remediation).
2. Implement detection in the matching scanner under `src/agentguard/scanners/`.
3. Add **both** a positive test and a benign/false-positive test in `tests/`.
4. Never commit a literal secret-shaped string — build fake tokens at runtime with `fake_token()` from `tests/conftest.py`.
5. Update `README.md` rule table and `CHANGELOG.md`.

## Principles

- Zero runtime dependencies (stdlib only).
- Low false-positive rate beats raw coverage: every rule needs a benign test case.
- Findings must never print full secrets — always use `redact_secret()`.
