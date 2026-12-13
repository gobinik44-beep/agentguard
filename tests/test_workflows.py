from __future__ import annotations

PWN_REQUEST = """\
name: ai-review
on:
  pull_request_target:
    types: [opened]
permissions: write-all
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some-org/ai-reviewer@main
      - name: Comment
        run: |
          echo "Reviewing ${{ github.event.pull_request.title }}"
          codex exec "review this"
"""

SAFE = """\
name: ci
on: [pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-org/tool@3f1e2d4c5b6a79881726354a5b6c7d8e9f0a1b2c
      - name: Greet
        env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
"""


def test_pwn_request_workflow(repo):
    repo.write(".github/workflows/ai.yml", PWN_REQUEST)
    findings = repo.scan().findings
    ids = {f.rule_id for f in findings}
    assert ids == {"AG017", "AG018", "AG019", "AG020"}
    ag018 = next(f for f in findings if f.rule_id == "AG018")
    assert ag018.line == 16


def test_safe_workflow_clean(repo):
    repo.write(".github/workflows/ci.yaml", SAFE)
    assert repo.rule_ids() == []


def test_single_line_run_injection(repo):
    repo.write(
        ".github/workflows/x.yml",
        "on: issue_comment\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.comment.body }}\n",
    )
    assert repo.rule_ids() == ["AG018"]
