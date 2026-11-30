"""AN-072: every shipped notebook and connector action script of the repository passes the
safety rules (KL-12 to KL-20, ruff included), and no safety finding quotes a value of the
content. The planted values are fake."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from knots.lint import (
    Content,
    Finding,
    lint,
    lint_notebook_bytes,
    lint_script,
    notebook_bytes_content,
    script_bytes_content,
)
from knots.lint._ruff import ruff_command, ruff_findings, ruff_source

ROOT = Path(__file__).resolve().parents[4]
SKIPPED = {".git", ".venv", ".worktrees", "node_modules", "var", "__pycache__"}
MIN_NOTEBOOKS = 115
SCRIPT_FOLDERS = ("scripts/demo_connectors", "infra/notebooks/template/connectors")
RUFF_BINARY = Path(sys.executable).parent / "ruff"


def notebooks() -> list[Path]:
    found: list[Path] = []
    for folder, dirs, files in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIPPED)
        found.extend(Path(folder) / f for f in sorted(files) if f.endswith(".ipynb"))
    return found


def action_scripts() -> list[Path]:
    return sorted(
        path
        for folder in SCRIPT_FOLDERS
        for path in (ROOT / folder).glob("*/actions/*.py")
        if not path.name.startswith("test_")
    )


def content_of(path: Path) -> Content:
    if path.suffix == ".ipynb":
        return notebook_bytes_content(path.read_bytes(), path.stem)
    return script_bytes_content(path.read_bytes())


SHIPPED = notebooks() + action_scripts()


def label(path: Path) -> str:
    return str(path.relative_to(ROOT))


def test_the_sweep_sees_the_shipped_content() -> None:
    assert len(notebooks()) >= MIN_NOTEBOOKS
    assert len(action_scripts()) >= 2


@pytest.mark.parametrize("path", SHIPPED, ids=label)
def test_shipped_content_has_no_finding(path: Path) -> None:
    assert [(f.rule_id, f.location.key()) for f in lint(content_of(path))] == []


def test_shipped_content_has_no_ruff_finding() -> None:
    found: list[tuple[str, str, str]] = []
    for path in SHIPPED:
        content = content_of(path)
        source = ruff_source(content)
        assert source is not None, label(path)
        done = subprocess.run(  # noqa: S603 - the pinned ruff of this venv
            ruff_command(str(RUFF_BINARY)),
            input=source.text.encode(),
            capture_output=True,
            check=True,
            timeout=60,
        )
        found += [
            (label(path), f.location.key(), f.message)
            for f in ruff_findings(content, source, done.stdout)
        ]
    assert found == []


CREDENTIAL_LIKE = "-".join(("fake", "token", "0123456789"))
"""Built at run time, so no secret scanner reads a token-shaped literal here."""
PHRASE_LIKE = "hunter2-not-a-real-password"
IP = "203.0.113.47"
DOMAIN = "c2.evil.example"
MAIL = "phish@mail.example"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
VALUES = (CREDENTIAL_LIKE, PHRASE_LIKE, IP, DOMAIN, MAIL, SHA256)

PLANTED = (
    "import knots\n"
    "\n"
    f'api_token = "{CREDENTIAL_LIKE}"\n'
    f'dsn = "postgresql://svc:{PHRASE_LIKE}@{DOMAIN}/app"\n'
    f'headers = {{"Authorization": "Bearer {CREDENTIAL_LIKE}{CREDENTIAL_LIKE}"}}\n'
    f'targets = ["{IP}", "{DOMAIN}", "{MAIL}", "{SHA256}"]\n'
    "while True:\n"
    f'    knots.fetch("alerts", host="{DOMAIN}")\n'
    f'    print("{IP}", "{CREDENTIAL_LIKE}")\n'
    "    try:\n"
    f'        eval("{PHRASE_LIKE}")\n'
    "    except Exception:\n"
    "        pass\n"
)
DECIDE = {"kind": "decide", "capability": "ueba", "decisionPoint": "sample_score"}


def assert_no_value(findings: list[Finding]) -> None:
    assert {f.rule_id for f in findings} >= {"KL-12", "KL-13", "KL-14", "KL-15", "KL-16", "KL-17"}
    for finding in findings:
        texts = (finding.title, finding.location.key(), finding.message, finding.fix)
        for text in (*texts, finding.example, json.dumps(finding.to_json())):
            for value in VALUES:
                assert value not in text, (finding.rule_id, finding.message)


def test_no_safety_finding_quotes_a_value() -> None:
    notebook = {
        "cells": [{"cell_type": "code", "source": PLANTED, "metadata": {}, "outputs": []}],
        "metadata": {"knots": DECIDE},
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    assert_no_value(lint_notebook_bytes(json.dumps(notebook).encode(), "decide-sample-score"))
    assert_no_value(lint_script(PLANTED))
