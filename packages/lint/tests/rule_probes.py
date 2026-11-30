import ast
import json
import subprocess
from collections.abc import Callable
from typing import Final

from lint_repository import ROOT

from vibesoar_lint.findings import Finding

PNPM_NODE: Final = ("pnpm", "exec", "node", "packages/lint/tests/eslint_rules.mjs")

type FileRule = Callable[[str, ast.Module], list[Finding]]


def eslint_rules(cases: list[dict[str, str]]) -> list[dict[str, object]]:
    finished = subprocess.run(  # noqa: S603 fixed node script through pnpm
        list(PNPM_NODE),
        cwd=ROOT,
        input=json.dumps(cases),
        capture_output=True,
        check=True,
        text=True,
    )
    answers: list[dict[str, object]] = json.loads(finished.stdout)
    return answers


def eslint_findings(rule: str, path: str, code: str) -> list[dict[str, object]]:
    [answer] = eslint_rules([{"path": path, "code": code, "rule": rule}])
    assert answer["fatal"] == 0, answer
    found = answer["findings"]
    assert isinstance(found, list)
    return found


def eslint_constants() -> dict[str, object]:
    finished = subprocess.run(  # noqa: S603 fixed node script through pnpm
        [*PNPM_NODE, "constants"],
        cwd=ROOT,
        capture_output=True,
        check=True,
        text=True,
    )
    constants: dict[str, object] = json.loads(finished.stdout)
    return constants


def python_findings(rule: FileRule, path: str, text: str) -> list[Finding]:
    return rule(path, ast.parse(text))


def lines(found: list[Finding]) -> list[int]:
    return [finding.line for finding in found]
