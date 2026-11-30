"""AN-092: the files outside the web app take their globals from the ESLint config.

VL-1 counts a `global` directive as a comment, so a file that needs browser or Node globals
gets them from `eslint.config.js`, never from a directive or a detour through `globalThis`.
The web app keeps exactly the browser globals it had.
"""

import json
import re
import subprocess
from typing import Final

import pytest
from lint_repository import ROOT

KEYCLOAK_THEME: Final = (
    "infra/keycloak/themes/knots/login/resources/js/knots-head.js",
    "infra/keycloak/themes/knots/login/resources/js/knots-login.js",
)
HOMELAB_SMOKE: Final = "scripts/homelab/smoke.mjs"
THE_THREE_FILES: Final = (*KEYCLOAK_THEME, HOMELAB_SMOKE)
WEB_APP_FILE: Final = "apps/web/src/main.tsx"
NODE_ONLY: Final = ("process", "Buffer", "require", "__dirname")
BROWSER_ONLY: Final = ("document", "window", "HTMLSelectElement")
SMOKE_GLOBALS: Final = ("process", "console", "Buffer", "fetch", "setTimeout", "URL")
EXPORT: Final = "export const value = 1;\n"
PROBE: Final = "scripts/homelab/probe.mjs"
PLANTED: Final = {
    "global in a theme script": (
        "infra/keycloak/themes/knots/login/resources/js/probe.js",
        "/* global document */\n" + EXPORT,
        1,
    ),
    "globals in a homelab script": (PROBE, "/* globals process */\n" + EXPORT, 1),
    "global without a space": ("scripts/probe.mjs", "/*global fetch*/\n" + EXPORT, 1),
    "global in the web app": (
        "apps/web/src/an092-probe/probe.ts",
        "/* global window */\n" + EXPORT,
        1,
    ),
    "global outside the comment rule": (
        "infra/notebooks/template/probe.js",
        "/* global x */\n" + EXPORT,
        1,
    ),
    "global after code": (PROBE, EXPORT + "  /*  global  URL */\n", 2),
}
NOT_DIRECTIVES: Final = {
    "a string": 'export const s = "/* global process */";\n',
    "a doc block": "/** global state of the run. */\n" + EXPORT,
    "a line comment": "// global process\n" + EXPORT,
    "a longer word": "/* globalThis */\n" + EXPORT,
}


def helper(
    mode: str, paths: tuple[str, ...] = (), cases: tuple[tuple[str, str], ...] = ()
) -> object:
    request = {
        "mode": mode,
        "paths": list(paths),
        "cases": [{"path": path, "code": code} for path, code in cases],
    }
    finished = subprocess.run(
        ["pnpm", "exec", "node", "packages/lint/tests/eslint_globals.mjs"],  # noqa: S607 pnpm of PATH
        cwd=ROOT,
        input=json.dumps(request),
        capture_output=True,
        check=True,
        text=True,
    )
    answer: object = json.loads(finished.stdout)
    return answer


def directive_lines(answers: object) -> list[tuple[str, list[object]]]:
    assert isinstance(answers, list)
    found: list[tuple[str, list[object]]] = []
    for answer in answers:
        assert isinstance(answer, dict)
        assert answer["fatal"] == 0, answer["path"]
        lines = answer["lines"]
        assert isinstance(lines, list)
        found.append((str(answer["path"]), lines))
    return found


def planted_lines(cases: list[tuple[str, str]]) -> list[list[object]]:
    found = directive_lines(helper("planted", cases=tuple(cases)))
    assert [path for path, _ in found] == [path for path, _ in cases]
    return [lines for _, lines in found]


def test_no_file_eslint_lints_carries_a_global_directive() -> None:
    found = directive_lines(helper("repository"))
    assert len(found) > len(THE_THREE_FILES)
    assert {path for path, _ in found} >= set(THE_THREE_FILES)
    assert [(path, lines) for path, lines in found if lines] == []


@pytest.mark.parametrize("name", PLANTED)
def test_a_planted_global_directive_is_found(name: str) -> None:
    path, code, line = PLANTED[name]
    assert planted_lines([(path, code)]) == [[line]]


def test_only_a_block_comment_that_is_a_directive_counts() -> None:
    cases = [(PROBE, code) for code in NOT_DIRECTIVES.values()]
    assert planted_lines(cases) == [[] for _ in NOT_DIRECTIVES]


@pytest.fixture(scope="module")
def configured() -> dict[str, list[str]]:
    answer = helper("globals", (*THE_THREE_FILES, WEB_APP_FILE))
    assert isinstance(answer, dict)
    paths, browser, node = answer["paths"], answer["browser"], answer["node"]
    assert isinstance(paths, dict)
    assert isinstance(browser, list)
    assert isinstance(node, list)
    return {**paths, "browser": browser, "node": node}


@pytest.mark.parametrize("path", KEYCLOAK_THEME)
def test_the_keycloak_theme_scripts_have_the_browser_globals_and_not_node(
    configured: dict[str, list[str]], path: str
) -> None:
    assert set(configured["browser"]) <= set(configured[path])
    assert not set(NODE_ONLY) & set(configured[path])


def test_the_homelab_scripts_have_the_node_globals_and_not_the_browser(
    configured: dict[str, list[str]],
) -> None:
    assert set(configured["node"]) <= set(configured[HOMELAB_SMOKE])
    assert not set(BROWSER_ONLY) & set(configured[HOMELAB_SMOKE])


def test_the_web_app_keeps_exactly_the_browser_globals(configured: dict[str, list[str]]) -> None:
    assert configured[WEB_APP_FILE] == configured["browser"]


def test_the_three_files_lint_clean_with_every_rule() -> None:
    answers = helper("lint", THE_THREE_FILES)
    assert isinstance(answers, list)
    assert sorted(str(answer["path"]) for answer in answers) == sorted(THE_THREE_FILES)
    assert all(answer["messages"] == [] for answer in answers), answers


@pytest.mark.parametrize("path", THE_THREE_FILES)
def test_the_three_files_read_their_globals_plainly(path: str) -> None:
    assert "globalThis" not in (ROOT / path).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", SMOKE_GLOBALS)
def test_the_smoke_does_not_import_a_global_from_a_node_module(name: str) -> None:
    text = (ROOT / HOMELAB_SMOKE).read_text(encoding="utf-8")
    imported = re.compile(rf"^import [^;]*\b{name}\b[^;]* from \"node:", re.MULTILINE)
    assert not imported.search(text)
