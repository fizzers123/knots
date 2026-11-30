from typing import Final

import pytest
from rule_probes import eslint_constants, eslint_findings

from vibesoar_lint.catalog_rules import (
    ABSOLUTE_URLS,
    ALLOWED_API_PATHS,
    SANITIZED_HTML_TS,
    THROUGH_THE_CONTRACT,
    UI_STRINGS,
    VL_2,
    VL_3,
    VL_6,
    VL_10,
)

UI_RULE: Final = "knots/vl-2-ui-strings"
URL_RULE: Final = "knots/vl-3-no-absolute-urls"
CONTRACT_RULE: Final = "knots/vl-6-through-the-contract"
HTML_RULE: Final = "knots/vl-10-sanitized-html"
WEB_TSX: Final = "apps/web/src/vl-sample/Sample.tsx"
WEB_TS: Final = "apps/web/src/vl-sample/sample.ts"
LEFT_OUT: Final = (
    "apps/web/src/vl-sample/Sample.test.tsx",
    "apps/web/src/vl-sample/test/fixtures.tsx",
    "apps/web/src/vl-sample/devHandlers.ts",
    "e2e/src/sample.tsx",
)


def count(rule: str, path: str, code: str) -> int:
    return len(eslint_findings(rule, path, code))


def test_vl_2_the_catalog_examples() -> None:
    [bad] = VL_2.bad
    [good] = VL_2.good
    assert count(UI_RULE, WEB_TSX, bad.text) == 2
    assert count(UI_RULE, WEB_TSX, good.text) == 0


def test_vl_2_reads_text_attributes_children_and_branches() -> None:
    code = (
        "export const A = (on: boolean) => (\n"
        '  <div aria-label="Close" placeholder={"Search"} alt={`Logo`}>\n'
        '    {on ? "Open" : "Shut"}\n'
        '    <input aria-hidden="true" aria-live="polite" aria-labelledby="x" role="group" />\n'
        '    {t("ticket.title")} — {count}\n'
        "  </div>\n"
        ");\n"
    )
    found = eslint_findings(UI_RULE, WEB_TSX, code)
    assert [finding["line"] for finding in found] == [2, 2, 2, 3, 3]


def test_vl_3_the_catalog_examples() -> None:
    [bad] = VL_3.bad
    [good] = VL_3.good
    assert count(URL_RULE, WEB_TS, bad.text) == 2
    assert count(URL_RULE, WEB_TS, good.text) == 0


def test_vl_3_refuses_every_absolute_form() -> None:
    code = (
        'export const a = <img src="https://cdn.example/a.png" />;\n'
        "export const b = new WebSocket(`wss://stream.example/${id}`);\n"
        'export const c = "//cdn.example/x.js";\n'
        "export const d = `https://${host}/x`;\n"
        'export const e = "see the https:// scheme";\n'
    )
    found = eslint_findings(URL_RULE, WEB_TSX, code)
    assert [finding["line"] for finding in found] == [1, 2, 3]


def test_vl_6_the_catalog_examples() -> None:
    [bad] = VL_6.bad
    [good] = VL_6.good
    assert count(CONTRACT_RULE, WEB_TS, bad.text) == 2
    assert count(CONTRACT_RULE, WEB_TS, good.text) == 0


def test_vl_6_refuses_every_way_around_the_client() -> None:
    code = (
        'import axios from "axios";\n'
        'import { schemas } from "@vibesoar/contracts-ts/src/generated/zod";\n'
        "window.fetch(url);\n"
        "new XMLHttpRequest();\n"
        "new EventSource(url);\n"
        "navigator.sendBeacon(url, body);\n"
        'export const login = "/api/v1/auth/login";\n'
    )
    found = eslint_findings(CONTRACT_RULE, WEB_TS, code)
    assert [finding["line"] for finding in found] == [1, 2, 3, 4, 5, 6, 7]


def test_vl_6_allows_the_named_auth_paths_only_in_their_files() -> None:
    for path, literals in ALLOWED_API_PATHS.items():
        code = "".join(
            f'export const p{index} = "{text}";\n' for index, text in enumerate(literals)
        )
        assert count(CONTRACT_RULE, path, code) == 0, path
        assert count(CONTRACT_RULE, path, 'export const other = "/api/v1/tickets";\n') == 1
        assert count(CONTRACT_RULE, WEB_TS, code) == len(literals)


def test_vl_10_the_catalog_examples() -> None:
    _, bad = VL_10.bad
    _, good = VL_10.good
    assert count(HTML_RULE, WEB_TS, bad.text) == 1
    assert count(HTML_RULE, WEB_TSX, good.text) == 0


def test_vl_10_finds_every_semgrep_pattern_outside_the_sanitizer() -> None:
    code = (
        "export const a = <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
        "node.innerHTML = html;\n"
        "node.outerHTML = html;\n"
        'node.insertAdjacentHTML("beforeend", html);\n'
        "node.textContent = html;\n"
    )
    assert [f["line"] for f in eslint_findings(HTML_RULE, WEB_TSX, code)] == [1, 2, 3, 4]
    assert [f["line"] for f in eslint_findings(HTML_RULE, "e2e/src/sample.tsx", code)] == [
        1,
        2,
        3,
        4,
    ]
    assert count(HTML_RULE, "apps/web/src/activity/MarkdownHtml.tsx", code) == 0
    assert count(HTML_RULE, "apps/web/src/activity/test/inert.tsx", code) == 0


@pytest.mark.parametrize("path", LEFT_OUT)
def test_tests_and_the_mock_world_are_left_out_by_the_configuration(path: str) -> None:
    jsx = 'export const A = () => <a href="https://x.example" title="Hi">Hi</a>;\n'
    plain = 'export const a = fetch("https://x.example/api/v1/tickets");\n'
    code = jsx if path.endswith(".tsx") else plain
    for rule in (UI_RULE, URL_RULE, CONTRACT_RULE):
        assert count(rule, path, code) == 0, rule
    assert count(URL_RULE, WEB_TS, plain) == 1
    assert count(CONTRACT_RULE, WEB_TS, plain) == 1


def test_the_eslint_rules_say_what_the_catalog_says() -> None:
    constants = eslint_constants()
    rules = constants["rules"]
    assert isinstance(rules, list)
    by_id = {rule["id"]: rule for rule in rules if isinstance(rule, dict)}
    for text in (UI_STRINGS, ABSOLUTE_URLS, THROUGH_THE_CONTRACT):
        assert by_id[text.id] == {
            "id": text.id,
            "title": text.title,
            "fix": text.fix,
            "example": text.example,
        }
    assert by_id["VL-10"]["fix"] == SANITIZED_HTML_TS
    assert by_id["VL-10"]["title"] == VL_10.title
    assert constants["allowedApiPaths"] == {
        path: list(literals) for path, literals in ALLOWED_API_PATHS.items()
    }
    assert constants["sanitizingComponent"] == "apps/web/src/activity/MarkdownHtml.tsx"


def test_a_message_has_the_three_parts() -> None:
    [finding] = eslint_findings(UI_RULE, WEB_TSX, "export const A = () => <p>Hello</p>;\n")
    message = finding["message"]
    assert isinstance(message, str)
    assert message.startswith("VL-2 literal JSX text")
    assert UI_STRINGS.fix in message
    assert message.endswith(f"Example: {UI_STRINGS.example}")
