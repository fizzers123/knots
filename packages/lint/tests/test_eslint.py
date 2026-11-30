import json
from pathlib import Path
from typing import Final

import pytest
from knots.lint.comments import (
    ADHOC_PHRASES,
    ADHOC_TAGS,
    EXTERNAL_PATTERN,
    WORKAROUND_PATTERN,
)
from lint_repository import eslint_forms, eslint_probe

from vibesoar_lint.rule import EXAMPLE

FORMS = json.loads((Path(__file__).parent / "forms.json").read_text(encoding="utf-8"))
NEW_FILE: Final = "apps/web/src/vl1-probe/new.ts"
PRIVATE_TEXT: Final = "the token of ana.muster@bank.example"
EXPORT: Final = "export const value = 1;\n"
BASELINED_PATH: Final = "apps/web/src/vl1-probe/baselined.ts"
BASELINED_LINES: Final = 3
PROBE_BASELINE: Final = {BASELINED_PATH: BASELINED_LINES}
WITHIN_BASELINE: Final = "// a line\n" * BASELINED_LINES

ALLOWED: Final = {
    "pragma with a reason": "// eslint-disable-next-line no-control-regex -- ANSI codes\n",
    "vitest environment with a reason": "// @vitest-environment node -- reads the disk\n",
    "expect error with a reason": "// @ts-expect-error the fixture is malformed on purpose\n",
    "triple slash reference": '/// <reference types="vite/client" />\n',
    "block note": "/* WORKAROUND(AN-075): the proxy drops a first request until 2.4 */\n",
    "eslint enable": "/* eslint-disable no-console -- a CLI */\n/* eslint-enable no-console */\n",
    "strings, templates and regexes": (
        'const url = "https://knots.example/a"; const t = `// x`; const r = /\\/\\/ y/;\n'
    ),
}
REFUSED: Final = {
    "pragma without a reason": "// eslint-disable-next-line no-control-regex\n",
    "vitest environment without a reason": "// @vitest-environment node\n",
    "block comment": "/* the proxy drops a first request */\n",
    "continuation without a note": "// a comment\n//   indented\n",
    "a continued note": "// WORKAROUND(AN-075): the proxy drops a request,\n//   until 2.4\n",
    "a multi-line block note": "/* EXTERNAL(FortiGate): one\n   two */\n",
}
OUTSIDE: Final = (
    "packages/contracts-ts/src/generated/probe.ts",
    "scripts/demo_connectors/defender-endpoint/probe.js",
    "infra/notebooks/template/probe.js",
    "docs/probe.ts",
)
DOC = "/** NFR-07: masked without need to know. */\n"
DOC_BLOCKS: Final = {
    "export const": DOC + "export const LIMIT = 5;\n",
    "export function": DOC + "export function f(): number {\n  return 1;\n}\n",
    "export default": DOC + "export default function g(): number {\n  return 1;\n}\n",
    "const": DOC + "const LIMIT = 5;\nexport { LIMIT };\n",
    "let": DOC + "let count = 0;\nexport const next = () => ++count;\n",
    "function": DOC + "function f(): number {\n  return 1;\n}\nexport { f };\n",
    "class, method and property": (
        DOC + "export class Gate {\n" + "  " + DOC + "  private readonly limit = 5;\n"
        "  " + DOC + "  open(): boolean {\n    return this.limit > 0;\n  }\n}\n"
    ),
    "interface and its members": (
        DOC
        + "export interface Row {\n  "
        + DOC
        + "  id: string;\n  "
        + DOC
        + "  read(): string;\n}\n"
    ),
    "type": DOC + "export type Id = string;\n",
    "enum and member": DOC + "export enum Level {\n  " + DOC + "  Low,\n}\n",
    "multi-line block": "/**\n * NFR-07: masked.\n * ADR 0029.\n */\nexport const X = 1;\n",
    "const table property": ("export const MESSAGES = {\n  " + DOC + '  masked: "Masked",\n};\n'),
    "const table as const": ("export const ROUTES = {\n  " + DOC + '  home: "/",\n} as const;\n'),
    "const table satisfies": (
        "type Table = Record<string, string>;\n"
        "export const LABELS = {\n  " + DOC + '  low: "Low",\n} satisfies Table;\n'
    ),
}
STRAY_DOC_BLOCKS: Final = {
    "before a statement": "export function f(): number {\n  " + DOC + "  return 1;\n}\n",
    "after a blank line": DOC + "\nexport const X = 1;\n",
    "before another comment": DOC + "// and a note\nexport const X = 1;\n",
    "at the end of the file": "export const X = 1;\n" + DOC,
    "before var": DOC + "var legacy = 1;\nexport { legacy };\n",
    "inline object property": (
        "export const f = (g: (o: object) => void) =>\n  g({\n    " + DOC + "    a: 1,\n  });\n"
    ),
    "nested object property": (
        "export const TABLE = {\n  inner: {\n    " + DOC + "    a: 1,\n  },\n};\n"
    ),
    "let table property": "export let table = {\n  " + DOC + "  a: 1,\n};\n",
}

CASES: Final = {
    "new comment": (NEW_FILE, f"// {PRIVATE_TEXT}\n{EXPORT}"),
    "ad-hoc tag": (NEW_FILE, f"// TODO: read it from the config\n{EXPORT}"),
    "shebang": ("scripts/homelab/probe.mjs", f"#!/usr/bin/env node\n{EXPORT}"),
    "jsx note": (
        "apps/web/src/vl1-probe/View.tsx",
        "export const View = () => <p>{/* EXTERNAL(Keycloak): the theme reads this id */}</p>;\n",
    ),
    "within baseline": (BASELINED_PATH, WITHIN_BASELINE + EXPORT),
    "over baseline": (BASELINED_PATH, WITHIN_BASELINE + "// one more\n" + EXPORT),
    **{f"allowed {name}": (NEW_FILE, code + EXPORT) for name, code in ALLOWED.items()},
    **{f"refused {name}": (NEW_FILE, code + EXPORT) for name, code in REFUSED.items()},
    **{f"outside {path}": (path, f"// a comment\n{EXPORT}") for path in OUTSIDE},
    **{f"doc {name}": (NEW_FILE, code) for name, code in DOC_BLOCKS.items()},
    **{f"stray {name}": (NEW_FILE, code) for name, code in STRAY_DOC_BLOCKS.items()},
    **{
        f"form {index}": (NEW_FILE, f"// {case['text']}\n{EXPORT}")
        for index, case in enumerate(FORMS)
    },
}

BASELINE_CASES: Final = frozenset({"within baseline", "over baseline"})

type Findings = list[dict[str, object]]


@pytest.fixture(scope="module")
def probed() -> dict[str, Findings]:
    names = list(CASES)
    answers = eslint_probe(
        [
            {
                "path": CASES[name][0],
                "code": CASES[name][1],
                **({"baselineFiles": PROBE_BASELINE} if name in BASELINE_CASES else {}),
            }
            for name in names
        ]
    )
    found: dict[str, Findings] = {}
    for name, answer in zip(names, answers, strict=True):
        assert answer["fatal"] == 0, name
        listed = answer["findings"]
        assert isinstance(listed, list)
        found[name] = listed
    return found


def test_a_new_comment_is_refused_with_the_fix_and_never_its_text(
    probed: dict[str, Findings],
) -> None:
    [finding] = probed["new comment"]
    message = str(finding["message"])
    assert message.startswith("VL-1 a comment that is neither")
    assert "`// WORKAROUND(<issue id or upstream link>): <what and until when>`" in message
    assert "`// EXTERNAL(<system>): <what the external dependency requires>`" in message
    assert EXAMPLE in message
    assert PRIVATE_TEXT not in message


@pytest.mark.parametrize("name", ALLOWED)
def test_an_allowed_form_passes(probed: dict[str, Findings], name: str) -> None:
    assert probed[f"allowed {name}"] == []


@pytest.mark.parametrize("name", REFUSED)
def test_a_refused_form_is_found(probed: dict[str, Findings], name: str) -> None:
    assert probed[f"refused {name}"]


def test_the_note_forms_agree_with_the_python_check(probed: dict[str, Findings]) -> None:
    for index, case in enumerate(FORMS):
        assert (probed[f"form {index}"] == []) is case["allowed"], case["text"]


def test_an_ad_hoc_tag_is_named(probed: dict[str, Findings]) -> None:
    [finding] = probed["ad-hoc tag"]
    assert "an ad-hoc TODO note" in str(finding["message"])


def test_a_shebang_and_a_jsx_note_pass(probed: dict[str, Findings]) -> None:
    assert probed["shebang"] == []
    assert probed["jsx note"] == []


@pytest.mark.parametrize("path", OUTSIDE)
def test_generated_code_content_and_other_folders_are_outside_the_scope(
    probed: dict[str, Findings], path: str
) -> None:
    assert probed[f"outside {path}"] == []


def test_a_file_within_its_baseline_passes_and_one_more_line_fails(
    probed: dict[str, Findings],
) -> None:
    assert probed["within baseline"] == []
    over = probed["over baseline"]
    assert len(over) == BASELINED_LINES + 1
    budget = f"this file has {BASELINED_LINES + 1} comment lines"
    assert f"{budget} and its baseline allows {BASELINED_LINES}" in str(over[0]["message"])


def test_the_eslint_rule_mirrors_the_shared_form_check() -> None:
    mirrored = eslint_forms()
    assert mirrored == {
        "workaround": WORKAROUND_PATTERN.pattern,
        "external": EXTERNAL_PATTERN.pattern,
        "tags": list(ADHOC_TAGS),
        "phrases": list(ADHOC_PHRASES),
    }


@pytest.mark.parametrize("name", DOC_BLOCKS)
def test_a_doc_block_before_a_declaration_passes(probed: dict[str, Findings], name: str) -> None:
    assert probed[f"doc {name}"] == []


@pytest.mark.parametrize("name", STRAY_DOC_BLOCKS)
def test_a_doc_block_that_documents_nothing_is_a_comment(
    probed: dict[str, Findings], name: str
) -> None:
    code = STRAY_DOC_BLOCKS[name]
    doc_lines = [i + 1 for i, line in enumerate(code.splitlines()) if line.strip() == DOC.strip()]
    found_lines = {finding["line"] for finding in probed[f"stray {name}"]}
    assert doc_lines
    assert set(doc_lines) <= found_lines
