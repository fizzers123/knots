import json
from pathlib import Path

import pytest

from vibesoar_lint.forms import is_allowed

FORMS = json.loads((Path(__file__).parent / "forms.json").read_text(encoding="utf-8"))
TYPE_IGNORE = "# type: " + "ignore[attr-defined]"
NOTE_CASES = [(case["text"], case["allowed"]) for case in FORMS]


def allowed(text: str, *, line: int = 5) -> bool:
    return is_allowed(text, line=line, column=0)


@pytest.mark.parametrize(("text", "expected"), NOTE_CASES)
def test_the_two_note_forms_are_the_only_free_comments(text: str, expected: bool) -> None:
    assert allowed(f"# {text}") is expected


@pytest.mark.parametrize(
    "pragma",
    [
        "# noqa: S603 the arguments are fixed",
        "# noqa: S603, S607 - git from PATH",
        "# ruff: noqa: E501 the golden file has long lines",
        "# pragma: no cover - checked is never empty here",
        "# fmt: skip  # aligned with the table above",
        "# SPDX-License-Identifier: Apache-2.0",
    ],
)
def test_a_tool_pragma_with_a_reason_is_allowed(pragma: str) -> None:
    assert allowed(pragma)


@pytest.mark.parametrize(
    "pragma",
    [
        "# noqa: S603",
        "# noqa",
        "# noqa: S603 -",
        "# noqa: S603 (the reason in parentheses)",
        "# pragma: no cover",
        "# fmt: skip",
        "# fmt: skip - aligned",
        "# fmt: off",
        TYPE_IGNORE,
        "# ruff: noqa",
    ],
)
def test_a_tool_pragma_without_a_reason_in_the_shared_spelling_is_refused(pragma: str) -> None:
    assert not allowed(pragma)


def test_a_shebang_is_allowed_only_as_the_first_line() -> None:
    assert is_allowed("#!/usr/bin/env python3", line=1, column=0)
    assert not allowed("#!/usr/bin/env python3")


def test_an_encoding_line_is_allowed_only_in_the_first_two_lines() -> None:
    assert allowed("# -*- coding: utf-8 -*-", line=2)
    assert not allowed("# -*- coding: utf-8 -*-", line=3)


def test_a_note_fits_one_line() -> None:
    assert allowed("# WORKAROUND(AN-075): the proxy drops a first request until its image 2.4")
    assert not allowed("#   and until its image 2.4 lands")
