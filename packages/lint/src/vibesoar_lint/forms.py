import re
from typing import Final

from knots.lint.comments import adhoc_tags, allowed_form

REASON: Final = r" (?:- )?[A-Za-z].*"
RULE_CODES: Final = r"[A-Z]+[0-9]+(?:, ?[A-Z]+[0-9]+)*"
TOOL_PRAGMAS: Final = (
    re.compile(rf"# ruff: noqa: {RULE_CODES}{REASON}"),
    re.compile(rf"# pragma: no cover{REASON}"),
    re.compile(r"# fmt: skip  # [A-Za-z].*"),
    re.compile(r"# SPDX-(?:License-Identifier|FileCopyrightText): \S.*"),
)
SHEBANG: Final = "#!"
ENCODING_LINES: Final = 2
ENCODING: Final = re.compile(r"#.*?coding[:=][ \t]*[-\w.]+.*")


def ad_hoc_tag(text: str) -> str | None:
    found = adhoc_tags(text)
    return found[0] if found else None


def is_allowed(text: str, *, line: int, column: int) -> bool:
    comment = text.rstrip()
    if line == 1 and column == 0 and comment.startswith(SHEBANG):
        return True
    if adhoc_tags(comment):
        return False
    if allowed_form(comment) is not None:
        return True
    if line <= ENCODING_LINES and ENCODING.fullmatch(comment):
        return True
    return any(pragma.fullmatch(comment) for pragma in TOOL_PRAGMAS)
