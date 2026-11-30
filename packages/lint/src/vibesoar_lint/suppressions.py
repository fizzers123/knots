"""Inline suppressions in Python (AN-077): a suppression names exactly the rules it silences.

A ``# noqa`` without a code, or a file-wide ``# ruff: noqa`` without one, silences every ruff
rule on its line or in its file, so any new finding there passes unseen. VL-1 refuses it
whatever the file's baseline allows. A suppression that names its rules is counted per rule,
and ``make lint`` prints the counts, so a growing number shows in review. A suppression is
never added to make an existing finding pass: the finding's fix is the instruction.
"""

import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Final

from vibesoar_lint.comments import Comment

CODES: Final = r"[A-Z]+[0-9]+(?:\s*,\s*[A-Z]+[0-9]+|\s+[A-Z]+[0-9]+(?![A-Za-z]))*"
LINE_SUPPRESSION: Final = re.compile(rf"#\s*(?i:noqa)(?![\w-])(?:\s*:\s*(?P<codes>{CODES})?)?")
FILE_SUPPRESSION: Final = re.compile(
    rf"#\s*(?i:ruff|flake8)\s*:\s*(?i:noqa)(?![\w-])(?:\s*:\s*(?P<codes>{CODES})?)?"
)
CODE_SEPARATOR: Final = re.compile(r"[\s,]+")


@dataclass(frozen=True)
class Suppression:
    line: int
    codes: tuple[str, ...]
    file_wide: bool

    @property
    def names_a_rule(self) -> bool:
        return bool(self.codes)


def codes_of(match: re.Match[str]) -> tuple[str, ...]:
    named = match.group("codes")
    return tuple(CODE_SEPARATOR.split(named.strip())) if named else ()


def suppression_of(comment: Comment) -> Suppression | None:
    file_wide = FILE_SUPPRESSION.search(comment.text)
    if file_wide is not None:
        return Suppression(comment.line, codes_of(file_wide), file_wide=True)
    on_the_line = LINE_SUPPRESSION.search(comment.text)
    if on_the_line is not None:
        return Suppression(comment.line, codes_of(on_the_line), file_wide=False)
    return None


def suppressions_in(comments: Iterable[Comment]) -> list[Suppression]:
    return [found for comment in comments if (found := suppression_of(comment)) is not None]


def unnamed(suppressions: Iterable[Suppression]) -> Iterator[Suppression]:
    return (found for found in suppressions if not found.names_a_rule)


def counts_per_rule(suppressions: Iterable[Suppression]) -> Counter[str]:
    return Counter(code for found in suppressions for code in found.codes)
