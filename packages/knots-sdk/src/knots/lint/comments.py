"""The allowed comment forms (the user's decision 2 of 2026-11-23), shared by the content
rule KL-33 and the repository rule VL-1 (AN-075): a comment is allowed only for a
workaround or to describe an external dependency, and a suppression must name its rule and
give a reason. Pure and standard library only, so VL-1 can import it; the patterns'
``pattern`` text is what an ESLint mirror copies.

Where a line may stand (a shebang, an encoding line, a licence header, a coverage pragma)
is each caller's own rule; this module only reads the text of one comment."""

import re
from enum import StrEnum
from typing import Final

__all__ = [
    "ADHOC_PHRASES",
    "ADHOC_TAGS",
    "EXTERNAL_PATTERN",
    "SUPPRESSION_PATTERN",
    "WORKAROUND_PATTERN",
    "CommentForm",
    "adhoc_tags",
    "allowed_form",
]


class CommentForm(StrEnum):
    WORKAROUND = "workaround"
    """``# WORKAROUND(<issue id or upstream link>): <what and until when>``"""
    EXTERNAL = "external"
    """``# EXTERNAL(<system>): <what the external dependency requires>``"""
    SUPPRESSION = "suppression"
    """``# noqa: <CODE>[, <CODE>...] <reason>``: the rule it names and why."""


WORKAROUND_PATTERN: Final = re.compile(r"# WORKAROUND\([^()\s]+\): \S.*")
EXTERNAL_PATTERN: Final = re.compile(r"# EXTERNAL\([^()\s][^()]*\): \S.*")
SUPPRESSION_PATTERN: Final = re.compile(
    r"# noqa: [A-Z]+[0-9]+(?:, ?[A-Z]+[0-9]+)* (?:- )?[A-Za-z].*"
)
FORMS: Final = (
    (CommentForm.WORKAROUND, WORKAROUND_PATTERN),
    (CommentForm.EXTERNAL, EXTERNAL_PATTERN),
    (CommentForm.SUPPRESSION, SUPPRESSION_PATTERN),
)

ADHOC_TAGS: Final = ("TODO", "FIXME", "HACK", "XXX")
"""Refused everywhere, inside an allowed form too: a tag is a note to someone, not code."""
ADHOC_PHRASES: Final = ("for now", "temporary")
"""Refused by name outside the allowed forms; a WORKAROUND says until when instead."""

_TAG: Final = re.compile(r"\b(" + "|".join(ADHOC_TAGS) + r")\b")
_PHRASE: Final = re.compile(r"\b(" + "|".join(ADHOC_PHRASES) + r")\b", re.IGNORECASE)


def allowed_form(comment: str) -> CommentForm | None:
    """The allowed form ``comment`` (one comment's text, ``#`` included, without the line
    break) has, or ``None``. A form with an ad-hoc tag in it is not allowed."""
    text = comment.rstrip()
    if _TAG.search(text):
        return None
    for form, pattern in FORMS:
        if pattern.fullmatch(text):
            return form
    return None


def adhoc_tags(comment: str) -> tuple[str, ...]:
    """The ad-hoc tags and phrases ``comment`` holds, as this module spells them, in the
    order of :data:`ADHOC_TAGS` then :data:`ADHOC_PHRASES`. They are fixed words, so a
    message may name them."""
    tags = {match.group(1) for match in _TAG.finditer(comment)}
    phrases = {match.group(1).lower() for match in _PHRASE.finditer(comment)}
    return tuple(t for t in ADHOC_TAGS if t in tags) + tuple(
        p for p in ADHOC_PHRASES if p in phrases
    )
