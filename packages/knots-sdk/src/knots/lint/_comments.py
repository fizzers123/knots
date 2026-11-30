"""KL-33 (warning): a comment in content, except for a workaround or an external dependency
(AN-082, the user's decision 2 of 2026-11-23). Code says what it does through names; a
comment is the exception, in one of the forms of :mod:`knots.lint.comments`.

Python is read with ``tokenize``, so a ``#`` inside a string is never a comment; markdown
cells are documentation and are not read, and neither are docstrings. The comments of a
YAML file come from its front end (:mod:`knots.lint._yaml`), because the parser drops them.
A message names the form or the ad-hoc tag that is wrong, never the comment's text."""

import re
import tokenize
from collections.abc import Iterator
from typing import Final

from knots.lint import _paved as p
from knots.lint._model import YAML_KINDS, Content, ContentKind, Hit, Location, Rule, Severity
from knots.lint._walk import parsed_units
from knots.lint.comments import CommentForm, adhoc_tags, allowed_form

COMMENT: Final = "KL-33"
EVERY_KIND: Final = frozenset(ContentKind)

SHEBANG_LINE: Final = 1
ENCODING_LINES: Final = frozenset({1, 2})
ENCODING: Final = re.compile(r"^#.*?coding[:=][ \t]*[-\w.]+")
"""PEP 263: the encoding declaration, a line of its own on line 1 or 2 of a script."""

NOT_ALLOWED: Final = "a comment that is neither a workaround nor an external dependency"
WORKAROUND_SHAPE: Final = (
    "a WORKAROUND comment not in the form # WORKAROUND(<reference>): <what and until when>"
)
EXTERNAL_SHAPE: Final = (
    "an EXTERNAL comment not in the form # EXTERNAL(<system>): <what it requires>"
)
SUPPRESSION_SHAPE: Final = "a suppression that does not name its rule code and give a reason"
SUPPRESSION_IN_YAML: Final = "a suppression in YAML, which no tool reads"


def check(content: Content) -> list[Hit]:
    if content.kind in YAML_KINDS:
        return list(_yaml_hits(content))
    return list(_python_hits(content))


def _python_hits(content: Content) -> Iterator[Hit]:
    script = content.kind is ContentKind.ACTION_SCRIPT
    for unit in parsed_units(content):
        for line, column, text in _python_comments(unit.source):
            if script and column == 0 and _script_header(line, text):
                continue
            message = refusal(text, suppression_allowed=True)
            if message is not None:
                yield Hit(COMMENT, Location(unit.cell, line), message)


def _yaml_hits(content: Content) -> Iterator[Hit]:
    for comment in content.yaml_comments or ():
        message = refusal(comment.text, suppression_allowed=False)
        if message is not None:
            yield Hit(COMMENT, Location(line=comment.line), message)


def _python_comments(source: str) -> list[tuple[int, int, str]]:
    lines = iter(source.splitlines(keepends=True))
    try:
        return [
            (token.start[0], token.start[1], token.string)
            for token in tokenize.generate_tokens(lambda: next(lines, ""))
            if token.type == tokenize.COMMENT
        ]
    except (tokenize.TokenError, SyntaxError):
        return []


def _script_header(line: int, text: str) -> bool:
    if line == SHEBANG_LINE and text.startswith("#!"):
        return True
    return line in ENCODING_LINES and ENCODING.match(text) is not None


def refusal(text: str, *, suppression_allowed: bool) -> str | None:
    """What is wrong with one comment, or ``None`` when it is in an allowed form."""
    form = allowed_form(text)
    if form is CommentForm.SUPPRESSION and not suppression_allowed:
        return SUPPRESSION_IN_YAML
    if form is not None:
        return None
    tags = adhoc_tags(text)
    if tags:
        named = ", ".join(tags)
        return f"a comment with the ad-hoc tag {named}: a note belongs in a ticket"
    head = text.lstrip("#").lstrip()
    if head.startswith("WORKAROUND"):
        return WORKAROUND_SHAPE
    if head.startswith("EXTERNAL"):
        return EXTERNAL_SHAPE
    if head.startswith("noqa"):
        return SUPPRESSION_IN_YAML if not suppression_allowed else SUPPRESSION_SHAPE
    return NOT_ALLOWED


TAXII_EXAMPLE: Final = "capabilities/detection/silver/silver-taxii-cti.ipynb"

BAD_CODE: Final = (
    p.SILVER_HEAD + "    # TODO: drop the informational ones for now\n"
    '    knots.emit("silver.signals", alert)\n'
)
GOOD_CODE: Final = (
    p.SILVER_HEAD + "    # EXTERNAL(Defender XDR): an alert names its entities in evidence\n"
    '    knots.emit("silver.signals", alert)\n'
)

RULE: Final = Rule(
    id=COMMENT,
    source="AN-082",
    severity=Severity.WARNING,
    title="A comment that is not a workaround or an external dependency",
    applies_to=EVERY_KIND,
    fix=(
        "Say it in the code instead: name what the comment explains (extract a function, "
        "or give the value a named variable), and put the explanation of a notebook in "
        "its markdown cell, of a script in its docstring, of a playbook in its "
        "description and step titles. A comment stays only for a workaround, "
        "# WORKAROUND(<issue id or link>): <what and until when>, or an external "
        "dependency, # EXTERNAL(<system>): <what it requires>; in Python a suppression "
        "names its code and a reason, # noqa: <CODE> <reason>. A TODO, FIXME, HACK or "
        "XXX, a 'for now' or a 'temporary' is a ticket, not a comment."
    ),
    example=TAXII_EXAMPLE,
    script_example=p.SCRIPT_EXAMPLE,
    why=(
        "The code has to be clear on its own, for the model and for the four-eyes review "
        "of a promotion: a comment goes stale while the code it explains changes, and "
        "an ad-hoc note is a promise nobody tracks. The exceptions are what the code "
        "cannot say: a workaround with its reference and end, and what an external "
        "system requires. Read with tokenize (a # in a string is not a comment); "
        "markdown cells and docstrings are documentation and are not read; a shebang and "
        "an encoding line pass on lines 1 and 2 of a script. A # noqa: <CODE> <reason> "
        "line counts as a suppression, not as a comment; whether a noqa silences a "
        "finding is KL-20's business, and KL-20 says to rewrite the line instead. A "
        "warning, never blocking: a comment is not a security finding, and a bank's own "
        "rule cannot raise it (a bank rule only adds BL-<n> findings)."
    ),
    origin=(
        "AN-082 (the user's decision 2 of 2026-11-23); the allowed forms are VL-1's "
        "(AN-075), knots.lint.comments"
    ),
    bad=p.silver(BAD_CODE),
    good=p.silver(GOOD_CODE),
)
