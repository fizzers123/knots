import ast
import io
import tokenize
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import StrEnum

from vibesoar_lint.docstrings import stray_strings
from vibesoar_lint.forms import ad_hoc_tag, is_allowed


class RefusalKind(StrEnum):
    COMMENT = "comment"
    STRAY_STRING = "stray string"
    AD_HOC_TAG = "ad-hoc tag"


@dataclass(frozen=True)
class Refusal:
    line: int
    lines: int
    kind: RefusalKind
    tag: str | None = None


class UnreadableSourceError(ValueError):
    pass


@dataclass(frozen=True)
class Comment:
    line: int
    column: int
    text: str


def python_comments(path: str, source: bytes) -> list[Comment]:
    """Every comment of a Python file, found by tokenize, so a ``#`` in a string is none."""
    try:
        return [
            Comment(token.start[0], token.start[1], token.string)
            for token in tokenize.tokenize(io.BytesIO(source).readline)
            if token.type == tokenize.COMMENT
        ]
    except (tokenize.TokenError, SyntaxError) as error:
        raise UnreadableSourceError(path) from error


def comment_refusals(comments: Iterable[Comment]) -> Iterator[Refusal]:
    for comment in comments:
        if not is_allowed(comment.text, line=comment.line, column=comment.column):
            tag = ad_hoc_tag(comment.text)
            kind = RefusalKind.COMMENT if tag is None else RefusalKind.AD_HOC_TAG
            yield Refusal(comment.line, 1, kind, tag)


def stray_string_refusals(tree: ast.Module) -> Iterator[Refusal]:
    for node in stray_strings(tree):
        end = node.end_lineno or node.lineno
        yield Refusal(node.lineno, end - node.lineno + 1, RefusalKind.STRAY_STRING)


def parse(path: str, source: bytes) -> ast.Module:
    try:
        return ast.parse(source, filename=path)
    except (SyntaxError, ValueError) as error:
        raise UnreadableSourceError(path) from error


def refusals_in(comments: Iterable[Comment], tree: ast.Module) -> list[Refusal]:
    found = [*comment_refusals(comments), *stray_string_refusals(tree)]
    return sorted(found, key=lambda refusal: refusal.line)


def python_refusals(path: str, source: bytes, tree: ast.Module) -> list[Refusal]:
    return refusals_in(python_comments(path, source), tree)


def counted_lines(refusals: list[Refusal]) -> int:
    return sum(refusal.lines for refusal in refusals)
