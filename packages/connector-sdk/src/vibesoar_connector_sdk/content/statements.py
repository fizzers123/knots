"""The template check of named statements (LY-032, ADR 0019 section 8, LAYERS L15, LY-T10).

A statement of a connector definition (``requests.<name>.statements.<template>``) is a
hunt or baseline template over the bank's lakehouse. It is content behind four-eyes and
owner approval, and this check is what the sync, the compiler and every loading process
run on it (``check_statement``). It is a **tokenizer with an allowlist**, not a SQL
parser: anything it does not know is refused.

A statement passes only if it is:

- **exactly one ``SELECT``**: the first token is ``SELECT`` and no other ``SELECT``,
  ``WITH``, ``UNION`` or statement keyword (``INSERT``, ``DROP``, ``GRANT``, ``SET``,
  ``USE``, ``CALL``, ``EXECUTE`` ...) appears (``statement_not_one_select``,
  ``statement_keyword_not_allowed``);
- **without ``;``** (``statement_separator``) and without comments
  (``statement_comment``);
- **without literal values**: no string, quoted identifier or backtick, and no number
  except the fraction of a percentile (``percentile_disc(0.9)``) (``statement_literal``);
  every value is a named parameter ``:name`` of the statement (``statement_parameter_
  not_declared``), and every declared parameter is used (``statement_parameter_unused``);
  no other placeholder syntax (``{{``, ``${``, ``?``, ``%s``) and no character outside the
  allowlist (``statement_character_not_allowed``);
- **only over its declared views**: every ``FROM`` and ``JOIN`` names a declared
  ``<catalog>.<schema>.<view>``, and every declared view is read
  (``statement_view_not_declared``, ``statement_view_unused``); views are combined only
  with ``JOIN``: a ``,`` table list is refused whatever it names
  (``statement_view_not_declared``), and a view is followed only by an optional alias and
  the next join or clause, never by time travel (``VERSION AS OF``, ``TIMESTAMP AS OF``,
  which would read rows retention purged, LY-T12), ``TABLESAMPLE`` or anything else
  (``statement_keyword_not_allowed``; the ``@v`` suffix is a character outside the
  allowlist). A dotted column (``a.b.c.col``) names a column of a ``FROM`` entry and
  reads nothing else;
- **calling only allowed functions** (aggregates, percentiles, ``date_trunc``,
  ``coalesce`` ...; never ``secret``, ``read_files``, ``http_request``, ``ai_query`` or a
  table-valued function) (``statement_function_not_allowed``).

Refusals carry the statement's schema path and a reason code, never the text.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from vibesoar_connector_sdk.content.refusals import Guardrail, RefusalReason

KEYWORDS_NOT_ALLOWED: Final = frozenset(
    {
        "alter", "analyze", "begin", "cache", "call", "clone", "comment", "commit", "copy",
        "create", "declare", "delete", "describe", "drop", "except", "exec", "execute",
        "explain", "grant", "identifier", "insert", "intersect", "into", "lateral", "load",
        "merge", "minus", "msck", "optimize", "options", "refresh", "repair", "replace",
        "reset", "restore", "revoke", "rollback", "set", "show", "stream", "table",
        "tblproperties", "truncate", "uncache", "union", "update", "use", "vacuum", "values",
        "with", "window",
    }
)  # fmt: skip  # several words per line, packed by hand for review
"""Identifiers that would make it more than one ``SELECT`` over the declared views."""
SQL_WORDS: Final = frozenset(
    {
        "all", "and", "as", "asc", "between", "by", "case", "desc", "distinct", "else",
        "end", "first", "from", "group", "having", "in", "inner", "is", "join", "last",
        "left", "not", "null", "nulls", "on", "or", "order", "over", "partition", "right",
        "select", "then", "when", "where", "within",
    }
)  # fmt: skip  # several words per line, packed by hand for review
"""Keywords of the allowed shape; one of them before ``(`` is not a function call."""
FUNCTIONS: Final = frozenset(
    {
        "abs", "approx_count_distinct", "avg", "coalesce", "count", "date_trunc", "lower",
        "max", "min", "percentile_cont", "percentile_disc", "sum", "to_date", "upper",
    }
)  # fmt: skip  # several words per line, packed by hand for review
"""Functions a statement may call: aggregates and pure scalar functions."""
NUMBER_FUNCTIONS: Final = frozenset({"percentile_cont", "percentile_disc"})
"""The only places a number may stand: the fraction of a percentile."""
FROM_WORDS: Final = frozenset({"from", "join"})
AFTER_VIEW: Final = frozenset(
    {
        "anti", "cross", "full", "group", "having", "inner", "join", "left", "limit", "on",
        "order", "outer", "qualify", "right", "semi", "where",
    }
)  # fmt: skip  # several words per line, packed by hand for review
"""What may follow a view and its optional alias: the next join or clause, or the end.
Anything else (a ``,`` table list, ``VERSION AS OF`` / ``TIMESTAMP AS OF`` time travel,
``TABLESAMPLE``, a column alias list) is refused (LY-T10, LY-T12)."""
FROM_CLAUSE_END: Final = frozenset({"group", "having", "limit", "order", "qualify", "where"})
"""Clauses that end a ``FROM`` clause: a ``,`` after them is no longer a table list."""
TIME_TRAVEL: Final = frozenset({"of", "tablesample", "timestamp", "version"})
"""Never right after a view: time travel reads rows retention purged (LY-T12)."""

_TOKEN = re.compile(
    r"""
    (?P<space>\s+)
  | (?P<comment>--|/\*|\*/|\#)
  | (?P<quote>['"`])
  | (?P<separator>;)
  | (?P<interpolation>\{|\}|\$|\?|%|\\)
  | (?P<cast>::)
  | (?P<param>:[a-z][a-z0-9_]{0,63}(?![A-Za-z0-9_]))
  | (?P<number>\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?![A-Za-z_]))
  | (?P<word>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<op><=|>=|<>|!=|[(),.*=<>+\-/])
    """,
    re.VERBOSE,
)


class StatementReason(StrEnum):
    """The statement check's refusals (codes of ``RefusalReason``)."""

    NOT_ONE_SELECT = RefusalReason.STATEMENT_NOT_ONE_SELECT.value
    SEPARATOR = RefusalReason.STATEMENT_SEPARATOR.value
    COMMENT = RefusalReason.STATEMENT_COMMENT.value
    LITERAL = RefusalReason.STATEMENT_LITERAL.value
    INTERPOLATION = RefusalReason.STATEMENT_INTERPOLATION.value
    CHARACTER = RefusalReason.STATEMENT_CHARACTER_NOT_ALLOWED.value
    KEYWORD = RefusalReason.STATEMENT_KEYWORD_NOT_ALLOWED.value
    FUNCTION = RefusalReason.STATEMENT_FUNCTION_NOT_ALLOWED.value
    VIEW_NOT_DECLARED = RefusalReason.STATEMENT_VIEW_NOT_DECLARED.value
    VIEW_UNUSED = RefusalReason.STATEMENT_VIEW_UNUSED.value
    PARAMETER_NOT_DECLARED = RefusalReason.STATEMENT_PARAMETER_NOT_DECLARED.value
    PARAMETER_UNUSED = RefusalReason.STATEMENT_PARAMETER_UNUSED.value


GUARDRAILS: Final[dict[StatementReason, Guardrail]] = {
    StatementReason.NOT_ONE_SELECT: Guardrail.CG7,
    StatementReason.KEYWORD: Guardrail.CG7,
    StatementReason.FUNCTION: Guardrail.CG7,
    StatementReason.VIEW_NOT_DECLARED: Guardrail.CG7,
    StatementReason.VIEW_UNUSED: Guardrail.CG7,
}
"""Reasons that are about what the statement reads (CG7); the rest are about its inputs
(CG4: named parameters only)."""


@dataclass(frozen=True, slots=True)
class Token:
    kind: str
    text: str

    @property
    def word(self) -> str:
        return self.text.lower() if self.kind == "word" else ""


@dataclass(frozen=True, slots=True)
class StatementRefusal:
    """Where in the statement (``text``, ``views``, ``parameters``) and why."""

    field: str
    reason: StatementReason

    @property
    def refusal_reason(self) -> RefusalReason:
        return RefusalReason(self.reason.value)

    @property
    def guardrail(self) -> Guardrail:
        return GUARDRAILS.get(self.reason, Guardrail.CG4)


class _Refused(Exception):  # noqa: N818 - a refusal, carried as its reason
    def __init__(self, reason: StatementReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


_LEXICAL: Final[dict[str, StatementReason]] = {
    "comment": StatementReason.COMMENT,
    "quote": StatementReason.LITERAL,
    "separator": StatementReason.SEPARATOR,
    "interpolation": StatementReason.INTERPOLATION,
    "cast": StatementReason.CHARACTER,
}


def tokenize(text: str) -> list[Token]:
    """The tokens of a statement; ``_Refused`` at the first token the allowlist lacks."""
    if not text.isascii():
        raise _Refused(StatementReason.CHARACTER)
    tokens: list[Token] = []
    position = 0
    while position < len(text):
        match = _TOKEN.match(text, position)
        if match is None or match.lastgroup is None:
            raise _Refused(StatementReason.CHARACTER)
        kind = match.lastgroup
        if kind in _LEXICAL:
            raise _Refused(_LEXICAL[kind])
        if kind != "space":
            tokens.append(Token(kind, match.group()))
        position = match.end()
    return tokens


def _dotted(tokens: Sequence[Token], start: int) -> tuple[str, int]:
    """``a.b.c`` from ``start``: the name in lowercase and the index after it."""
    parts: list[str] = []
    index = start
    while index < len(tokens) and tokens[index].kind == "word":
        parts.append(tokens[index].word)
        index += 1
        if index < len(tokens) and tokens[index].text == ".":
            index += 1
            continue
        break
    return ".".join(parts), index


def _check_after_view(tokens: Sequence[Token], after: int) -> None:
    """A view is followed by an optional alias (``AS a`` or ``a``), then by the next join
    or clause (:data:`AFTER_VIEW`) or the end; a ``,`` is a table list."""
    index = after
    if index < len(tokens) and tokens[index].word == "as":
        index += 1
        if index >= len(tokens) or tokens[index].kind != "word":
            raise _Refused(StatementReason.KEYWORD)
    if index < len(tokens) and tokens[index].word in TIME_TRAVEL:
        raise _Refused(StatementReason.KEYWORD)
    names_an_alias = (
        index < len(tokens)
        and tokens[index].kind == "word"
        and tokens[index].word not in AFTER_VIEW
        and tokens[index].word not in SQL_WORDS
    )
    if names_an_alias:
        index += 1
    if index >= len(tokens):
        return
    following = tokens[index]
    if following.text == ",":
        raise _Refused(StatementReason.VIEW_NOT_DECLARED)
    if following.word in TIME_TRAVEL or following.word not in AFTER_VIEW:
        raise _Refused(StatementReason.KEYWORD)


def _check_shape(tokens: Sequence[Token], views: frozenset[str]) -> tuple[set[str], set[str]]:
    """One ``SELECT`` over declared views with allowed functions and no literal; returns
    the views read and the parameters used. A ``FROM`` clause names its views only through
    ``JOIN``: a ``,`` at its level is a table list and refused, whatever it names."""
    if not tokens or tokens[0].word != "select":
        raise _Refused(StatementReason.NOT_ONE_SELECT)
    read: set[str] = set()
    used: set[str] = set()
    depth = 0
    from_depth: int | None = None
    index = 0
    while index < len(tokens):
        token = tokens[index]
        following = tokens[index + 1] if index + 1 < len(tokens) else None
        word = token.word
        if token.text == "(":
            depth += 1
        elif token.text == ")":
            depth -= 1
            if from_depth is not None and depth < from_depth:
                from_depth = None
        elif token.text == "," and from_depth is not None and depth == from_depth:
            raise _Refused(StatementReason.VIEW_NOT_DECLARED)
        elif word in FROM_CLAUSE_END and depth == from_depth:
            from_depth = None
        as_of_time_travel = word == "of" and index > 0 and tokens[index - 1].word == "as"
        if as_of_time_travel:
            raise _Refused(StatementReason.KEYWORD)
        if token.kind == "param":
            used.add(token.text[1:])
        elif token.kind == "number":
            previous = tokens[index - 2] if index >= 2 else None
            in_percentile = (
                previous is not None
                and previous.word in NUMBER_FUNCTIONS
                and tokens[index - 1].text == "("
                and following is not None
                and following.text == ")"
            )
            if not in_percentile:
                raise _Refused(StatementReason.LITERAL)
        elif word == "select" and index > 0:
            raise _Refused(StatementReason.NOT_ONE_SELECT)
        elif word in KEYWORDS_NOT_ALLOWED:
            raise _Refused(StatementReason.KEYWORD)
        elif word in FROM_WORDS:
            name, after = _dotted(tokens, index + 1)
            if name.count(".") != 2:
                raise _Refused(StatementReason.VIEW_NOT_DECLARED)
            if name not in views:
                raise _Refused(StatementReason.VIEW_NOT_DECLARED)
            if after < len(tokens) and tokens[after].text == "(":
                raise _Refused(StatementReason.FUNCTION)
            _check_after_view(tokens, after)
            from_depth = depth
            read.add(name)
            index = after
            continue
        elif (
            token.kind == "word"
            and following is not None
            and following.text == "("
            and word not in SQL_WORDS
            and word not in FUNCTIONS
        ):
            raise _Refused(StatementReason.FUNCTION)
        index += 1
    return read, used


def check_statement(
    text: str, views: Iterable[str], parameters: Iterable[str]
) -> list[StatementRefusal]:
    """Every refusal of one statement (empty: it passes). ``views`` are its declared
    ``<catalog>.<schema>.<view>`` names, ``parameters`` its declared parameter names."""
    declared_views = frozenset(view.lower() for view in views)
    declared = frozenset(parameters)
    try:
        tokens = tokenize(text)
        read, used = _check_shape(tokens, declared_views)
    except _Refused as refused:
        return [StatementRefusal("text", refused.reason)]
    found: list[StatementRefusal] = []
    if used - declared:
        found.append(StatementRefusal("text", StatementReason.PARAMETER_NOT_DECLARED))
    if declared - used:
        found.append(StatementRefusal("parameters", StatementReason.PARAMETER_UNUSED))
    if declared_views - read:
        found.append(StatementRefusal("views", StatementReason.VIEW_UNUSED))
    return found


__all__ = [
    "FUNCTIONS",
    "KEYWORDS_NOT_ALLOWED",
    "StatementReason",
    "StatementRefusal",
    "check_statement",
    "tokenize",
]
