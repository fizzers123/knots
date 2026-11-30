"""Template parsing (ADR 0018, "The template language").

A template is literal text with ``{{ placeholders }}``: ``{{ cursor.since | iso8601 }}``,
``/actions/{{ action.id | segment }}``. A placeholder is a dotted reference with at most
one filter from the closed set ``plan.Filter``. Nothing is ever evaluated: no
expressions, no statements (``{% %}``), no comments (``{# #}``), no filter chains.

The roots a placeholder may name are those of ``plan.Placeholder``: ``params``, ``item``,
``cursor.since``, ``page.size``, ``action.id``, ``action.paramsType``, ``query.kind``,
``instance.<attribute>``, or one of the request's declared params. Which root is allowed
in which position (a path, a header, a source's read, an action) is the guardrail suite's
CG4.
"""

import re
from collections.abc import Collection

from pydantic import ValidationError

from vibesoar_connector_sdk.content.refusals import Guardrail, RefusalReason, Refusals
from vibesoar_connector_sdk.plan import (
    MAX_TEMPLATE_PARTS,
    Filter,
    LiteralPart,
    Placeholder,
    Template,
)

_PLACEHOLDER = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)
_INNER = re.compile(
    r"^\s*(?P<ref>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*"
    r"(?:\|\s*(?P<filter>[A-Za-z0-9_]+)\s*)?$"
)
_STRAY = ("{{", "}}", "{%", "%}", "{#", "#}")
_FIXED_ROOTS: dict[str, frozenset[str]] = {
    "cursor": frozenset({"since"}),
    "page": frozenset({"size"}),
    "action": frozenset({"id", "paramsType"}),
    "query": frozenset({"kind"}),
}
_OPEN_ROOTS = frozenset({"params", "item", "instance"})
ROOTS = frozenset({*_FIXED_ROOTS, *_OPEN_ROOTS})
"""The input roots of a placeholder (CG4); anything else must be a declared param."""
FILTERS = frozenset(f.value for f in Filter)


def parse_template(
    text: str, path: str, refusals: Refusals, *, declared: Collection[str] = ()
) -> Template | None:
    """The parsed template, or ``None`` with the refusals added at ``path``."""
    if not text:
        refusals.add(path, RefusalReason.TEMPLATE_EMPTY)
        return None
    parts: list[LiteralPart | Placeholder] = []
    position = 0
    failed = False
    for match in _PLACEHOLDER.finditer(text):
        if not _literal(text[position : match.start()], parts):
            failed = True
        placeholder = _placeholder(match.group(1), path, refusals, declared)
        if placeholder is None:
            failed = True
        else:
            parts.append(placeholder)
        position = match.end()
    if not _literal(text[position:], parts):
        failed = True
    if failed:
        if not any(r.path == path for r in refusals.items()):
            refusals.add(path, RefusalReason.TEMPLATE_SYNTAX)
        return None
    if len(parts) > MAX_TEMPLATE_PARTS:
        refusals.add(path, RefusalReason.TEMPLATE_SYNTAX)
        return None
    try:
        return Template(parts=tuple(parts))
    except ValidationError:
        refusals.add(path, RefusalReason.TEMPLATE_SYNTAX)
        return None


def _literal(text: str, parts: list[LiteralPart | Placeholder]) -> bool:
    if not text:
        return True
    if any(stray in text for stray in _STRAY):
        return False
    try:
        parts.append(LiteralPart(text=text))
    except ValidationError:
        return False
    return True


def _placeholder(
    inner: str, path: str, refusals: Refusals, declared: Collection[str]
) -> Placeholder | None:
    if inner.count("|") > 1:
        refusals.add(path, RefusalReason.FILTER_CHAIN, Guardrail.CG4)
        return None
    match = _INNER.match(inner)
    if match is None:
        refusals.add(path, RefusalReason.TEMPLATE_SYNTAX)
        return None
    ref = tuple(match.group("ref").split("."))
    filter_name = match.group("filter")
    if filter_name is not None and filter_name not in FILTERS:
        refusals.add(path, RefusalReason.FILTER_UNKNOWN, Guardrail.CG4)
        return None
    root, rest = ref[0], ref[1:]
    fixed = _FIXED_ROOTS.get(root)
    if fixed is not None and (len(rest) != 1 or rest[0] not in fixed):
        refusals.add(path, RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED, Guardrail.CG4)
        return None
    if root == "instance" and len(rest) != 1:
        refusals.add(path, RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED, Guardrail.CG4)
        return None
    if root not in ROOTS:
        if rest:
            refusals.add(path, RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED, Guardrail.CG4)
            return None
        if root not in declared:
            refusals.add(path, RefusalReason.PLACEHOLDER_NOT_DECLARED, Guardrail.CG4)
            return None
    try:
        return Placeholder(ref=ref, filter=Filter(filter_name) if filter_name else None)
    except ValidationError:
        refusals.add(path, RefusalReason.TEMPLATE_SYNTAX)
        return None
