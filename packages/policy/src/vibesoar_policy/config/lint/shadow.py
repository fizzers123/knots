"""The shadow report of a ``lint`` version (AN-074): the candidate over PROD's content.

A ``lint`` version decides no access and no signal, so it has no window of decisions to
shadow (the gate's ``shadow`` check is waived, ``NO_SHADOW_WINDOW``). Its shadow is a
report instead: every content item that runs in PROD (a notebook, a legacy flow, a
connector's action script) is linted once with PROD's bank rules and once with the
candidate's, and the report counts the bank findings of each, per item and severity.

The report is part of the impact report (``diff_report(..., extra_lines=...)``), after the
structural diff, area ``lint_shadow``:

- ``content.<kind>.<item>.<severity>``: the item's count with PROD's rules (``before``) and
  the candidate's (``after``), where they differ; more is ``narrower`` (less may be
  promoted), fewer ``wider``;
- ``totals.<severity>``: the same over every item.

The report also records what it read (``ShadowCoverage``, the impact report's
``shadowCoverage``): per content kind the items read and the items it could not cover,
with why (:class:`NotCovered`, never silently left out), and the digest of the content set
(:func:`content_digest`: the kind, id and content hash of every item). At promotion the
pipeline reads PROD's content set again and the gate refuses ``impact_stale`` when its
digest differs: a report on content PROD no longer runs is never promoted.

So the promoter confirms (``impact_reviewed``) and the owner approves the report's hash,
which holds these lines, before the version may be promoted. The lines carry content ids
(code: a flow id, a connector id and action name) and counts only, never a finding's
location, a matched literal or any other value of the content. The KNOTS rules are not
counted: a version cannot change them. More than ``MAX_SHADOW_ITEMS`` items is refused
(:class:`ShadowTooLargeError`), never cut short, so the gate has no report to count.
"""

import hashlib
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from knots.lint import Content, ContentKind, RuleSet, Severity
from knots.lint.bank import METADATA_KINDS, PYTHON_KINDS

from vibesoar_contracts.config import (
    ImpactArea,
    ImpactDiffLine,
    ImpactDirection,
    ShadowCoverage,
    ShadowCoverageKind,
)
from vibesoar_policy.config.lint.compiled import CompiledLint
from vibesoar_policy.config.lint.vocabulary import MAX_SHADOW_ITEMS

ITEM_ID: Final = re.compile(r"^[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,2}$")
"""A content id: ``silver-defender-xdr``, ``cmdb-service-context``,
``defender-endpoint.endpoint_isolate``. Ids are code, never a record value."""
SEVERITIES: Final = (Severity.BLOCKING, Severity.WARNING)
SHA256: Final = re.compile(r"^[0-9a-f]{64}$")
READ_KINDS: Final = tuple(kind for kind in ContentKind if kind in PYTHON_KINDS | METADATA_KINDS)
"""The content kinds a bank rule reads; the coverage lists each, read or not."""


class ShadowTooLargeError(ValueError):
    """More content items than the report may read: refused, fail closed."""


@dataclass(frozen=True)
class ShadowItem:
    item_id: str
    content: Content
    content_sha256: str
    """SHA-256 of the item's bytes as read (the content set's digest)."""

    def __post_init__(self) -> None:
        if not ITEM_ID.fullmatch(self.item_id):
            msg = "a shadow item is named by a content id"
            raise ValueError(msg)
        if not SHA256.fullmatch(self.content_sha256):
            msg = "a shadow item carries the SHA-256 of its bytes"
            raise ValueError(msg)


@dataclass(frozen=True)
class NotCovered:
    """PROD items of one kind the report could not read, and why (a reason code)."""

    kind: str
    count: int
    reason: str


def content_digest(entries: Iterable[tuple[str, str, str]]) -> str:
    """The digest of a content set: ``(kind, id, content SHA-256)`` of every item, sorted,
    one line each. Any item added, removed or changed changes it."""
    lines = sorted(f"{kind}\0{item_id}\0{sha}\n" for kind, item_id, sha in entries)
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def digest_of(items: Sequence[ShadowItem]) -> str:
    return content_digest((i.content.kind.value, i.item_id, i.content_sha256) for i in items)


def coverage_of(
    items: Sequence[ShadowItem], not_covered: Sequence[NotCovered] = ()
) -> ShadowCoverage:
    gaps = {gap.kind: gap for gap in not_covered}
    kinds = [kind.value for kind in READ_KINDS]
    kinds.extend(kind for kind in sorted(gaps) if kind not in kinds)
    return ShadowCoverage(
        content_digest=digest_of(items),
        kinds=[
            ShadowCoverageKind(
                kind=kind,
                read=sum(1 for item in items if item.content.kind.value == kind),
                not_covered=gaps[kind].count if kind in gaps else 0,
                reason=gaps[kind].reason if kind in gaps else None,
            )
            for kind in kinds
        ],
    )


@dataclass(frozen=True)
class ItemCounts:
    item_id: str
    kind: str
    prod: tuple[int, int]
    """Blocking and warning findings of PROD's bank rules."""
    candidate: tuple[int, int]
    """Blocking and warning findings of the candidate's bank rules."""

    @property
    def added(self) -> int:
        return sum(self.candidate) - sum(self.prod)


def _counts(rules: RuleSet, content: Content) -> tuple[int, int]:
    found = rules.run(content)
    blocking = sum(1 for f in found if f.severity is Severity.BLOCKING)
    return blocking, len(found) - blocking


def _direction(before: int, after: int) -> ImpactDirection:
    return ImpactDirection.NARROWER if after > before else ImpactDirection.WIDER


@dataclass(frozen=True)
class ShadowReport:
    items: tuple[ItemCounts, ...]
    coverage: ShadowCoverage

    def totals(self) -> tuple[tuple[int, int], tuple[int, int]]:
        prod = tuple(sum(item.prod[i] for item in self.items) for i in range(2))
        candidate = tuple(sum(item.candidate[i] for item in self.items) for i in range(2))
        return (prod[0], prod[1]), (candidate[0], candidate[1])

    def lines(self) -> list[ImpactDiffLine]:
        lines: list[ImpactDiffLine] = []
        for item in self.items:
            for index, severity in enumerate(SEVERITIES):
                before, after = item.prod[index], item.candidate[index]
                if before != after:
                    lines.append(
                        _shadow_line(
                            f"content.{item.kind}.{item.item_id}.{severity.value}", before, after
                        )
                    )
        prod, candidate = self.totals()
        for index, severity in enumerate(SEVERITIES):
            if prod[index] != candidate[index]:
                lines.append(
                    _shadow_line(f"totals.{severity.value}", prod[index], candidate[index])
                )
        return lines


def _shadow_line(path: str, before: int, after: int) -> ImpactDiffLine:
    return ImpactDiffLine(
        area=ImpactArea.LINT_SHADOW,
        path=path,
        before=str(before),
        after=str(after),
        direction=_direction(before, after),
    )


def shadow_report(
    prod: CompiledLint,
    candidate: CompiledLint,
    items: Sequence[ShadowItem],
    not_covered: Sequence[NotCovered] = (),
) -> ShadowReport:
    """Every item linted with PROD's and the candidate's bank rules, in the given order,
    and what the report covered."""
    if len(items) > MAX_SHADOW_ITEMS:
        msg = f"more than {MAX_SHADOW_ITEMS} content items in PROD"
        raise ShadowTooLargeError(msg)
    keys = [(item.content.kind.value, item.item_id) for item in items]
    if len(set(keys)) != len(keys):
        msg = "a content item is listed twice"
        raise ValueError(msg)
    return ShadowReport(
        tuple(
            ItemCounts(
                item.item_id,
                item.content.kind.value,
                _counts(prod.rule_set, item.content),
                _counts(candidate.rule_set, item.content),
            )
            for item in items
        ),
        coverage_of(items, not_covered),
    )


def shadow_lines(
    prod: CompiledLint, candidate: CompiledLint, items: Sequence[ShadowItem]
) -> list[ImpactDiffLine]:
    """The report's lines for ``diff_report(..., extra_lines=...)``."""
    return shadow_report(prod, candidate, items).lines()
