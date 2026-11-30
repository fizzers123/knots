"""The floors IRG1 to IRG8 and the ceilings of IR5 and IR6 for one case, with the version
in force (AN-021, ADR 0029 IR2, IR5, IR6).

Pure functions over the compiled ``insider`` version and plain facts. The insider case API
(``vibesoar_api.insider_cases``, AN-022) calls them with the facts it reads from the
database and refuses with :class:`FloorRefusal`'s ``reason`` (``details.reason``); the
retention sweep (``vibesoar.insider.retention``, AN-022) calls :func:`retention_plan`.
No configuration lifts a floor: the guardrails (``guardrails``) keep every version within
the ceilings, and these functions apply them.

**Which floor is where.** The access part of opening is AN-020's
``vibesoar_policy.insider.may_open_case``; it is not repeated here:

- **IRG2** (never automatic) is ``may_open_case(..., by_person=False)``: its
  ``Reason.TRIGGER_NOT_BY_PERSON`` (``trigger_not_by_person``) is IRG2's code;
- **IRG5**'s first half (the opener reads the trigger) is ``may_open_case(...,
  trigger=...)``: its ``Reason.OUT_OF_SCOPE`` on a ticket trigger is IRG5's refusal.

:data:`POLICY_FLOORS` names them. AN-022 calls ``may_open_case`` first and
:func:`opening_floors` second; both must allow.

- **IRG1** (never from UEBA): :func:`opening_floors` refuses a trigger kind the version
  does not enable, any kind or reference that names a UEBA score, band, verdict or factor,
  and a ticket trigger that came from UEBA (``trigger_from_ueba``: opened by
  ``openUserRiskCase`` or from UEBA signals only);
- **IRG3** (no watchlists): there is no watch function to call; a collection window that
  ends after the request is a watch on a person, refused
  (:func:`collection_floors`);
- **IRG4** (the subject is in the trigger): for a ticket trigger, the subject's user entity
  is among the trigger's entity references or signals (the API's ``insider_subject_match``
  facts); HR, whistleblowing and Legal references vouch for it;
- **IRG5**'s second half: a trigger tagged ``testing`` opens only a ``testing`` case;
- **IRG6** (no new collection without Legal): the window lies within the last
  ``maxWindowDays`` days; who approves (a ``legal_counsel``, never the requester) is
  ``may_decide_case_step`` (AN-020);
- **IRG7** one subject per case;
- **IRG8** the subject's legal entity (from the directory) is listed in the version;
- **IR5** a reveal within the version's duration and number of readers;
- **IR6** the review date, an extension within the review period and the case duration,
  and when a closed case is due for deletion.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from vibesoar_contracts.insider import InsiderOutcomeKind
from vibesoar_policy.config.insider.compiled import CompiledInsider
from vibesoar_policy.config.insider.vocabulary import TICKET_TRIGGER_KINDS, names_ueba
from vibesoar_policy.model import Reason


class Floor(StrEnum):
    """The floor or ceiling that refused: ADR 0029's names."""

    IRG1 = "IRG1"
    IRG2 = "IRG2"
    IRG3 = "IRG3"
    IRG4 = "IRG4"
    IRG5 = "IRG5"
    IRG6 = "IRG6"
    IRG7 = "IRG7"
    IRG8 = "IRG8"
    IR5 = "IR5"
    IR6 = "IR6"


class FloorReason(StrEnum):
    """The reason codes of these floors (``details.reason`` of AN-022's refusals)."""

    TRIGGER_UEBA_NOT_ALLOWED = "trigger_ueba_not_allowed"
    """IRG1."""
    TRIGGER_KIND_NOT_ENABLED = "trigger_kind_not_enabled"
    """IRG1: the version does not enable this trigger kind (or code does not know it)."""
    WATCHLIST_NOT_ALLOWED = "watchlist_not_allowed"
    """IRG3: a collection window that ends after the request (it would follow the person)."""
    SUBJECT_NOT_IN_TRIGGER = "subject_not_in_trigger"
    """IRG4."""
    TRIGGER_TESTING_MISMATCH = "trigger_testing_mismatch"
    """IRG5: a ``testing`` trigger for a case that is not ``testing``."""
    COLLECTION_WINDOW_TOO_LONG = "collection_window_too_long"
    """IRG6: the window starts before the last ``maxWindowDays`` days."""
    ONE_SUBJECT_PER_CASE = "one_subject_per_case"
    """IRG7."""
    LEGAL_ENTITY_NOT_COVERED = "legal_entity_not_covered"
    """IRG8: no legal entity in the directory, or one the version does not list."""
    REVEAL_TOO_LONG = "reveal_too_long"
    """IR5: longer than ``reveal.maxDays``."""
    TOO_MANY_READERS = "too_many_readers"
    """IR5: more named readers than ``reveal.maxReaders``."""
    EXTENSION_TOO_LONG = "extension_too_long"
    """IR6: one extension longer than ``review.maxExtensionDays``."""
    CASE_TOO_LONG = "case_too_long"
    """IR6: the review date would lie more than ``review.maxCaseDays`` after the opening."""


@dataclass(frozen=True, order=True)
class FloorRefusal:
    """One refusal: the floor and its code. Never a value of the case."""

    floor: Floor
    reason: FloorReason


POLICY_FLOORS: Final[Mapping[Reason, Floor]] = MappingProxyType(
    {Reason.TRIGGER_NOT_BY_PERSON: Floor.IRG2, Reason.OUT_OF_SCOPE: Floor.IRG5}
)
"""The floors ``vibesoar_policy.insider.may_open_case`` decides (AN-020), by its reason:
IRG2 (``by_person``) and IRG5's readability of a ticket trigger. Not repeated here."""


def _refuse(floor: Floor, reason: FloorReason) -> FloorRefusal:
    return FloorRefusal(floor, reason)


@dataclass(frozen=True)
class OpeningFacts:
    """What the API knows when a case is opened (IR2). Ids only, never the subject's name."""

    trigger_kind: str
    """As given; :class:`~vibesoar_contracts.insider.InsiderTriggerKind` values only pass."""
    trigger_reference: str
    legal_entity_id: str | None
    """The subject's legal entity from the directory; ``None`` when it names none."""
    subject_entity_id: str
    trigger_entity_ids: frozenset[str] = frozenset()
    """For a ticket trigger: the user entities of its entity references and signals."""
    trigger_from_ueba: bool = False
    """For a ticket trigger: it was opened from a UEBA score, band, verdict or factor
    (``openUserRiskCase``) or its signals are UEBA's only."""
    trigger_testing: bool = False
    case_testing: bool = False
    subject_count: int = 1
    """How many people the request names as subjects (IRG7)."""


def opening_floors(compiled: CompiledInsider, facts: OpeningFacts) -> tuple[FloorRefusal, ...]:
    """Every floor of IRG1, IRG4, IRG5 (``testing``), IRG7 and IRG8 that refuses the
    opening, in floor order; empty when the version allows it. Call
    ``vibesoar_policy.insider.may_open_case`` first (IRG2, IRG5's readability)."""
    found: list[FloorRefusal] = []
    if (
        names_ueba(facts.trigger_kind)
        or names_ueba(facts.trigger_reference)
        or facts.trigger_from_ueba
    ):
        found.append(_refuse(Floor.IRG1, FloorReason.TRIGGER_UEBA_NOT_ALLOWED))
    elif facts.trigger_kind not in compiled.enabled_trigger_kinds:
        found.append(_refuse(Floor.IRG1, FloorReason.TRIGGER_KIND_NOT_ENABLED))
    if (
        facts.trigger_kind in TICKET_TRIGGER_KINDS
        and facts.subject_entity_id not in facts.trigger_entity_ids
    ):
        found.append(_refuse(Floor.IRG4, FloorReason.SUBJECT_NOT_IN_TRIGGER))
    if facts.trigger_testing and not facts.case_testing:
        found.append(_refuse(Floor.IRG5, FloorReason.TRIGGER_TESTING_MISMATCH))
    if facts.subject_count != 1:
        found.append(_refuse(Floor.IRG7, FloorReason.ONE_SUBJECT_PER_CASE))
    if facts.legal_entity_id is None or facts.legal_entity_id not in compiled.legal_entity_ids:
        found.append(_refuse(Floor.IRG8, FloorReason.LEGAL_ENTITY_NOT_COVERED))
    return tuple(found)


def collection_floors(
    compiled: CompiledInsider, *, window_start: datetime, window_end: datetime, now: datetime
) -> tuple[FloorRefusal, ...]:
    """A collection request's window: in the past (IRG3: never a watch on a person) and
    within the last ``collection.maxWindowDays`` days (IRG6). Legal's approval, never by
    the requester, is ``may_decide_case_step`` (AN-020)."""
    found: list[FloorRefusal] = []
    if window_end > now:
        found.append(_refuse(Floor.IRG3, FloorReason.WATCHLIST_NOT_ALLOWED))
    oldest = now - timedelta(days=compiled.guardrails.collection.max_window_days)
    if window_start < oldest:
        found.append(_refuse(Floor.IRG6, FloorReason.COLLECTION_WINDOW_TOO_LONG))
    return tuple(found)


def reveal_floors(
    compiled: CompiledInsider, *, duration_days: int, reader_count: int
) -> tuple[FloorRefusal, ...]:
    """A reveal request (IR5): at most ``reveal.maxDays`` and ``reveal.maxReaders`` named readers
    besides the requester. The two steps (HR, then Legal) are ``may_decide_case_step``."""
    reveal = compiled.guardrails.reveal
    found: list[FloorRefusal] = []
    if duration_days < 1 or duration_days > reveal.max_days:
        found.append(_refuse(Floor.IR5, FloorReason.REVEAL_TOO_LONG))
    if reader_count > reveal.max_readers:
        found.append(_refuse(Floor.IR5, FloorReason.TOO_MANY_READERS))
    return tuple(found)


def reveal_days(compiled: CompiledInsider, requested: int | None = None) -> int:
    """The duration a reveal request gets when it names none (``reveal.defaultDays``)."""
    return compiled.guardrails.reveal.default_days if requested is None else requested


def review_at(compiled: CompiledInsider, opened_at: datetime) -> datetime:
    """The first review date of a case opened at ``opened_at`` (IR1, IR6)."""
    return opened_at + timedelta(days=compiled.guardrails.review.period_days)


def extension_floors(
    compiled: CompiledInsider, *, opened_at: datetime, current_review_at: datetime, days: int
) -> tuple[FloorRefusal, ...]:
    """An extension by Legal (IR1, IR6): at most ``review.maxExtensionDays``, and the new
    review date at most ``review.maxCaseDays`` after the opening."""
    review = compiled.guardrails.review
    found: list[FloorRefusal] = []
    if days < 1 or days > review.max_extension_days:
        found.append(_refuse(Floor.IR6, FloorReason.EXTENSION_TOO_LONG))
    if current_review_at + timedelta(days=days) > opened_at + timedelta(days=review.max_case_days):
        found.append(_refuse(Floor.IR6, FloorReason.CASE_TOO_LONG))
    return tuple(found)


def _plus_years(moment: datetime, years: int) -> datetime:
    """``years`` calendar years later; 29 February becomes 1 March (never earlier)."""
    try:
        return moment.replace(year=moment.year + years)
    except ValueError:
        return moment.replace(year=moment.year + years, month=3, day=1)


def retention_due(
    compiled: CompiledInsider,
    outcome: InsiderOutcomeKind,
    closed_at: datetime,
    *,
    hold_released_at: datetime | None = None,
) -> datetime | None:
    """When a closed case's subject link and evidence copies are due for deletion (IR6),
    or ``None`` when nothing is due yet.

    - ``no_finding``: ``retention.noFindingDays`` after the closure;
    - ``referred_hr``: ``retention.referredHrYears`` after the closure;
    - ``referred_legal``: "until Legal releases its hold": due at the release, and never
      while no release is recorded (a referred case without a hold is kept, never deleted
      on a guess).

    A hold released later than this date moves it to the release (IR7: "After the release,
    the normal retention runs from that day"). Whether a hold is active is the sweep's
    fact (:class:`ClosedCase`)."""
    retention = compiled.guardrails.retention
    if outcome is InsiderOutcomeKind.REFERRED_LEGAL:
        return hold_released_at
    start = closed_at if hold_released_at is None else max(closed_at, hold_released_at)
    if outcome is InsiderOutcomeKind.NO_FINDING:
        return start + timedelta(days=retention.no_finding_days)
    return _plus_years(start, retention.referred_hr_years)


@dataclass(frozen=True)
class ClosedCase:
    """What the retention sweep knows of one closed case (ids and dates only)."""

    ticket_id: str
    outcome: InsiderOutcomeKind
    closed_at: datetime
    held: bool = False
    """An active legal hold covers it (IR7, AN-024): never deleted."""
    hold_released_at: datetime | None = None
    """The latest release of a hold that covered it."""


@dataclass(frozen=True)
class RetentionPlan:
    """What the sweep may delete now. ``waiting``: no ``insider`` version is loaded, so it
    deletes nothing (ADR 0029 IR8: "it never deletes on an unknown configuration")."""

    waiting: bool
    due: tuple[str, ...] = ()
    held: tuple[str, ...] = ()
    """Due by the version, but held: skipped."""


def retention_plan(
    compiled: CompiledInsider | None, cases: Iterable[ClosedCase], now: datetime
) -> RetentionPlan:
    """The seam of the retention sweep (``vibesoar.insider.retention``, AN-022): call it
    with ``active_insider()`` and the closed cases. With no loaded version it waits and
    deletes nothing; a held case is never due."""
    if compiled is None:
        return RetentionPlan(waiting=True)
    due: list[str] = []
    held: list[str] = []
    for case in cases:
        when = retention_due(
            compiled, case.outcome, case.closed_at, hold_released_at=case.hold_released_at
        )
        if when is None or when > now:
            continue
        (held if case.held else due).append(case.ticket_id)
    return RetentionPlan(waiting=False, due=tuple(sorted(due)), held=tuple(sorted(held)))


def floor_codes(refusals: Sequence[FloorRefusal]) -> list[str]:
    """The reason codes, for an error's ``details`` or a log line."""
    return [r.reason.value for r in refusals]
