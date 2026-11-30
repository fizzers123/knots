"""Reporting clocks: deadlines computed from the regime data, never from code.

A rule's due time is the earliest of its offsets whose anchor is known:

- ``discovered``: when the bank became aware of the incident,
- ``classified``: when a person decided that the regime applies (for example "major"),
- ``previous_submission``: the latest submission of the rule named in ``submissionRef``.

So DORA's initial notification ("4 hours after classification, at most 24 hours after
awareness") shows awareness + 24 h until the classification is recorded, and the
earlier of both afterwards. A rule whose anchors are all unknown has no due time yet.

Hours are exact durations. Days and months are calendar steps in the regime's time zone
(a month after 31 January is the last day of February). With ``extendOverWeekends`` a
due time on a weekend day or holiday moves to the next business day of the calendar.
"""

import calendar as _calendar
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from vibesoar_compliance.documents import Calendar, RegimeDocument
from vibesoar_contracts.compliance import ComputedDeadline, DeadlineOffset, DeadlineRule
from vibesoar_contracts.enums import DeadlineAnchor, DurationUnit

MAX_EXTENSION_DAYS = 366


@dataclass(frozen=True)
class SubmissionTime:
    rule_id: str
    submitted_at: datetime


@dataclass(frozen=True)
class Anchors:
    discovered_at: datetime | None
    classified_at: datetime | None = None
    submissions: Sequence[SubmissionTime] = ()

    def latest_submission(self, rule_id: str) -> datetime | None:
        times = [s.submitted_at for s in self.submissions if s.rule_id == rule_id]
        return max(times) if times else None

    def first_submission(self, rule_id: str) -> datetime | None:
        times = [s.submitted_at for s in self.submissions if s.rule_id == rule_id]
        return min(times) if times else None


def _add_months(moment: datetime, months: int) -> datetime:
    index = moment.month - 1 + months
    year, month = moment.year + index // 12, index % 12 + 1
    day = min(moment.day, _calendar.monthrange(year, month)[1])
    return moment.replace(year=year, month=month, day=day)


def add_duration(start: datetime, amount: int, unit: DurationUnit, cal: Calendar) -> datetime:
    """``start`` plus the offset, in UTC. Days and months step in the calendar's zone."""
    if unit is DurationUnit.HOURS:
        return start.astimezone(UTC) + timedelta(hours=amount)
    local = start.astimezone(cal.zone)
    if unit is DurationUnit.DAYS:
        stepped = local + timedelta(days=amount)
    else:
        stepped = _add_months(local, amount)
    return _with_the_zones_offset(stepped, cal).astimezone(UTC)


def _with_the_zones_offset(stepped: datetime, cal: Calendar) -> datetime:
    """Same-zone arithmetic is wall-clock arithmetic; re-attaching the zone fixes the offset."""
    return stepped.replace(tzinfo=cal.zone)


def is_business_day(moment: datetime, cal: Calendar) -> bool:
    local = moment.astimezone(cal.zone)
    return local.isoweekday() not in cal.weekend_days and local.date() not in cal.holidays


def extend_to_business_day(due: datetime, cal: Calendar) -> datetime:
    """The next business day when ``due`` falls on a weekend day or holiday."""
    local = due.astimezone(cal.zone)
    day = local.date()
    moved = False
    for _ in range(MAX_EXTENSION_DAYS):
        if day.isoweekday() not in cal.weekend_days and day not in cal.holidays:
            break
        day += timedelta(days=1)
        moved = True
    if not moved:
        return due.astimezone(UTC)
    at = cal.extend_until if cal.extend_until is not None else local.time().replace(tzinfo=None)
    return datetime.combine(day, at, tzinfo=cal.zone).astimezone(UTC)


def _anchor_time(offset: DeadlineOffset, anchors: Anchors) -> datetime | None:
    """The time the offset counts from. The contract forbids a submission anchor without a
    ``submissionRef``; it is ``None`` here anyway, to stay safe."""
    if offset.anchor is DeadlineAnchor.DISCOVERED:
        return anchors.discovered_at
    if offset.anchor is DeadlineAnchor.CLASSIFIED:
        return anchors.classified_at
    if offset.submission_ref is None:
        return None
    return anchors.latest_submission(offset.submission_ref)


def due_at(rule: DeadlineRule, anchors: Anchors, cal: Calendar) -> datetime | None:
    candidates: list[datetime] = []
    for offset in rule.offsets:
        start = _anchor_time(offset, anchors)
        if start is not None:
            candidates.append(add_duration(start, offset.amount, offset.unit, cal))
    if not candidates:
        return None
    due = min(candidates)
    return extend_to_business_day(due, cal) if rule.extend_over_weekends else due


def compute_deadlines(doc: RegimeDocument, anchors: Anchors) -> list[ComputedDeadline]:
    """One ``ComputedDeadline`` per rule, in the order of the regime data.

    ``metAt`` is the first submission for the rule, whether it was on time or not.
    ``kind`` is the rule's: a ``target`` is the bank's, never a legal deadline (ADR 0028
    PD5).
    """
    return [
        ComputedDeadline(
            rule_id=rule.id,
            due_at=due_at(rule, anchors, doc.calendar),
            met_at=anchors.first_submission(rule.id),
            kind=rule.kind,
        )
        for rule in doc.regime.deadlines
    ]
