"""What a ``compliance`` version changes, as the structural diff of the impact report.

The diff compares the compiled regimes and frameworks, not the text. Each line names a
document path and carries enums, numbers and short hashes only, never free text:

- **deadlines** (``reporting_deadline``), per regime and rule: the offsets before and after.
  ``narrower`` when the due time is never later, whatever anchors are known (less time, an
  added offset, no weekend extension any more); ``wider`` when it is never earlier (more
  time, an offset or the rule removed); ``both`` otherwise. A rule's ``kind`` and its
  ``satisfiedByNotice`` (AN-051: set is ``wider``, cleared ``narrower``) each have a line;
- **regimes** (``reporting_regime``): added (``narrower``) or removed (``wider``); the ticket
  types and criteria it applies to (an added one is ``narrower``, a removed one ``wider``);
  its calendar, the signals that suggest a criterion, the texts and the ``validated``
  sign-off (``both``: they change what the reporting officer reads, not in one direction);
- **controls** (``control``): a framework or control added or removed, its capabilities,
  ``outOfScope`` and evidence queries; definitions and texts as hashes.

**Every change needs the owner approval** in this domain, in either direction (the gate's
``owner_approves_every_change``): the documents are the bank's reading of the law, which
the compliance officer owns. A shorter deadline is not safer by itself; it is a different
reading. The directions tell the reviewer what changed, and the in-flight rule
(``in_flight``) applies the earlier due time to running clocks.
"""

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping

from pydantic import BaseModel

from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.vocabulary import (
    framework_document,
    offset_hours,
    regime_document,
)
from vibesoar_compliance.documents import FrameworkDocument, RegimeDocument
from vibesoar_contracts.compliance import Control, DeadlineKind, DeadlineOffset, DeadlineRule
from vibesoar_contracts.config import ImpactArea, ImpactDiffLine, ImpactDirection

A = ImpactArea
D = ImpactDirection
MAX_LABEL = 200
PRESENT = "present"


def _hash(value: object) -> str:
    text = json.dumps(value, sort_keys=True, default=str)
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()[:16]


def _dump(model: BaseModel) -> object:
    return model.model_dump(mode="json", by_alias=True)


def _line(
    area: ImpactArea, path: str, before: str | None, after: str | None, direction: D
) -> ImpactDiffLine | None:
    if before == after:
        return None
    return ImpactDiffLine(
        area=area,
        path=path,
        before=None if before is None else before[:MAX_LABEL],
        after=None if after is None else after[:MAX_LABEL],
        direction=direction,
    )


def _set_direction(before: set[str], after: set[str]) -> D:
    """More items is ``narrower`` (more obligations or coverage), fewer ``wider``."""
    if before <= after:
        return D.NARROWER
    if after <= before:
        return D.WIDER
    return D.BOTH


def _set_label(values: Iterable[str]) -> str:
    return ", ".join(sorted(values))


type OffsetKey = tuple[str, str | None]


def _bounds(offset: DeadlineOffset) -> tuple[int, int]:
    """The shortest and longest wall-clock hours of an offset (a day may be 23 or 25 hours
    long, a month 28 to 31 days)."""
    return offset_hours(offset)


def _earliest(rule: DeadlineRule) -> dict[OffsetKey, tuple[int, int]]:
    """Per anchor (and referenced rule), the bounds of its earliest offset."""
    found: dict[OffsetKey, tuple[int, int]] = {}
    for offset in rule.offsets:
        key = (offset.anchor.value, offset.submission_ref)
        low, high = _bounds(offset)
        if key not in found or high < found[key][1]:
            found[key] = (low, high)
    return found


def _never_later(after: DeadlineRule, before: DeadlineRule) -> bool:
    """``after`` is due no later than ``before`` whichever anchors are known."""
    old, new = _earliest(before), _earliest(after)
    if before.extend_over_weekends is False and after.extend_over_weekends:
        return False
    return all(key in new and new[key][1] <= low for key, (low, _) in old.items())


def _rule_direction(before: DeadlineRule, after: DeadlineRule) -> D:
    earlier, later = _never_later(after, before), _never_later(before, after)
    if earlier and not later:
        return D.NARROWER
    if later and not earlier:
        return D.WIDER
    return D.BOTH


def _rule_label(rule: DeadlineRule) -> str:
    parts = [
        f"{o.anchor.value}{'' if o.submission_ref is None else ' ' + o.submission_ref} "
        f"{o.amount} {o.unit.value}"
        for o in rule.offsets
    ]
    if rule.extend_over_weekends:
        parts.append("next business day")
    return ", ".join(parts)


def _deadline_lines(
    document: str, before: RegimeDocument, after: RegimeDocument
) -> list[ImpactDiffLine | None]:
    """The lines of the deadline rules. The same offsets in another order are due at the
    same time: ``both``."""
    old = {r.id: r for r in before.regime.deadlines}
    new = {r.id: r for r in after.regime.deadlines}
    lines: list[ImpactDiffLine | None] = []
    for rule_id in [*old, *(r for r in new if r not in old)]:
        path = f"{document}.regime.deadlines.{rule_id}"
        was, now = old.get(rule_id), new.get(rule_id)
        if was is None and now is not None:
            lines.append(_line(A.REPORTING_DEADLINE, path, None, _rule_label(now), D.NARROWER))
        elif now is None and was is not None:
            lines.append(_line(A.REPORTING_DEADLINE, path, _rule_label(was), None, D.WIDER))
        elif (
            was is not None
            and now is not None
            and (was.offsets != now.offsets or was.extend_over_weekends != now.extend_over_weekends)
        ):
            lines.append(
                _line(
                    A.REPORTING_DEADLINE,
                    path,
                    _rule_label(was),
                    _rule_label(now),
                    _rule_direction(was, now),
                )
            )
        if was is not None and now is not None:
            lines.append(_kind_line(path, was, now))
            lines.append(_notice_line(path, was, now))
        lines.append(_ceiling_line(document, rule_id, before, after))
    return lines


def _kind_line(path: str, was: DeadlineRule, now: DeadlineRule) -> ImpactDiffLine | None:
    """A rule relabelled (ADR 0028 PD5): ``statutory`` to ``target`` is ``wider`` (a late
    submission no longer needs its reasons), the other way ``narrower``."""
    direction = D.WIDER if now.kind is DeadlineKind.TARGET else D.NARROWER
    return _line(A.REPORTING_DEADLINE, f"{path}.kind", was.kind.value, now.kind.value, direction)


def _notice_line(path: str, was: DeadlineRule, now: DeadlineRule) -> ImpactDiffLine | None:
    """A rule a breach notice now meets, or no longer meets (AN-051): set is ``wider`` (a
    notice recorded as sent, or a documented dispensation, closes the clock without a
    submission), cleared ``narrower``."""
    direction = D.WIDER if now.satisfied_by_notice else D.NARROWER
    return _line(
        A.REPORTING_DEADLINE,
        f"{path}.satisfiedByNotice",
        str(was.satisfied_by_notice).lower(),
        str(now.satisfied_by_notice).lower(),
        direction,
    )


def _ceiling_label(offset: DeadlineOffset | None) -> str | None:
    if offset is None:
        return None
    ref = "" if offset.submission_ref is None else f" {offset.submission_ref}"
    return f"{offset.anchor.value}{ref} {offset.amount} {offset.unit.value}"


def _ceiling_line(
    document: str, rule_id: str, before: RegimeDocument, after: RegimeDocument
) -> ImpactDiffLine | None:
    """A legal ceiling (CMP7) stated, changed or dropped: ``both``. The reviewer checks it
    against the legal text; the guardrail holds the rule within it."""
    was = before.statutory_ceilings.get(rule_id)
    now = after.statutory_ceilings.get(rule_id)
    return _line(
        A.REPORTING_DEADLINE,
        f"{document}.statutoryCeilings.{rule_id}",
        _ceiling_label(was),
        _ceiling_label(now),
        D.BOTH,
    )


def _calendar_label(doc: RegimeDocument) -> str:
    cal = doc.calendar
    until = "same time" if cal.extend_until is None else cal.extend_until.strftime("%H:%M")
    weekend = " ".join(str(d) for d in sorted(cal.weekend_days))
    holidays = _hash(sorted(h.isoformat() for h in cal.holidays))
    return (
        f"{cal.timezone}, weekend {weekend}, {len(cal.holidays)} holidays {holidays}, until {until}"
    )


def _texts(doc: RegimeDocument) -> object:
    return {
        "source": doc.source,
        "channel": doc.channel,
        "notes": doc.notes,
        "name": doc.regime.name,
        "authority": doc.regime.authority,
        "criteria": {c.id: c.description for c in doc.regime.criteria},
        "rules": {r.id: r.name for r in doc.regime.deadlines},
    }


def _suggestions(doc: RegimeDocument) -> object:
    return {
        "criteriaSignals": {k: _dump(v) for k, v in doc.criteria_signals.items()},
        "suggestApplies": None if doc.suggest_applies is None else _dump(doc.suggest_applies),
    }


def _regime_lines(
    key: str, before: RegimeDocument, after: RegimeDocument
) -> list[ImpactDiffLine | None]:
    document = regime_document(key)
    types_was = {t.value for t in before.ticket_types}
    types_now = {t.value for t in after.ticket_types}
    criteria_was, criteria_now = before.criteria_ids(), after.criteria_ids()
    lines: list[ImpactDiffLine | None] = [
        _line(
            A.REPORTING_REGIME,
            f"{document}.ticketTypes",
            _set_label(types_was),
            _set_label(types_now),
            _set_direction(types_was, types_now),
        ),
        _line(
            A.REPORTING_REGIME,
            f"{document}.regime.criteria",
            _set_label(criteria_was),
            _set_label(criteria_now),
            _set_direction(criteria_was, criteria_now),
        ),
        *_deadline_lines(document, before, after),
        _line(
            A.REPORTING_REGIME,
            f"{document}.calendar",
            _calendar_label(before),
            _calendar_label(after),
            D.BOTH,
        ),
        _line(
            A.REPORTING_REGIME,
            f"{document}.criteriaSignals",
            _hash(_suggestions(before)),
            _hash(_suggestions(after)),
            D.BOTH,
        ),
        _line(
            A.REPORTING_REGIME,
            f"{document}.validated",
            str(before.validated).lower(),
            str(after.validated).lower(),
            D.BOTH,
        ),
        _line(
            A.REPORTING_REGIME,
            f"{document}.texts",
            _hash(_texts(before)),
            _hash(_texts(after)),
            D.BOTH,
        ),
    ]
    return lines


def _control_lines(document: str, was: Control, now: Control) -> list[ImpactDiffLine | None]:
    path = f"{document}.framework.controls.{was.id}"
    caps_was = {c.value for c in was.capabilities}
    caps_now = {c.value for c in now.capabilities}
    return [
        _line(
            A.CONTROL,
            f"{path}.capabilities",
            _set_label(caps_was),
            _set_label(caps_now),
            _set_direction(caps_was, caps_now),
        ),
        _line(
            A.CONTROL,
            f"{path}.outOfScope",
            str(was.out_of_scope).lower(),
            str(now.out_of_scope).lower(),
            D.WIDER if now.out_of_scope else D.NARROWER,
        ),
        _line(
            A.CONTROL,
            f"{path}.evidenceQueries",
            _set_label(was.evidence_queries),
            _set_label(now.evidence_queries),
            _set_direction(set(was.evidence_queries), set(now.evidence_queries)),
        ),
        _line(A.CONTROL, f"{path}.title", _hash(was.title), _hash(now.title), D.BOTH),
    ]


def _framework_texts(doc: FrameworkDocument) -> object:
    return {
        "source": doc.source,
        "references": doc.references,
        "name": doc.framework.name,
        "version": doc.framework.version,
        "evidenceQueries": [_dump(q) for q in doc.evidence_queries],
    }


def _framework_lines(
    key: str, before: FrameworkDocument, after: FrameworkDocument
) -> list[ImpactDiffLine | None]:
    document = framework_document(key)
    old = {c.id: c for c in before.framework.controls}
    new = {c.id: c for c in after.framework.controls}
    lines: list[ImpactDiffLine | None] = []
    for control_id in [*old, *(c for c in new if c not in old)]:
        path = f"{document}.framework.controls.{control_id}"
        was, now = old.get(control_id), new.get(control_id)
        if was is None:
            lines.append(_line(A.CONTROL, path, None, PRESENT, D.NARROWER))
        elif now is None:
            lines.append(_line(A.CONTROL, path, PRESENT, None, D.WIDER))
        else:
            lines += _control_lines(document, was, now)
    lines += [
        _line(
            A.CONTROL,
            f"{document}.validated",
            str(before.validated).lower(),
            str(after.validated).lower(),
            D.BOTH,
        ),
        _line(
            A.CONTROL,
            f"{document}.texts",
            _hash(_framework_texts(before)),
            _hash(_framework_texts(after)),
            D.BOTH,
        ),
    ]
    return lines


def _documents[T](
    before: Mapping[str, T], after: Mapping[str, T], area: ImpactArea, name: Callable[[str], str]
) -> tuple[list[ImpactDiffLine | None], list[str]]:
    lines: list[ImpactDiffLine | None] = []
    for key in sorted(set(before) - set(after)):
        lines.append(_line(area, name(key), PRESENT, None, D.WIDER))
    for key in sorted(set(after) - set(before)):
        lines.append(_line(area, name(key), None, PRESENT, D.NARROWER))
    return lines, sorted(set(before) & set(after))


def structural_diff(before: CompiledCompliance, after: CompiledCompliance) -> list[ImpactDiffLine]:
    """Every change of the compiled regimes and frameworks, in a stable order."""
    regimes, both = _documents(before.regimes, after.regimes, A.REPORTING_REGIME, regime_document)
    lines = list(regimes)
    for key in both:
        if before.regimes[key] != after.regimes[key]:
            lines += _regime_lines(key, before.regimes[key], after.regimes[key])
    frameworks, both = _documents(
        before.frameworks, after.frameworks, A.CONTROL, framework_document
    )
    lines += frameworks
    for key in both:
        if before.frameworks[key] != after.frameworks[key]:
            lines += _framework_lines(key, before.frameworks[key], after.frameworks[key])
    return [line for line in lines if line is not None]
