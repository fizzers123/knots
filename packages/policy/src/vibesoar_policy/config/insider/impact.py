"""What an ``insider`` version changes, as the structural diff of the impact report (AN-021).

The diff compares the compiled documents, not the text. Each line names a document path and
carries booleans, numbers, country codes and short hashes only, never free text (names,
notes and references as ``sha256:<16 hex>``). ADR 0029 IR8: "Any change that **widens**
needs the owner's approval: a new trigger kind, a new legal entity, a longer period, more
readers. A narrowing needs only the two platform admins of ADR 0017." So:

- **trigger kinds** (``insider_trigger_kind``): a kind enabled that was not is ``wider``,
  one disabled or removed ``narrower``; an entry that stays off ``narrower`` (nothing can
  open from it); its notes ``both``;
- **legal entities** (``insider_legal_entity``): added ``wider``, removed ``narrower``; a
  new country, rules, name or warning ``both`` (whose employees, and under which law, is
  never only safer);
- **time limits** (``insider_time_limit``): the review period, an extension, the case
  duration, the collection window and both retentions, longer ``wider``, shorter
  ``narrower``;
- **the reveal** (``insider_reveal``): a longer default or maximum, more readers ``wider``;
  fewer ``narrower``;
- **references** (``insider_reference``): the DPIA and employee notice references, the
  ``validated`` sign-off and ``notes``, ``both``: they are what the bank's DPO, Legal and
  employee representatives agreed to, so the owner approves every change.
"""

import hashlib
from collections.abc import Iterable

from vibesoar_contracts.config import ImpactArea, ImpactDiffLine, ImpactDirection
from vibesoar_policy.config.insider.compiled import CompiledInsider
from vibesoar_policy.config.insider.vocabulary import DOCUMENT
from vibesoar_policy.config.refusals import path_of

A = ImpactArea
D = ImpactDirection
PRESENT = "present"


def _hash(text: str | None) -> str | None:
    if text is None:
        return None
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()[:16]


def _at(*parts: str) -> str:
    return path_of(DOCUMENT, list(parts))


def _line(
    area: ImpactArea, path: str, before: str | None, after: str | None, direction: D
) -> ImpactDiffLine | None:
    if before == after:
        return None
    return ImpactDiffLine(area=area, path=path, before=before, after=after, direction=direction)


def _number(
    area: ImpactArea, parts: tuple[str, ...], before: int, after: int
) -> ImpactDiffLine | None:
    direction = D.WIDER if after > before else D.NARROWER
    return _line(area, _at(*parts), str(before), str(after), direction)


def _flag(value: bool) -> str:
    return "true" if value else "false"


def _trigger_kinds(before: CompiledInsider, after: CompiledInsider) -> list[ImpactDiffLine | None]:
    b, a = before.guardrails.trigger_kinds, after.guardrails.trigger_kinds
    lines: list[ImpactDiffLine | None] = []
    for kind in sorted(set(b) | set(a)):
        was = kind in b and b[kind].enabled
        now = kind in a and a[kind].enabled
        if was != now:
            lines.append(
                _line(
                    A.INSIDER_TRIGGER_KIND,
                    _at("triggerKinds", kind, "enabled"),
                    _flag(was),
                    _flag(now),
                    D.WIDER if now else D.NARROWER,
                )
            )
        elif (kind in b) != (kind in a):
            lines.append(
                _line(
                    A.INSIDER_TRIGGER_KIND,
                    _at("triggerKinds", kind),
                    PRESENT if kind in b else None,
                    PRESENT if kind in a else None,
                    D.NARROWER,
                )
            )
        if kind in b and kind in a:
            lines.append(
                _line(
                    A.INSIDER_TRIGGER_KIND,
                    _at("triggerKinds", kind, "notes"),
                    _hash(b[kind].notes),
                    _hash(a[kind].notes),
                    D.BOTH,
                )
            )
    return lines


def _legal_entities(before: CompiledInsider, after: CompiledInsider) -> list[ImpactDiffLine | None]:
    b, a = before.guardrails.legal_entities, after.guardrails.legal_entities
    lines: list[ImpactDiffLine | None] = []
    for key in sorted(set(b) | set(a)):
        if key not in a:
            lines.append(
                _line(A.INSIDER_LEGAL_ENTITY, _at("legalEntities", key), PRESENT, None, D.NARROWER)
            )
            continue
        if key not in b:
            lines.append(
                _line(A.INSIDER_LEGAL_ENTITY, _at("legalEntities", key), None, PRESENT, D.WIDER)
            )
            continue
        old, new = b[key], a[key]
        for field, x, y in (
            (
                "country",
                None if old.country is None else old.country.value,
                None if new.country is None else new.country.value,
            ),
            ("rules", old.rules.value, new.rules.value),
            ("name", _hash(old.name), _hash(new.name)),
            ("notes", _hash(old.notes), _hash(new.notes)),
        ):
            lines.append(
                _line(A.INSIDER_LEGAL_ENTITY, _at("legalEntities", key, field), x, y, D.BOTH)
            )
    return lines


def _time_limits(before: CompiledInsider, after: CompiledInsider) -> list[ImpactDiffLine | None]:
    b, a = before.guardrails, after.guardrails
    pairs: tuple[tuple[tuple[str, ...], int, int], ...] = (
        (("review", "periodDays"), b.review.period_days, a.review.period_days),
        (("review", "maxExtensionDays"), b.review.max_extension_days, a.review.max_extension_days),
        (("review", "maxCaseDays"), b.review.max_case_days, a.review.max_case_days),
        (
            ("collection", "maxWindowDays"),
            b.collection.max_window_days,
            a.collection.max_window_days,
        ),
        (("retention", "noFindingDays"), b.retention.no_finding_days, a.retention.no_finding_days),
        (
            ("retention", "referredHrYears"),
            b.retention.referred_hr_years,
            a.retention.referred_hr_years,
        ),
    )
    return [_number(A.INSIDER_TIME_LIMIT, parts, x, y) for parts, x, y in pairs]


def _reveal(before: CompiledInsider, after: CompiledInsider) -> list[ImpactDiffLine | None]:
    b, a = before.guardrails.reveal, after.guardrails.reveal
    return [
        _number(A.INSIDER_REVEAL, ("reveal", "defaultDays"), b.default_days, a.default_days),
        _number(A.INSIDER_REVEAL, ("reveal", "maxDays"), b.max_days, a.max_days),
        _number(A.INSIDER_REVEAL, ("reveal", "maxReaders"), b.max_readers, a.max_readers),
    ]


def _references(before: CompiledInsider, after: CompiledInsider) -> list[ImpactDiffLine | None]:
    b, a = before.guardrails, after.guardrails
    return [
        _line(
            A.INSIDER_REFERENCE,
            _at("dpiaReference"),
            _hash(b.dpia_reference),
            _hash(a.dpia_reference),
            D.BOTH,
        ),
        _line(
            A.INSIDER_REFERENCE,
            _at("employeeNoticeReference"),
            _hash(b.employee_notice_reference),
            _hash(a.employee_notice_reference),
            D.BOTH,
        ),
        _line(
            A.INSIDER_REFERENCE, _at("validated"), _flag(b.validated), _flag(a.validated), D.BOTH
        ),
        _line(A.INSIDER_REFERENCE, _at("notes"), _hash(b.notes), _hash(a.notes), D.BOTH),
    ]


def _kept(lines: Iterable[ImpactDiffLine | None]) -> list[ImpactDiffLine]:
    return [line for line in lines if line is not None]


def structural_diff(before: CompiledInsider, after: CompiledInsider) -> list[ImpactDiffLine]:
    """Every change from ``before`` (PROD) to ``after`` (the candidate), in document order."""
    return _kept(
        [
            *_references(before, after),
            *_trigger_kinds(before, after),
            *_legal_entities(before, after),
            *_time_limits(before, after),
            *_reveal(before, after),
        ]
    )
