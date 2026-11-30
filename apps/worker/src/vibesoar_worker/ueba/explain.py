"""From a decision's :class:`ScoreRecord` to what KNOTS stores on the user entity.

The record comes from the decision flow or the KNOTS default (``rules.py``); this module
is plumbing and policy, and it is KNOTS', not the flow's:

- **Need-to-know** (NFR-07). The factors in ``weights.RESTRICTED_FACTORS`` (HR signals)
  and every factor a flow marks ``needToKnow`` go into the restricted ``uebaHr``
  envelope only; the public breakdown shows them as a placeholder, and the public score
  leaves their points out. KNOTS applies this whatever the flow says. If a flow forgets
  ``needToKnow`` on the HR factor, its verdict is not trusted either: KNOTS judges the
  public verdict itself (``rules.verdict_of``).
- **Availability** comes from KNOTS' own knowledge of the sources (the context), not
  from the flow: a factor whose source was not connected is ``unavailable``.
- **Texts.** The ``observed`` English text and the ``evidence`` counts are built here
  from the factor's typed fields, as the KNOTS default always wrote them; a flow writes
  no free text (ADR 0016).
"""

from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Final

from vibesoar_contracts.decisions import FieldValue, ScoreFactor, ScoreRecord
from vibesoar_contracts.decisions import Verdict as DecisionVerdict
from vibesoar_worker.ueba import weights
from vibesoar_worker.ueba.context import UebaContext
from vibesoar_worker.ueba.models import (
    BUILTIN_SOURCE,
    Factor,
    FactorStatus,
    Mode,
    RestrictedUeba,
    ScoredUser,
    UebaDecision,
    UebaScore,
    Verdict,
    band_for,
)
from vibesoar_worker.ueba.rules import FACTOR_ORDER, HR_NEED_TO_KNOW, score_of, verdict_of
from vibesoar_worker.ueba.weights import FactorId

_WHAT: Final = {
    FactorId.OFF_HOURS_ACTIVITY: "sign-in",
    FactorId.BULK_DOWNLOADS: "file activity",
    FactorId.UNUSUAL_SIGN_IN_LOCATION: "sign-in",
    FactorId.HR_SIGNALS: "HR",
    FactorId.MALWARE_ON_OWN_DEVICE: "endpoint",
}
_EVIDENCE: Final = {
    FactorId.OFF_HOURS_ACTIVITY: ("offHoursDays", "peerMedian"),
    FactorId.BULK_DOWNLOADS: ("bulkDays", "threshold"),
    FactorId.UNUSUAL_SIGN_IN_LOCATION: ("places", "unusualPlaces"),
    FactorId.HR_SIGNALS: ("noticePeriod", "roleChange"),
    FactorId.MALWARE_ON_OWN_DEVICE: ("alerts",),
}
_VERDICTS: Final = {v.value for v in Verdict}


def restricted_placeholder(factor_id: FactorId | str, label: str, max_points: int) -> Factor:
    """What the public breakdown shows for a restricted factor: its name, nothing else."""
    return Factor(
        id=str(factor_id),
        label=label,
        status=FactorStatus.RESTRICTED,
        max_points=max_points,
    )


def total(factors: Iterable[Factor]) -> int:
    return min(weights.MAX_SCORE, sum(f.points or 0 for f in factors))


def _int(fields: Mapping[str, FieldValue], key: str) -> int:
    value = fields.get(key)
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return round(value)
    return 0


def _str(fields: Mapping[str, FieldValue], key: str) -> str:
    value = fields.get(key)
    return value if isinstance(value, str) else ""


def available(factor_id: FactorId, context: UebaContext) -> bool:
    sources = context.sources
    return {
        FactorId.OFF_HOURS_ACTIVITY: sources.sign_ins,
        FactorId.BULK_DOWNLOADS: sources.file_activity,
        FactorId.UNUSUAL_SIGN_IN_LOCATION: sources.sign_ins,
        FactorId.HR_SIGNALS: sources.hr,
        FactorId.MALWARE_ON_OWN_DEVICE: sources.endpoint,
    }[factor_id]


def observed_text(factor_id: FactorId, fields: Mapping[str, FieldValue], window: int) -> str:
    """The English explanation of a factor from its fields."""
    if factor_id is FactorId.OFF_HOURS_ACTIVITY:
        days = _int(fields, "offHoursDays")
        if days == 0:
            return f"None in {window} days"
        return f"{days} day(s) with off-hours sign-ins, peer median {_int(fields, 'peerMedian')}"
    if factor_id is FactorId.BULK_DOWNLOADS:
        days = _int(fields, "bulkDays")
        if days == 0:
            return "None"
        return (
            f"{days} day(s) with at least {_int(fields, 'threshold')} files read, "
            f"last {_str(fields, 'lastBulkDay')}"
        )
    if factor_id is FactorId.UNUSUAL_SIGN_IN_LOCATION:
        if _int(fields, "places") == 0:
            return f"No successful sign-ins in {window} days"
        if _int(fields, "unusualPlaces") == 0:
            return f"{_str(fields, 'placeNames')} only"
        return f"New for the peer group: {_str(fields, 'unusualNames')}"
    if factor_id is FactorId.HR_SIGNALS:
        notice = _int(fields, "noticePeriod") > 0
        role_change = _int(fields, "roleChange") > 0
        role_window = _int(fields, "roleChangeWindowDays") or weights.ROLE_CHANGE_WINDOW_DAYS
        return ", ".join(
            [
                "In notice period" if notice else "No notice period",
                f"role change in the last {role_window} days" if role_change else "no role change",
            ]
        )
    alerts = _int(fields, "alerts")
    if alerts == 0:
        return f"None in {window} days"
    day = "today" if fields.get("today") is True else _str(fields, "lastDay")
    threat = _str(fields, "threat")
    return f"Yes, {day}: {_str(fields, 'device')}{f' ({threat})' if threat else ''}"


def _points(factor: ScoreFactor) -> int:
    return min(100, max(0, round(factor.points)))


def factor_of(record_factor: ScoreFactor, context: UebaContext) -> Factor:
    """One stored factor (public or restricted view) of a record factor."""
    factor_id = FactorId(record_factor.name)
    cap = min(100, round(record_factor.weight))
    label = weights.FACTOR_LABELS[factor_id]
    if not available(factor_id, context):
        return Factor(
            id=factor_id.value,
            label=label,
            status=FactorStatus.UNAVAILABLE,
            observed=f"No {_WHAT[factor_id]} source available",
            points=_points(record_factor),
            max_points=cap,
        )
    fields = record_factor.fields
    return Factor(
        id=factor_id.value,
        label=label,
        status=FactorStatus.OBSERVED,
        observed=observed_text(factor_id, fields, context.window_days),
        evidence={key: _int(fields, key) for key in _EVIDENCE[factor_id]},
        points=_points(record_factor),
        max_points=cap,
    )


def _restricted(factor: ScoreFactor) -> bool:
    return factor.need_to_know is not None or factor.name in weights.RESTRICTED_FACTORS


def _verdict(value: DecisionVerdict | str | None) -> Verdict | None:
    text = value.value if isinstance(value, DecisionVerdict) else value
    return Verdict(text) if text in _VERDICTS else None


def to_scored(
    user_id: str,
    record: ScoreRecord,
    context: UebaContext,
    *,
    computed_at: datetime,
    decision: UebaDecision | None = None,
    weights_version: str = weights.WEIGHTS_VERSION,
    context_sha256: str | None = None,
) -> ScoredUser:
    """The public ``ueba`` attribute and the ``uebaHr`` envelope of one decision."""
    by_name = {f.name: f for f in record.factors}
    ordered = [by_name[f.value] for f in FACTOR_ORDER if f.value in by_name]
    public_record = [f for f in ordered if not _restricted(f)]
    restricted_record = [f for f in ordered if _restricted(f)]
    public_factors = [
        restricted_placeholder(
            f.name, weights.FACTOR_LABELS[FactorId(f.name)], min(100, round(f.weight))
        )
        if _restricted(f)
        else factor_of(f, context)
        for f in ordered
    ]
    public_score = score_of(public_record)
    trusted = all(
        f.need_to_know == HR_NEED_TO_KNOW
        for f in restricted_record
        if f.name in weights.RESTRICTED_FACTORS
    )
    verdict = (_verdict(record.verdict) if trusted else None) or Verdict(
        verdict_of(public_record, public_score).value
    )
    full_score = record.score
    carried = next(
        (v for f in restricted_record if (v := _verdict(_str(f.fields, "verdictWithRestricted")))),
        None,
    )
    with_restricted = carried or Verdict(verdict_of(ordered, full_score).value)
    complete = all(available(FactorId(f.name), context) for f in public_record)
    public = UebaScore(
        mode=Mode.BUILTIN,
        source=BUILTIN_SOURCE,
        score=public_score,
        band=band_for(public_score),
        verdict=verdict,
        peer_group=context.peer_group,
        factors=public_factors,
        restricted_factors=[f.name for f in restricted_record],
        complete=complete,
        window_days=context.window_days,
        weights_version=weights_version,
        decision=decision,
        computed_at=computed_at,
    )
    restricted = RestrictedUeba(
        factors=[factor_of(f, context) for f in restricted_record],
        score_with_restricted=full_score,
        band_with_restricted=band_for(full_score),
        verdict_with_restricted=with_restricted,
        context_sha256=context_sha256,
        computed_at=computed_at,
    )
    return ScoredUser(user_id=user_id, public=public, restricted=restricted)
