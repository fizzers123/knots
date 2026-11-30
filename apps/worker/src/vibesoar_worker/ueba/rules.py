"""The KNOTS default of KNOTS Simple UEBA: the score rules over a :class:`UebaContext`.

The same rules as the shipped decision flow ``flows/simple-ueba`` with its default
parameters, written against ``weights.py``. KNOTS decides with them when no flow is in
PROD or its run fails (SIMPLE S4, ADR 0016), and ``scoring.score_user`` uses them for
scores outside a decision. A test runs both on the same contexts and compares.

The result is a contract :class:`ScoreRecord`, exactly what the flow emits:

- one factor per rule, ``name`` from the catalog, ``weight`` its cap, ``value`` what was
  counted, ``points`` what it adds, ``messageKey`` ``ueba.factor.<name>`` (or
  ``ueba.factor.unavailable`` with ``fields.available: false`` when the source is not
  connected) and typed ``fields`` that explain it;
- the HR factor carries ``needToKnow: hr``;
- ``score`` is the sum of every factor, HR included; ``verdict`` is judged **without**
  need-to-know factors, so it can be shown to everyone. The verdict including them is
  in the HR factor's field ``verdictWithRestricted``.

Pure functions: no database, no connectors, no clock.
"""

import math
import re
import statistics
from collections.abc import Sequence
from datetime import timedelta
from typing import Final

from vibesoar_contracts.decisions import FieldValue, ScoreFactor, ScoreRecord, Verdict
from vibesoar_worker.ueba import weights
from vibesoar_worker.ueba.context import SignInDay, UebaContext
from vibesoar_worker.ueba.weights import FactorId

HR_NEED_TO_KNOW: Final = "hr"
MESSAGE_PREFIX: Final = "ueba.factor"
UNAVAILABLE_KEY: Final = f"{MESSAGE_PREFIX}.unavailable"
UNKNOWN_PLACE: Final = "unknown location"
FIELD_TEXT_MAX: Final = 200

FACTOR_ORDER: Final[tuple[FactorId, ...]] = (
    FactorId.OFF_HOURS_ACTIVITY,
    FactorId.BULK_DOWNLOADS,
    FactorId.UNUSUAL_SIGN_IN_LOCATION,
    FactorId.HR_SIGNALS,
    FactorId.MALWARE_ON_OWN_DEVICE,
)
_START: Final = weights.BUSINESS_START.strftime("%H:%M")
_END: Final = weights.BUSINESS_END.strftime("%H:%M")
_SATURDAY: Final = 5
_UNSAFE = re.compile(r"[\x00-\x1f\x7f<>]+")


def field_text(value: str) -> str:
    """A finding field's text: no control characters or angle brackets, at most 200."""
    return " ".join(_UNSAFE.sub(" ", value).split())[:FIELD_TEXT_MAX]


def _factor(
    factor_id: FactorId,
    points: float,
    value: float,
    fields: dict[str, FieldValue],
) -> ScoreFactor:
    cap = float(weights.MAX_POINTS[factor_id])
    return ScoreFactor(
        name=factor_id.value,
        weight=cap,
        value=value,
        points=min(cap, max(0.0, points)),
        message_key=f"{MESSAGE_PREFIX}.{factor_id.value}",
        fields={"available": True, **fields},
        need_to_know=HR_NEED_TO_KNOW if factor_id in weights.RESTRICTED_FACTORS else None,
    )


def unavailable(factor_id: FactorId) -> ScoreFactor:
    """The source is not connected: 0 points, the score is incomplete."""
    return ScoreFactor(
        name=factor_id.value,
        weight=float(weights.MAX_POINTS[factor_id]),
        value=0.0,
        points=0.0,
        message_key=UNAVAILABLE_KEY,
        fields={"available": False},
        need_to_know=HR_NEED_TO_KNOW if factor_id in weights.RESTRICTED_FACTORS else None,
    )


def _median(values: Sequence[int]) -> float:
    return float(statistics.median(values)) if values else 0.0


def is_off_hours_day(day: SignInDay) -> bool:
    """A day with a sign-in outside Monday to Friday, 07:00 to 19:00 local time."""
    return day.weekday >= _SATURDAY or day.first < _START or day.last >= _END


def _off_hours_days(days: Sequence[SignInDay]) -> int:
    return len({d.day for d in days if is_off_hours_day(d)})


def off_hours(context: UebaContext) -> ScoreFactor:
    """6 points per day with off-hours sign-ins above the peers' median (rounded up)."""
    if not context.sources.sign_ins:
        return unavailable(FactorId.OFF_HOURS_ACTIVITY)
    own = _off_hours_days(context.sign_in_days)
    median = math.ceil(_median([_off_hours_days(p) for p in context.peer_sign_in_days]))
    points = max(0, own - median) * weights.OFF_HOURS_POINTS_PER_DAY
    return _factor(
        FactorId.OFF_HOURS_ACTIVITY,
        points,
        own,
        {"offHoursDays": own, "peerMedian": median},
    )


def bulk_downloads(context: UebaContext) -> ScoreFactor:
    """8 points per day with at least 500 files read and 3 x the peers' median."""
    if not context.sources.file_activity:
        return unavailable(FactorId.BULK_DOWNLOADS)
    peer_median = _median(context.peer_file_reads)
    threshold = max(weights.BULK_MIN_FILES, math.ceil(weights.BULK_PEER_FACTOR * peer_median))
    days = sorted({f.day for f in context.file_activity if f.files_read >= threshold})
    fields: dict[str, FieldValue] = {"bulkDays": len(days), "threshold": threshold}
    if days:
        fields["lastBulkDay"] = days[-1].isoformat()
    return _factor(
        FactorId.BULK_DOWNLOADS, len(days) * weights.BULK_POINTS_PER_DAY, len(days), fields
    )


def unusual_location(context: UebaContext) -> ScoreFactor:
    """10 points per place that is neither the office nor one a peer signed in from."""
    if not context.sources.sign_ins:
        return unavailable(FactorId.UNUSUAL_SIGN_IN_LOCATION)
    own = sorted({p or UNKNOWN_PLACE for p in context.sign_in_places})
    usual = {p.lower() for p in context.peer_places}
    if context.office:
        usual.add(context.office.lower())
    usual.discard(UNKNOWN_PLACE)
    unusual = [p for p in own if p.lower() not in usual]
    return _factor(
        FactorId.UNUSUAL_SIGN_IN_LOCATION,
        len(unusual) * weights.LOCATION_POINTS_PER_PLACE,
        len(unusual),
        {
            "places": len(own),
            "unusualPlaces": len(unusual),
            "placeNames": field_text(", ".join(own)),
            "unusualNames": field_text(", ".join(unusual)),
        },
    )


def hr_signals(context: UebaContext) -> ScoreFactor:
    """Need-to-know ``hr``: an active notice period 16, a recent role change 8."""
    if not context.sources.hr:
        return unavailable(FactorId.HR_SIGNALS)
    today = context.today
    own = [s for s in context.hr_signals if s.effective_from <= today]
    notice = any(
        s.kind.value == "notice_period" and (s.effective_to is None or s.effective_to >= today)
        for s in own
    )
    since = today - timedelta(days=weights.ROLE_CHANGE_WINDOW_DAYS)
    role_change = any(s.kind.value == "role_change" and s.effective_from >= since for s in own)
    points = (weights.HR_NOTICE_PERIOD_POINTS if notice else 0) + (
        weights.HR_ROLE_CHANGE_POINTS if role_change else 0
    )
    return _factor(
        FactorId.HR_SIGNALS,
        points,
        int(notice) + int(role_change),
        {
            "noticePeriod": notice,
            "roleChange": role_change,
            "roleChangeWindowDays": weights.ROLE_CHANGE_WINDOW_DAYS,
        },
    )


def malware(context: UebaContext) -> ScoreFactor:
    """14 points when the user's own device had malware in the window."""
    if not context.sources.endpoint:
        return unavailable(FactorId.MALWARE_ON_OWN_DEVICE)
    alerts = context.malware_alerts
    if not alerts:
        return _factor(FactorId.MALWARE_ON_OWN_DEVICE, 0, 0, {"alerts": 0})
    last = alerts[-1]
    fields: dict[str, FieldValue] = {
        "alerts": len(alerts),
        "lastDay": last.day.isoformat(),
        "today": last.day == context.today,
        "device": field_text(last.device),
    }
    if last.threat:
        fields["threat"] = field_text(last.threat)
    return _factor(FactorId.MALWARE_ON_OWN_DEVICE, weights.MALWARE_POINTS, len(alerts), fields)


RULES: Final = (off_hours, bulk_downloads, unusual_location, hr_signals, malware)


def verdict_of(factors: Sequence[ScoreFactor], score: int) -> Verdict:
    """``review`` from 30; ``likely_victim`` when only the own device was hit; else
    ``low_risk``. Judged on the factors given (the caller leaves out need-to-know ones)."""
    if score >= weights.MEDIUM_FROM:
        return Verdict.REVIEW
    hit = any(f.points > 0 for f in factors if f.name == FactorId.MALWARE_ON_OWN_DEVICE)
    behaviour = [f for f in factors if f.name != FactorId.MALWARE_ON_OWN_DEVICE]
    if hit and all(f.points == 0 for f in behaviour):
        return Verdict.LIKELY_VICTIM
    return Verdict.LOW_RISK


def score_of(factors: Sequence[ScoreFactor]) -> int:
    return min(weights.MAX_SCORE, round(sum(f.points for f in factors)))


def default_record(subject: str, context: UebaContext) -> ScoreRecord:
    """The KNOTS default's score of ``subject`` (``user:<login>``)."""
    factors = [rule(context) for rule in RULES]
    public = [f for f in factors if f.need_to_know is None]
    verdict = verdict_of(public, score_of(public))
    with_restricted = verdict_of(factors, score_of(factors))
    factors = [
        f.model_copy(
            update={"fields": {**f.fields, "verdictWithRestricted": with_restricted.value}}
        )
        if f.need_to_know is not None
        else f
        for f in factors
    ]
    return ScoreRecord(subject=subject, score=score_of(factors), factors=factors, verdict=verdict)
