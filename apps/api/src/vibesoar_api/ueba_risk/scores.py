"""From what the worker stored to the risk page's scores (pure functions, no database).

Masking is decided before this module runs: ``restricted`` is the ``uebaHr`` envelope only
when ``vibesoar_policy.need_to_know`` let it through for the caller, else ``None``. With
``None`` a restricted factor keeps its name and weight and loses every value, the scores
including it are ``None``, and the history leaves its points out.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from vibesoar_api.ueba_risk.stored import (
    MAX_SCORE,
    StoredAlert,
    StoredAlertRisk,
    StoredFactor,
    StoredRestricted,
    StoredScore,
    band_of,
    is_restricted,
    points_of,
    public_score,
)
from vibesoar_contracts.decisions import DecisionStatus, ScoreRecord
from vibesoar_contracts.ueba import (
    MAX_HISTORY,
    RiskBand,
    RiskEvidenceKind,
    RiskFactor,
    RiskFactorStatus,
    RiskPeerGroup,
    RiskRestricted,
    RiskScore,
    RiskScoredBy,
    RiskScoredByKind,
    RiskScoreMode,
    RiskScorePoint,
    RiskVerdict,
)
from vibesoar_policy.need_to_know import HR_TOPIC

BUILTIN_PROVIDER: Final = "builtin"
EVIDENCE_KINDS: Final[dict[str, RiskEvidenceKind]] = {
    "off_hours_activity": RiskEvidenceKind.SIGN_INS,
    "unusual_sign_in_location": RiskEvidenceKind.SIGN_INS,
    "bulk_downloads": RiskEvidenceKind.DATA_ACCESS,
    "hr_signals": RiskEvidenceKind.HR,
    "malware_on_own_device": RiskEvidenceKind.ENDPOINT,
}
"""What stands behind each factor of KNOTS Simple UEBA; a product's factor is ``other``."""
BAND_OF_PRIORITY: Final[dict[str, RiskBand]] = {
    "CRITICAL": RiskBand.HIGH,
    "HIGH": RiskBand.HIGH,
    "MEDIUM": RiskBand.MEDIUM,
    "LOW": RiskBand.LOW,
    "INFO": RiskBand.LOW,
}
"""An alert-risk product's band is its own priority of the user's top alert, not KNOTS'
thresholds; without a known priority, KNOTS' bands over the score."""
MAX_LABEL: Final = 120
MAX_OBSERVED: Final = 300


@dataclass(frozen=True)
class FinishedDecision:
    """One finished ``ueba_user_risk`` decision, as the history reads it."""

    decided_at: datetime
    status: DecisionStatus
    flow_id: str | None
    flow_version: int | None
    fallback_reason: str | None
    record: ScoreRecord


def _evidence_kind(factor_id: str, mode: RiskScoreMode) -> RiskEvidenceKind:
    if mode is RiskScoreMode.OVERLAY:
        return RiskEvidenceKind.OTHER
    return EVIDENCE_KINDS.get(factor_id, RiskEvidenceKind.OTHER)


def _factor(factor: StoredFactor, mode: RiskScoreMode, need_to_know: str | None) -> RiskFactor:
    status = RiskFactorStatus(factor.status)
    if status is RiskFactorStatus.RESTRICTED:
        return _masked(factor, mode, need_to_know or HR_TOPIC)
    return RiskFactor(
        id=factor.id,
        label=factor.label,
        status=status,
        evidence_kind=_evidence_kind(factor.id, mode),
        need_to_know=need_to_know,
        points=factor.points if factor.points is not None else 0,
        max_points=factor.max_points,
        observed=factor.observed,
        evidence=factor.evidence or None,
    )


def _masked(factor: StoredFactor, mode: RiskScoreMode, topic: str) -> RiskFactor:
    """A restricted factor without its value: name and weight only."""
    return RiskFactor(
        id=factor.id,
        label=factor.label,
        status=RiskFactorStatus.RESTRICTED,
        evidence_kind=_evidence_kind(factor.id, mode),
        need_to_know=topic,
        max_points=factor.max_points,
    )


def _scored_by(stored: StoredScore) -> RiskScoredBy:
    if stored.mode == "overlay":
        return RiskScoredBy(kind=RiskScoredByKind.PRODUCT, connector_id=stored.source)
    decision = stored.decision
    if (
        decision is not None
        and decision.status == "decided"
        and decision.flow_id is not None
        and decision.version is not None
    ):
        return RiskScoredBy(
            kind=RiskScoredByKind.FLOW, flow_id=decision.flow_id, version=decision.version
        )
    reason = decision.fallback_reason if decision is not None else None
    return RiskScoredBy(kind=RiskScoredByKind.DEFAULT, fallback_reason=reason)


def _point_scored_by(decision: FinishedDecision) -> RiskScoredBy:
    if (
        decision.status is DecisionStatus.DECIDED
        and decision.flow_id is not None
        and decision.flow_version is not None
    ):
        return RiskScoredBy(
            kind=RiskScoredByKind.FLOW, flow_id=decision.flow_id, version=decision.flow_version
        )
    return RiskScoredBy(kind=RiskScoredByKind.DEFAULT, fallback_reason=decision.fallback_reason)


def history_point(decision: FinishedDecision, *, revealed: bool) -> RiskScorePoint:
    """One decision as a history point: the public score as the worker stores it, and
    the restricted parts only for a holder of the topic."""
    record = decision.record
    factor_points = {
        f.name: points_of(f.points)
        for f in record.factors
        if revealed or not is_restricted(f.name, f.need_to_know)
    }
    score = public_score(record)
    at = decision.decided_at
    return RiskScorePoint(
        at=at if at.tzinfo is not None else at.replace(tzinfo=UTC),
        score=score,
        band=RiskBand(band_of(score)),
        score_with_restricted=record.score if revealed else None,
        factor_points=factor_points,
        scored_by=_point_scored_by(decision),
    )


def risk_score(
    stored: StoredScore,
    restricted: StoredRestricted | None,
    *,
    has_envelope: bool,
    envelope_topic: str | None,
    decisions: Sequence[FinishedDecision] = (),
) -> RiskScore:
    """The page's score of one source. ``restricted`` is the envelope the caller may read
    (``None``: masked or absent); ``has_envelope``: one is stored (masked or not)."""
    mode = RiskScoreMode(stored.mode)
    topic = restricted.need_to_know if restricted is not None else (envelope_topic or HR_TOPIC)
    revealed = {f.id: f for f in restricted.factors} if restricted is not None else {}
    restricted_ids = list(
        dict.fromkeys(
            [
                *stored.restricted_factors,
                *(f.id for f in stored.factors if f.status == "restricted"),
            ]
        )
    )
    factors: list[RiskFactor] = []
    for factor in stored.factors:
        if factor.id in restricted_ids or factor.status == "restricted":
            shown = revealed.get(factor.id)
            factors.append(
                _factor(shown, mode, topic) if shown is not None else _masked(factor, mode, topic)
            )
        else:
            factors.append(_factor(factor, mode, None))
    part: RiskRestricted | None = None
    if restricted_ids or has_envelope:
        part = RiskRestricted(
            need_to_know=topic,
            masked=restricted is None,
            factor_ids=restricted_ids,
            score_with_restricted=None if restricted is None else restricted.score_with_restricted,
            band_with_restricted=(
                None if restricted is None else RiskBand(restricted.band_with_restricted)
            ),
            verdict_with_restricted=(
                None
                if restricted is None or restricted.verdict_with_restricted is None
                else RiskVerdict(restricted.verdict_with_restricted)
            ),
        )
    history = (
        [history_point(d, revealed=restricted is not None) for d in decisions][-MAX_HISTORY:]
        if mode is RiskScoreMode.BUILTIN
        else []
    )
    peer = stored.peer_group
    return RiskScore(
        provider=BUILTIN_PROVIDER if mode is RiskScoreMode.BUILTIN else stored.source,
        mode=mode,
        score=stored.score,
        max_score=stored.max_score,
        band=RiskBand(stored.band),
        verdict=None if stored.verdict is None else RiskVerdict(stored.verdict),
        complete=stored.complete,
        window_days=stored.window_days,
        weights_version=stored.weights_version,
        computed_at=stored.computed_at,
        scored_by=_scored_by(stored),
        peer_group=(
            None if peer is None else RiskPeerGroup(id=peer.id, label=peer.label, size=peer.size)
        ),
        factors=factors,
        restricted=part,
        history=history,
    )


def _alert_observed(alert: StoredAlert) -> str:
    """An external product's alert risk (FT-022), as the factor's observed text."""
    priority = f" ({alert.priority})" if alert.priority else ""
    when = f"{alert.created_at.astimezone(UTC):%Y-%m-%d %H:%M} UTC"
    text = f"Alert risk score {alert.risk_score}{priority}, {when}."
    if alert.rule_names:
        text += " Rules: " + "; ".join(" ".join(n.split()) for n in alert.rule_names) + "."
    return text[:MAX_OBSERVED]


def _alert_factor(index: int, alert: StoredAlert) -> RiskFactor:
    return RiskFactor(
        id=f"alert_{index}",
        label=" ".join(alert.name.split())[:MAX_LABEL] or f"alert_{index}",
        status=RiskFactorStatus.OBSERVED,
        evidence_kind=RiskEvidenceKind.OTHER,
        points=min(MAX_SCORE, alert.risk_score),
        max_points=MAX_SCORE,
        observed=_alert_observed(alert),
        evidence={
            "riskScore": alert.risk_score,
            "rules": alert.rules,
            "techniques": alert.techniques,
        },
    )


def alert_risk_score(stored: StoredAlertRisk) -> RiskScore:
    """A product's alert risk as a score of its own: the highest alert risk score of its
    alerts about the user (capped at 100 on the page; the alert keeps the product's own
    number in its evidence), the band from the product's priority, and one factor per
    alert. No history: the product keeps it."""
    score = min(MAX_SCORE, stored.score)
    band = BAND_OF_PRIORITY.get(stored.priority or "") or RiskBand(band_of(score))
    return RiskScore(
        provider=stored.source,
        mode=RiskScoreMode.ALERT_RISK,
        score=score,
        max_score=MAX_SCORE,
        band=band,
        verdict=None,
        complete=stored.complete,
        window_days=stored.window_days,
        weights_version=stored.rule_version,
        computed_at=stored.computed_at,
        scored_by=RiskScoredBy(kind=RiskScoredByKind.PRODUCT, connector_id=stored.source),
        factors=[_alert_factor(i, a) for i, a in enumerate(stored.alerts, start=1)],
    )
