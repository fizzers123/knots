"""The shadow evaluation of a ``detection`` version in TEST (ADR 0025 S1, ADR 0017 C6).

While a version is ``in_test``, every stored PROD signal is decided by PROD's standing
rules and by the candidate's (``vibesoar_policy.suppressions.standing_match``, the same
rule the correlator runs). The counts go to the ``running`` window the life cycle opened at
deploy-test (``config_shadow_evaluations``): ``same``; ``newly_visible`` as ``newlyAllowed``
(the candidate lets a signal through PROD hides); ``newly_suppressed`` as ``newlyDenied``.
Counts only, no breakdown (it is RBAC's role and action shape). A window that holds
``config_shadow_min_hours`` (24) and ``config_shadow_min_decisions`` (1000) is closed
``completed`` and the next one opens, as the RBAC loader does; the gate counts completed
windows the promoter reviewed.

The signals are taken in order of receipt from the window's start, skipping the ones the
window has counted (its decisions so far), and only once they are two minutes old, so a
signal whose transaction commits late is not skipped. Both compiled values are verified
(their hashes and the domain's guardrails) before they decide anything; a value that fails
is not evaluated (logged by ids only).
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final
from uuid import uuid4

import structlog
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.config import (
    ConfigDomainId,
    ConfigVersionStatus,
    ShadowEvaluationStatus,
)
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_db import models as db
from vibesoar_policy.config.detection.compiled import CompiledDetection
from vibesoar_policy.config.detection.spec import detection_value
from vibesoar_policy.config.domains import spec_for
from vibesoar_policy.suppressions import MatchSignal, standing_match
from vibesoar_worker.config.core.verify import LoadRefusedError, verify_compiled

log = structlog.get_logger("vibesoar.suppressions.shadow")

LAG: Final = timedelta(minutes=2)
BATCH: Final = 5000


@dataclass(frozen=True)
class ShadowCounts:
    same: int = 0
    newly_visible: int = 0
    newly_suppressed: int = 0

    @property
    def decisions(self) -> int:
        return self.same + self.newly_visible + self.newly_suppressed


def decide(
    signals: list[MatchSignal], prod: CompiledDetection, candidate: CompiledDetection
) -> ShadowCounts:
    """The standing disposition of each signal under both versions (pure)."""
    same = visible = hidden = 0
    for signal in signals:
        before = standing_match(prod.standing, signal) is not None
        after = standing_match(candidate.standing, signal) is not None
        if before == after:
            same += 1
        elif before:
            visible += 1
        else:
            hidden += 1
    return ShadowCounts(same, visible, hidden)


def _verified(row: db.ConfigVersion) -> CompiledDetection | None:
    try:
        compiled, _ = verify_compiled(
            row.compiled,
            row.compiled_sha256,
            row.compiled_sha256,
            spec_for(ConfigDomainId.DETECTION),
        )
    except LoadRefusedError:
        log.warning("suppressions.shadow_refused", version=row.version)
        return None
    return detection_value(compiled)


async def _version(session: AsyncSession, *status: ConfigVersionStatus) -> db.ConfigVersion | None:
    return await session.scalar(
        select(db.ConfigVersion)
        .where(
            db.ConfigVersion.domain == ConfigDomainId.DETECTION,
            db.ConfigVersion.status.in_(status),
        )
        .order_by(db.ConfigVersion.version.desc())
        .limit(1)
    )


async def evaluate(
    session: AsyncSession,
    now: datetime,
    *,
    min_hours: float,
    min_decisions: int,
    batch: int = BATCH,
) -> ShadowCounts:
    """Add the next batch of PROD signals to the running window, if a candidate is in TEST.
    In the caller's transaction (system scope). The life cycle opens windows, the sweep
    never does: without a running window nothing is added."""
    candidate_row = await _version(session, ConfigVersionStatus.IN_TEST)
    prod_row = await _version(session, ConfigVersionStatus.IN_PROD, ConfigVersionStatus.DEGRADED)
    if candidate_row is None or prod_row is None:
        return ShadowCounts()
    window = await session.scalar(
        select(db.ConfigShadowEvaluation)
        .where(
            db.ConfigShadowEvaluation.version_id == candidate_row.id,
            db.ConfigShadowEvaluation.prod_version_id == prod_row.id,
            db.ConfigShadowEvaluation.status == ShadowEvaluationStatus.RUNNING,
        )
        .order_by(db.ConfigShadowEvaluation.started_at.desc())
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if window is None:
        return ShadowCounts()
    candidate, prod = _verified(candidate_row), _verified(prod_row)
    if candidate is None or prod is None:
        return ShadowCounts()
    counted = window.same + window.newly_allowed + window.newly_denied
    rows = await session.execute(
        select(
            db.Signal.source_id,
            db.Signal.kind,
            db.Signal.severity,
            db.Signal.title,
            db.Signal.classification,
            db.Signal.entity_refs,
            db.Signal.testing,
        )
        .where(
            db.Signal.received_at >= window.started_at,
            db.Signal.received_at < now - LAG,
            db.Signal.testing.is_(False),
        )
        .order_by(db.Signal.received_at, db.Signal.id)
        .offset(counted)
        .limit(batch)
    )
    signals = [
        MatchSignal(
            source_id=str(r.source_id),
            kind=SignalKind(r.kind),
            severity=SignalSeverity(r.severity),
            title=str(r.title),
            classification=Classification(r.classification),
            entity_ids=tuple(str(e) for e in r.entity_refs),
        )
        for r in rows
    ]
    found = decide(signals, prod, candidate)
    if found.decisions == 0:
        return found
    await session.execute(
        update(db.ConfigShadowEvaluation)
        .where(db.ConfigShadowEvaluation.id == window.id)
        .values(
            same=db.ConfigShadowEvaluation.same + found.same,
            newly_allowed=db.ConfigShadowEvaluation.newly_allowed + found.newly_visible,
            newly_denied=db.ConfigShadowEvaluation.newly_denied + found.newly_suppressed,
        )
    )
    total = counted + found.decisions
    age_hours = (now - window.started_at).total_seconds() / 3600
    if age_hours >= min_hours and total >= min_decisions:
        await session.execute(
            update(db.ConfigShadowEvaluation)
            .where(db.ConfigShadowEvaluation.id == window.id)
            .values(status=ShadowEvaluationStatus.COMPLETED, ended_at=now)
        )
        session.add(
            db.ConfigShadowEvaluation(
                id=uuid4(),
                version_id=candidate_row.id,
                prod_version_id=prod_row.id,
                status=ShadowEvaluationStatus.RUNNING,
                started_at=now,
            )
        )
        log.info("suppressions.shadow_window_completed", decisions=total)
    await session.flush()
    return found
