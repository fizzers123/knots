"""Overlay mode: an external UEBA product scores, KNOTS imports the result.

The provider is the connector configured as step provider for ``ueba``/``detect``. It
answers one of:

- ``ueba_score`` with ``{"userId": "<login>"}``: one ``ExternalScore`` item (Sentinel UEBA,
  Exabeam and the like, through their connector).
- ``risky_user`` (Entra ID Identity Protection): the risk level is mapped to a score.

Peer groups still come from the directory. Factors the product marks ``restricted`` go
into the ``uebaHr`` envelope and are kept out of the public score, as in built-in mode.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

import structlog
from pydantic import ValidationError

from vibesoar_connector_sdk import ConnectorError, ConnectorRegistry, ConnectorRunner, SdkError
from vibesoar_worker.ueba import weights
from vibesoar_worker.ueba.models import (
    DirectoryUser,
    Factor,
    FactorStatus,
    Mode,
    PeerGroup,
    RestrictedUeba,
    ScoredUser,
    UebaScore,
    band_for,
)
from vibesoar_worker.ueba.payloads import (
    RISKY_USER_QUERY,
    UEBA_SCORE_QUERY,
    EntraRiskyUser,
    ExternalFactor,
    ExternalScore,
)
from vibesoar_worker.ueba.peer_groups import build_peer_groups
from vibesoar_worker.ueba.scoring import restricted_placeholder, total

log = structlog.get_logger("vibesoar.ueba")

ENTRA_RISK_POINTS: dict[str, int] = {"none": 0, "low": 20, "medium": 50, "high": 80}
"""Identity Protection risk level to score. ``hidden`` and unknown levels are not imported."""


class OverlayProviderError(Exception):
    """The configured provider is not registered or answers neither query kind."""


@dataclass
class OverlayResult:
    scored: list[ScoredUser] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    """Users the provider had no valid score for; their previous score stays."""
    degraded: list[str] = field(default_factory=list)


def _factor(ext: ExternalFactor) -> Factor:
    return Factor(
        id=ext.id,
        label=ext.label,
        status=FactorStatus.OBSERVED,
        observed=ext.observed,
        points=ext.points,
        max_points=ext.max_points if ext.max_points is not None else weights.MAX_SCORE,
    )


def to_scored(
    external: ExternalScore,
    *,
    source: str,
    peer_group: PeerGroup | None,
) -> ScoredUser:
    public_factors = [
        restricted_placeholder(f.id, f.label, f.max_points or weights.MAX_SCORE)
        if f.restricted
        else _factor(f)
        for f in external.factors
    ]
    restricted = [_factor(f) for f in external.factors if f.restricted]
    restricted_points = total(restricted)
    public_score = max(0, external.score - restricted_points)
    return ScoredUser(
        user_id=external.user_id,
        public=UebaScore(
            mode=Mode.OVERLAY,
            source=source,
            score=public_score,
            band=band_for(public_score),
            peer_group=peer_group,
            factors=public_factors,
            restricted_factors=[f.id for f in external.factors if f.restricted],
            complete=True,
            weights_version=f"external:{source}",
            computed_at=external.computed_at,
        ),
        restricted=RestrictedUeba(
            factors=restricted,
            score_with_restricted=external.score,
            band_with_restricted=band_for(external.score),
            computed_at=external.computed_at,
        ),
    )


def _from_entra(login: str, raw: EntraRiskyUser, now: datetime) -> ExternalScore | None:
    points = ENTRA_RISK_POINTS.get(raw.risk_level)
    if points is None:
        return None
    detail = f", {raw.risk_detail}" if raw.risk_detail and raw.risk_detail != "none" else ""
    return ExternalScore(
        user_id=login,
        score=points,
        computed_at=now,
        factors=[
            ExternalFactor(
                id="identity_protection_risk",
                label="Entra ID Identity Protection risk",
                observed=f"Risk level {raw.risk_level}, state {raw.risk_state}{detail}",
                points=points,
                max_points=max(ENTRA_RISK_POINTS.values()),
            )
        ],
    )


class OverlayImporter:
    def __init__(self, registry: ConnectorRegistry, provider: str) -> None:
        self._registry = registry
        self._provider = provider

    def _runner(self) -> ConnectorRunner:
        runner = next(
            (r for r in self._registry.runners() if r.connector_id == self._provider), None
        )
        if runner is None:
            msg = f"UEBA provider {self._provider} is not registered"
            raise OverlayProviderError(msg)
        kinds = runner.description.query_kinds
        if UEBA_SCORE_QUERY not in kinds and RISKY_USER_QUERY not in kinds:
            msg = f"UEBA provider {self._provider} answers neither ueba_score nor risky_user"
            raise OverlayProviderError(msg)
        return runner

    async def _score(
        self, runner: ConnectorRunner, user: DirectoryUser, now: datetime
    ) -> ExternalScore | None:
        if UEBA_SCORE_QUERY in runner.description.query_kinds:
            answer = await runner.query(UEBA_SCORE_QUERY, {"userId": user.user_id})
            scores = [ExternalScore.model_validate(item) for item in answer.items]
            mine = [s for s in scores if s.user_id == user.user_id]
            return mine[0] if len(mine) == 1 else None
        answer = await runner.query(RISKY_USER_QUERY, {"userId": user.user_id})
        if len(answer.items) != 1:
            return None
        return _from_entra(user.user_id, EntraRiskyUser.model_validate(answer.items[0]), now)

    async def run(self, users: Sequence[DirectoryUser], now: datetime) -> OverlayResult:
        runner = self._runner()
        groups = build_peer_groups(users)
        result = OverlayResult()
        for user in sorted(users, key=lambda u: u.user_id):
            try:
                external = await self._score(runner, user, now)
            except ValidationError:
                external = None
                log.warning("ueba.overlay_invalid", connector_id=self._provider)
            except (ConnectorError, SdkError) as error:
                log.warning(
                    "ueba.overlay_failed",
                    connector_id=self._provider,
                    error_type=type(error).__name__,
                )
                result.degraded = [self._provider]
                result.skipped.extend(u.user_id for u in users if u.user_id >= user.user_id)
                break
            if external is None:
                result.skipped.append(user.user_id)
                continue
            result.scored.append(
                to_scored(external, source=self._provider, peer_group=groups.get(user.user_id))
            )
        result.skipped.sort()
        return result
