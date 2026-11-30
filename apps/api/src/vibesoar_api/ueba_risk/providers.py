"""Which score sources the risk page shows: the UEBA ``detect`` step provider (FT-022).

The same provider the UEBA worker runs with (``vibesoar_worker.ueba.providers``; the API
does not depend on the worker package, so this mirrors its rule and a test keeps both
equal): the loaded ``connectors`` version's provider (``active_connectors()``, bound for
every request), before the domain's first activation the ``step_providers`` row, else
``builtin``.

| Provider | The stored ``ueba`` score | A product's alert risk (``uebaExternal.<product>``) |
|---|---|---|
| ``builtin`` (the default) | shown | never read |
| ``builtin+exabeam`` | shown | Exabeam's, next to it |
| ``exabeam`` (an alert-risk product) | not shown (KNOTS Simple UEBA does not run) | Exabeam's |
| another connector id (overlay) | shown (the product's imported score) | never read |
"""

from dataclasses import dataclass
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Capability, Step
from vibesoar_db import models as db
from vibesoar_policy.config.connectors.active import active_connectors

BUILTIN: Final = "builtin"
COMBINED: Final = "+"
ALERT_RISK_PRODUCTS: Final = frozenset({"exabeam"})
"""``vibesoar_worker.ueba.providers.ALERT_RISK_PRODUCTS`` (a test keeps both equal)."""


@dataclass(frozen=True)
class Sources:
    """What one provider shows."""

    score: bool
    """The stored ``ueba`` attribute: KNOTS Simple UEBA's, or an overlay product's."""
    alert_risk: tuple[str, ...] = ()
    """Products whose alert risk is read from ``uebaExternal``."""


def sources_of(provider: str) -> Sources:
    if COMBINED not in provider:
        if provider in ALERT_RISK_PRODUCTS:
            return Sources(score=False, alert_risk=(provider,))
        return Sources(score=True)
    parts = provider.split(COMBINED)
    products = tuple(dict.fromkeys(p for p in parts if p != BUILTIN))
    return Sources(
        score=BUILTIN in parts,
        alert_risk=tuple(p for p in products if p in ALERT_RISK_PRODUCTS),
    )


async def ueba_provider(session: AsyncSession) -> str:
    version = active_connectors()
    if version is not None:
        return version.provider_for(Capability.UEBA, Step.DETECT)
    provider = await session.scalar(
        select(db.StepProvider.provider).where(
            db.StepProvider.capability == Capability.UEBA, db.StepProvider.step == Step.DETECT
        )
    )
    return provider or BUILTIN
