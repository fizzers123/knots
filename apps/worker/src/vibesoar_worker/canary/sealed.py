"""The canary step ``bronze_sealed`` (NB-024; ADR 0021 section 3, ND3).

On notebooks the broker seals every fetched item into Bronze **before** the intake
notebook sees it (step ``intake``), and the intake writes the item's outcome later into
``bronze_outcomes``. The step proves that path for the canary's injected items:

- **skipped** while the source is not read through an intake notebook in PROD:
  ``VIBESOAR_CONNECTOR_SOURCE`` is not ``notebooks`` (or ``notebooks-baseline``), or the
  source has no ``<capability>--bronze-<source>`` version ``in_prod`` or ``degraded``
  (NB-015's storage). Under ``notebooks-baseline`` (the CI job, no database versions) a
  source counts as on notebooks once one of the canary's items was sealed;
- **fails** when an item has no seal of step ``intake``, when the seal is a transport
  reject (metadata only, never delivered), or when its SHA-256 is not the hash of the
  canonical payload the canary injected, which is the hash of what the intake read;
- **waits** while a seal has no outcome yet (the intake writes it in the batch
  transaction, so this is short), and fails at the run's timeout;
- **fails** when the outcome is not ``emitted`` (a canary event always becomes a signal);
- **passes** otherwise.

With Bronze recording off the broker still writes metadata-only seals with their hash
(ND3: there is never no seal), so the step does not depend on ``VIBESOAR_BRONZE_ENABLED``.
Like ``bronze_recorded`` it is not a flow step: a failure fails the canary, never degrades
a flow version (unless a definition names it in ``flowSteps``). Messages hold counts and
field names only (NFR-07).
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final
from uuid import UUID

from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.connector_content import CONNECTOR_IN_PROD_STATUSES
from vibesoar_contracts.content_tests import CanaryStepStatus
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_db import models as db

STEP: Final = "bronze_sealed"
"""``CanaryStepName.BRONZE_SEALED``."""
NOTEBOOKS: Final = "notebooks"
NOTEBOOKS_BASELINE: Final = "notebooks-baseline"
STORAGE_SEPARATOR: Final = "--"
"""NB-015's connector id of a Bronze notebook chain: ``<capability>--<stem>``."""


class SourceSettings(BaseSettings):
    """``VIBESOAR_CONNECTOR_SOURCE``: what this worker reads its products through."""

    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    connector_source: str = "notebooks"
    """The loaders' ``DEFAULT_SOURCE`` since NB-060."""


@dataclass(frozen=True, slots=True)
class SealedCheck:
    """The step's verdict; ``status=None`` while an outcome may still come."""

    status: CanaryStepStatus | None
    message: str | None = None


@dataclass(frozen=True, slots=True)
class _Seal:
    received_at: datetime
    sha256: str
    rejected: bool


def intake_stem(source_id: str) -> str:
    return f"bronze-{source_id}"


async def intake_notebook_in_prod(session: AsyncSession, source_id: str) -> bool:
    """Whether a version of the source's intake notebook runs in PROD (NB-015)."""
    suffix = f"{STORAGE_SEPARATOR}{intake_stem(source_id)}"
    found = await session.scalars(
        select(db.ConnectorVersion.connector_id).where(
            db.ConnectorVersion.connector_id.endswith(suffix, autoescape=True),
            db.ConnectorVersion.status.in_(sorted(CONNECTOR_IN_PROD_STATUSES)),
        )
    )
    return any(cid.partition(STORAGE_SEPARATOR)[2] == intake_stem(source_id) for cid in found)


async def _seals(session: AsyncSession, ids: Sequence[UUID]) -> dict[UUID, _Seal]:
    """The first ``intake`` seal of each id (a duplicate receipt names the same row)."""
    rows = await session.execute(
        select(
            db.BronzeEvent.id,
            db.BronzeEvent.received_at,
            db.BronzeEvent.payload_sha256,
            db.BronzeEvent.reason,
        )
        .where(db.BronzeEvent.id.in_(list(ids)), db.BronzeEvent.step == BronzeStep.INTAKE)
        .order_by(db.BronzeEvent.received_at)
    )
    found: dict[UUID, _Seal] = {}
    for item_id, received_at, sha256, reason in rows:
        found.setdefault(item_id, _Seal(received_at, sha256, reason is not None))
    return found


async def _outcomes(
    session: AsyncSession, keys: Sequence[tuple[datetime, UUID]]
) -> dict[tuple[datetime, UUID], BronzeOutcome]:
    if not keys:
        return {}
    rows = await session.execute(
        select(
            db.BronzeItemOutcome.received_at,
            db.BronzeItemOutcome.item_id,
            db.BronzeItemOutcome.outcome,
        ).where(
            tuple_(db.BronzeItemOutcome.received_at, db.BronzeItemOutcome.item_id).in_(list(keys))
        )
    )
    return {(at, item_id): outcome for at, item_id, outcome in rows}


async def bronze_sealed(
    session: AsyncSession,
    source_id: str | None,
    expected: Mapping[UUID, str],
    *,
    connector_source: str,
) -> SealedCheck:
    """The verdict for the canary's items ``expected`` (Bronze id to the SHA-256 of the
    canonical payload injected), in system scope."""
    if source_id is None or not expected:
        return SealedCheck(CanaryStepStatus.SKIPPED, "no event")
    if connector_source not in (NOTEBOOKS, NOTEBOOKS_BASELINE):
        return SealedCheck(CanaryStepStatus.SKIPPED, "source not read through a notebook")
    seals = await _seals(session, list(expected))
    if connector_source == NOTEBOOKS:
        on_notebooks = await intake_notebook_in_prod(session, source_id)
    else:
        on_notebooks = bool(seals)
    if not on_notebooks:
        return SealedCheck(CanaryStepStatus.SKIPPED, "no intake notebook in PROD")
    total = len(expected)
    if len(seals) < total:
        return SealedCheck(CanaryStepStatus.FAILED, f"not sealed ({len(seals)} of {total} item(s))")
    rejected = sum(1 for s in seals.values() if s.rejected)
    if rejected:
        return SealedCheck(
            CanaryStepStatus.FAILED,
            f"sealed as a transport reject ({rejected} item(s), fields: payload)",
        )
    differing = sum(1 for item_id, sha in expected.items() if seals[item_id].sha256 != sha)
    if differing:
        return SealedCheck(
            CanaryStepStatus.FAILED, f"seal hash differs ({differing} item(s), fields: payload)"
        )
    keys = [(s.received_at, item_id) for item_id, s in seals.items()]
    decided = await _outcomes(session, keys)
    if len(decided) < total:
        return SealedCheck(None, f"awaiting outcome ({total - len(decided)} of {total})")
    other = sorted({o.value for o in decided.values() if o is not BronzeOutcome.EMITTED})
    if other:
        return SealedCheck(CanaryStepStatus.FAILED, f"outcome {', '.join(other)}")
    return SealedCheck(CanaryStepStatus.PASSED, f"{total} item(s) sealed, hash ok, emitted")


__all__ = [
    "NOTEBOOKS",
    "NOTEBOOKS_BASELINE",
    "STEP",
    "SealedCheck",
    "SourceSettings",
    "bronze_sealed",
    "intake_notebook_in_prod",
    "intake_stem",
]
