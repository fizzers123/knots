"""The version an action run is planned on (NB-050b; ADR 0018 CG16, ADR 0021 ND9).

Under ``VIBESOAR_CONNECTOR_SOURCE=notebooks`` an action executes through the PROD version
of its Act notebook when one is in PROD (NB-050), so the run is planned on that version:
the notebook's chain of ``connector_versions`` (``<capability>--act-<source>-<action>``)
and its version number. The PROD version of a chain is the version of its newest switch
(promote, rollback, baseline, upgrade, break glass) while that version is ``in_prod`` or
``degraded``: the rule the worker's notebook runtime loads its Act versions by. Without
one, and under every other source, the run is planned on the connector definition's
version as before (``None`` for a code connector).

A ``PlannedVersion`` names its chain, so an Act notebook version (a chain with ``--``)
is never mistaken for a connector definition version of the same number.

This file is the same, byte for byte, in ``vibesoar_api.connector_runtime`` and
``vibesoar_worker.connectors`` (the two apps never import each other), so the API and the
worker plan a run on the same version; ``apps/worker/tests/connectors/
test_act_planned_versions.py`` fails when the copies differ. It reads ids, versions and
statuses only.
"""

from dataclasses import dataclass
from typing import Final

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.connector_content import (
    CONNECTOR_IN_PROD_STATUSES,
    SWITCH_KINDS,
    ConnectorActivationKind,
)
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import act_stem
from vibesoar_db import models as db

STORAGE_SEPARATOR: Final = "--"
"""``connector_versions.connector_id`` of a notebook: ``<capability>--<stem>`` (NB-015)."""
SWITCHES: Final = sorted(SWITCH_KINDS | {ConnectorActivationKind.BASELINE})


@dataclass(frozen=True)
class PlannedVersion:
    """The ``connector_versions`` chain and version a run is planned on."""

    chain: str
    """``connector_versions.connector_id``: the connector id for a connector definition,
    ``<capability>--act-<source>-<action>`` for an Act notebook."""
    version: int

    @property
    def act_notebook(self) -> bool:
        return STORAGE_SEPARATOR in self.chain


def act_chains(source_id: str, action_id: str) -> list[str]:
    """Every chain an Act notebook of ``action_id`` on ``source_id`` can have (ND15)."""
    stem = act_stem(source_id, action_id)
    return sorted(f"{capability.value}{STORAGE_SEPARATOR}{stem}" for capability in Capability)


async def prod_act(session: AsyncSession, source_id: str, action_id: str) -> PlannedVersion | None:
    """The PROD Act notebook version of ``action_id``, or ``None``: none is in PROD.

    One Act notebook per action and source; were there two, the worker's runtime keeps
    the last chain in order, and so does this."""
    rows = await session.execute(
        select(db.ConnectorActivation.connector_id, db.ConnectorVersion.version)
        .add_columns(db.ConnectorVersion.status)
        .join(db.ConnectorVersion, db.ConnectorVersion.id == db.ConnectorActivation.version_id)
        .where(
            db.ConnectorActivation.connector_id.in_(act_chains(source_id, action_id)),
            db.ConnectorActivation.kind.in_(SWITCHES),
        )
        .order_by(
            db.ConnectorActivation.connector_id,
            db.ConnectorActivation.activated_at.desc(),
            db.ConnectorActivation.id.desc(),
        )
        .ext(distinct_on(db.ConnectorActivation.connector_id))
    )
    found = [
        PlannedVersion(chain, version)
        for chain, version, status in rows
        if status in CONNECTOR_IN_PROD_STATUSES
    ]
    return found[-1] if found else None


async def planned_version(
    session: AsyncSession,
    connector_id: str,
    action_id: str,
    *,
    act_notebooks: bool,
    base_version: int | None,
) -> PlannedVersion | None:
    """The version a run of ``action_id`` on ``connector_id`` is planned on.

    ``act_notebooks``: the process executes actions through PROD Act notebooks
    (``notebooks``, a content connector). ``base_version``: the connector definition's
    version this process runs the connector with (``None``: a code connector)."""
    if act_notebooks:
        found = await prod_act(session, connector_id, action_id)
        if found is not None:
            return found
    return PlannedVersion(connector_id, base_version) if base_version is not None else None


__all__ = [
    "STORAGE_SEPARATOR",
    "SWITCHES",
    "PlannedVersion",
    "act_chains",
    "planned_version",
    "prod_act",
]
