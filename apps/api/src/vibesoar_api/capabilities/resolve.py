"""``resolveLegacyNotebook``: the notebook a flow, a connector or a connector's action
continues (the redirects of NB-070), by the rules of ``legacy.py``.

- A **flow id** needs ``flow.read`` (the Flows page it replaces) and a ``flows`` row; with
  a version, that version must exist (``flow_versions``).
- A **connector id** needs ``connector.read`` and a definition with a compiled version;
  with an action id, a version of the definition must implement that action; with a
  version, that version must exist (``connector_versions``).

Everything else is 404 ``not_found``, also a code connector (K3) and a flow no notebook
continues (ingest, correlate and route flows). The answer's ids match the contract's
patterns (``LegacyMapping`` validates them) before they are returned.
"""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.capabilities import legacy
from vibesoar_api.capabilities.access import forbidden, reads_of
from vibesoar_api.capabilities.service import compiled_of
from vibesoar_api.connector_content import store
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.connector_content import CODE_CONNECTORS
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.notebooks import LegacyMapping, LegacyMappingQuery
from vibesoar_db import models as db


def not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "No notebook continues it")


async def _flow(session: AsyncSession, flow_id: str, version: int | None) -> LegacyMapping:
    row = await session.scalar(select(db.Flow).where(db.Flow.id == flow_id))
    if row is None:
        raise not_found()
    if version is not None:
        found = await session.scalar(
            select(db.FlowVersion.version).where(
                db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == version
            )
        )
        if found is None:
            raise not_found()
    target = legacy.flow_target(
        row.id,
        stage=row.stage,
        source_id=row.source_id,
        decision_point=row.decision_point,
        capability_id=row.capability_id,
        notebook_kind=row.notebook_kind,
        notebook_stem=row.notebook_stem,
    )
    mapping = None if target is None else target.mapping(version)
    if mapping is None:
        raise not_found()
    return mapping


async def _compiled_with(
    session: AsyncSession, connector_id: str, action_id: str
) -> CompiledDefinition | None:
    """The newest version's definition that implements ``action_id``."""
    rows = await session.scalars(
        select(db.ConnectorVersion)
        .where(
            db.ConnectorVersion.connector_id == connector_id,
            db.ConnectorVersion.compiled.is_not(None),
        )
        .order_by(db.ConnectorVersion.version.desc())
        .limit(50)
    )
    for row in rows:
        compiled = store.compiled_unchecked(row)
        plan = None if compiled is None else compiled.connector
        if plan is not None and action_id in plan.actions:
            return compiled
    return None


async def _connector(
    session: AsyncSession, connector_id: str, action_id: str | None, version: int | None
) -> LegacyMapping:
    if connector_id in CODE_CONNECTORS or legacy.home_of(connector_id) is None:
        raise not_found()
    if version is not None:
        found = await session.scalar(
            select(db.ConnectorVersion.id).where(
                db.ConnectorVersion.connector_id == connector_id,
                db.ConnectorVersion.version == version,
            )
        )
        if found is None:
            raise not_found()
    if action_id is not None:
        if await _compiled_with(session, connector_id, action_id) is None:
            raise not_found()
        target = legacy.act_target(connector_id, action_id)
    else:
        compiled = await compiled_of(
            session, connector_id, await store.prod_row(session, connector_id)
        )
        target = None if compiled is None else legacy.connector_target(connector_id, compiled)
    mapping = None if target is None else target.mapping(version)
    if mapping is None:
        raise not_found()
    return mapping


async def resolve(
    session: AsyncSession, principal: Principal, query: LegacyMappingQuery
) -> LegacyMapping:
    reads = reads_of(principal)
    if query.flow_id is not None:
        if not reads.flows:
            raise forbidden()
        return await _flow(session, query.flow_id, query.version)
    if query.connector_id is None or not reads.connectors:
        raise forbidden()
    return await _connector(session, query.connector_id, query.action_id, query.version)


__all__ = ["resolve"]
