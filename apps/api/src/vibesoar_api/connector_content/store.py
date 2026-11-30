"""Queries of the connector tables shared by the routes, the start hook and the CLI."""

import hashlib
import json
from typing import Final
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_connector_sdk.content import DefinitionRefusedError, verify_compiled
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.connector_content import (
    CONNECTOR_IN_PROD_STATUSES,
    FLAG_KINDS,
    ConnectorActivationKind,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import ErrorCode
from vibesoar_db import models as db

IN_PROD = sorted(CONNECTOR_IN_PROD_STATUSES)
SWITCHES = sorted(set(ConnectorActivationKind) - FLAG_KINDS)


def conflict(message: str, reason: str, **details: JsonValue) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason, **details})


def forbidden(reason: str) -> ApiError:
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": reason})


def not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Connector version not found")


async def version_row(
    session: AsyncSession, connector_id: str, number: int, *, lock: bool = False
) -> db.ConnectorVersion:
    statement = select(db.ConnectorVersion).where(
        db.ConnectorVersion.connector_id == connector_id, db.ConnectorVersion.version == number
    )
    if lock:
        statement = statement.with_for_update()
    row = await session.scalar(statement.execution_options(populate_existing=True))
    if row is None:
        raise not_found()
    return row


async def prod_row(
    session: AsyncSession, connector_id: str, *, lock: bool = False
) -> db.ConnectorVersion | None:
    """The version PROD runs (``in_prod`` or ``degraded``), at most one per connector."""
    statement = select(db.ConnectorVersion).where(
        db.ConnectorVersion.connector_id == connector_id,
        db.ConnectorVersion.status.in_(IN_PROD),
    )
    if lock:
        statement = statement.with_for_update()
    return await session.scalar(statement.execution_options(populate_existing=True))


async def in_test_row(
    session: AsyncSession, connector_id: str, *, lock: bool = False
) -> db.ConnectorVersion | None:
    statement = select(db.ConnectorVersion).where(
        db.ConnectorVersion.connector_id == connector_id,
        db.ConnectorVersion.status == ConnectorVersionStatus.IN_TEST,
    )
    if lock:
        statement = statement.with_for_update()
    return await session.scalar(statement.execution_options(populate_existing=True))


async def numbers(session: AsyncSession, connector_id: str) -> dict[UUID, int]:
    """Version number by row id, for the rows that reference versions by id."""
    rows = await session.execute(
        select(db.ConnectorVersion.id, db.ConnectorVersion.version).where(
            db.ConnectorVersion.connector_id == connector_id
        )
    )
    return {row_id: number for row_id, number in rows}


async def last_number(session: AsyncSession, connector_id: str) -> int:
    value = await session.scalar(
        select(func.max(db.ConnectorVersion.version)).where(
            db.ConnectorVersion.connector_id == connector_id
        )
    )
    return int(value or 0)


async def known_connectors(session: AsyncSession) -> list[str]:
    rows = await session.scalars(select(db.ConnectorVersion.connector_id).distinct())
    return sorted(r for r in rows if not _is_notebook_chain(r))


def _is_notebook_chain(connector_id: str) -> bool:
    """A notebook chain's id joins its parts with ``--`` (NB-015); it is no connector."""
    return "--" in connector_id


async def activations(
    session: AsyncSession, connector_id: str, *, limit: int = 500
) -> list[db.ConnectorActivation]:
    """The connector's activations, oldest first."""
    rows = await session.scalars(
        select(db.ConnectorActivation)
        .where(db.ConnectorActivation.connector_id == connector_id)
        .order_by(db.ConnectorActivation.activated_at, db.ConnectorActivation.id)
        .limit(limit)
    )
    return list(rows)


async def latest_switch(session: AsyncSession, connector_id: str) -> db.ConnectorActivation | None:
    """The last activation that switched the version (not a stop or resume)."""
    return await session.scalar(
        select(db.ConnectorActivation)
        .where(
            db.ConnectorActivation.connector_id == connector_id,
            db.ConnectorActivation.kind.in_(SWITCHES),
        )
        .order_by(db.ConnectorActivation.activated_at.desc(), db.ConnectorActivation.id.desc())
        .limit(1)
    )


async def activation_of_version(
    session: AsyncSession, row: db.ConnectorVersion
) -> db.ConnectorActivation | None:
    """The switch that made ``row`` the PROD version most recently."""
    return await session.scalar(
        select(db.ConnectorActivation)
        .where(
            db.ConnectorActivation.connector_id == row.connector_id,
            db.ConnectorActivation.version_id == row.id,
            db.ConnectorActivation.kind.in_(SWITCHES),
        )
        .order_by(db.ConnectorActivation.activated_at.desc(), db.ConnectorActivation.id.desc())
        .limit(1)
    )


LIFE_CYCLE_SWITCHES: Final = frozenset(
    {ConnectorActivationKind.PROMOTE, ConnectorActivationKind.UPGRADE}
)
"""Switches whose ``from`` version a rollback may return to: a promotion through the
gate. A version that is in PROD by a rollback or a break-glass has no rollback target, so
a second rollback never restores the version the first one removed (CN-040, CN-T5)."""


async def rollback_target_id(session: AsyncSession, row: db.ConnectorVersion) -> UUID | None:
    """The version a rollback from ``row`` goes to, if any."""
    switched = await activation_of_version(session, row)
    if switched is None or switched.kind not in LIFE_CYCLE_SWITCHES:
        return None
    return switched.from_version_id


async def open_stop(session: AsyncSession, connector_id: str) -> db.ConnectorActivation | None:
    """The emergency stop in force: the last stop that no resume ended."""
    stops = list(
        await session.scalars(
            select(db.ConnectorActivation)
            .where(
                db.ConnectorActivation.connector_id == connector_id,
                db.ConnectorActivation.kind == ConnectorActivationKind.STOP,
            )
            .order_by(db.ConnectorActivation.activated_at.desc(), db.ConnectorActivation.id.desc())
        )
    )
    if not stops:
        return None
    ended = set(
        await session.scalars(
            select(db.ConnectorActivation.ends_activation_id).where(
                db.ConnectorActivation.connector_id == connector_id,
                db.ConnectorActivation.kind == ConnectorActivationKind.RESUME,
            )
        )
    )
    return next((s for s in stops if s.id not in ended), None)


def compiled_bytes(row: db.ConnectorVersion) -> bytes | None:
    """The stored compiled value in its canonical form (``content.canonical_json``): keys
    sorted, no whitespace, ASCII. ``jsonb`` keeps the values; the canonical form fixes
    the order, so its SHA-256 must equal ``compiled_sha256``."""
    if row.compiled is None:
        return None
    text = json.dumps(
        row.compiled, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return text.encode("ascii")


def compiled_ok(row: db.ConnectorVersion) -> bool:
    data = compiled_bytes(row)
    return (
        data is not None
        and row.compiled_sha256 is not None
        and hashlib.sha256(data).hexdigest() == row.compiled_sha256
    )


def compiled_or_none(row: db.ConnectorVersion | None) -> CompiledDefinition | None:
    """The version's compiled value, its hash and today's guardrails checked; ``None`` when
    it cannot be used (fail closed: the caller decides what that refuses)."""
    if row is None:
        return None
    data = compiled_bytes(row)
    if data is None or row.compiled_sha256 is None:
        return None
    try:
        return verify_compiled(data, row.compiled_sha256)
    except DefinitionRefusedError:
        return None


def compiled_unchecked(row: db.ConnectorVersion) -> CompiledDefinition | None:
    """The stored structure without today's guardrails: only to know what an unverifiable
    PROD version offered (its actions), never to run it."""
    data = compiled_bytes(row)
    if data is None:
        return None
    try:
        return CompiledDefinition.model_validate_json(data)
    except ValueError:
        return None


def compiled_of(row: db.ConnectorVersion) -> CompiledDefinition:
    """409 ``hash_mismatch`` when the stored value cannot be verified with today's code."""
    found = compiled_or_none(row)
    if found is None:
        raise conflict("The compiled definition of the version cannot be verified", "hash_mismatch")
    return found


def stored(canonical: bytes) -> dict[str, object]:
    loaded: dict[str, object] = json.loads(canonical)
    return loaded
