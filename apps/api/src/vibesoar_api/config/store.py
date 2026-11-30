"""Queries of the configuration tables shared by the routes, the start hook and the CLI."""

import hashlib
import json
from datetime import datetime
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config.views import compiled_text
from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.config import (
    IN_PROD_STATUSES,
    ConfigDomainId,
    ConfigVersionStatus,
)
from vibesoar_contracts.enums import ErrorCode
from vibesoar_db import models as db
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.domains import CompiledValue, rbac_value, spec_for
from vibesoar_policy.config.refusals import ConfigRefusedError


def conflict(message: str, reason: str, **details: JsonValue) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason, **details})


def forbidden(reason: str) -> ApiError:
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": reason})


async def version_row(
    session: AsyncSession, domain: ConfigDomainId, number: int, *, lock: bool = False
) -> db.ConfigVersion:
    statement = select(db.ConfigVersion).where(
        db.ConfigVersion.domain == domain, db.ConfigVersion.version == number
    )
    if lock:
        statement = statement.with_for_update()
    row = await session.scalar(statement.execution_options(populate_existing=True))
    if row is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Configuration version not found")
    return row


async def prod_row(
    session: AsyncSession, domain: ConfigDomainId, *, lock: bool = False
) -> db.ConfigVersion | None:
    """The version PROD runs (``in_prod`` or ``degraded``), at most one per domain."""
    statement = select(db.ConfigVersion).where(
        db.ConfigVersion.domain == domain,
        db.ConfigVersion.status.in_(sorted(IN_PROD_STATUSES)),
    )
    if lock:
        statement = statement.with_for_update()
    return await session.scalar(statement.execution_options(populate_existing=True))


async def in_test_row(
    session: AsyncSession, domain: ConfigDomainId, *, lock: bool = False
) -> db.ConfigVersion | None:
    statement = select(db.ConfigVersion).where(
        db.ConfigVersion.domain == domain, db.ConfigVersion.status == ConfigVersionStatus.IN_TEST
    )
    if lock:
        statement = statement.with_for_update()
    return await session.scalar(statement.execution_options(populate_existing=True))


async def numbers(session: AsyncSession, domain: ConfigDomainId) -> dict[UUID, int]:
    """Version number by row id, for the rows that reference versions by id."""
    rows = await session.execute(
        select(db.ConfigVersion.id, db.ConfigVersion.version).where(
            db.ConfigVersion.domain == domain
        )
    )
    return {row_id: number for row_id, number in rows}


async def last_number(session: AsyncSession, domain: ConfigDomainId) -> int:
    value = await session.scalar(
        select(func.max(db.ConfigVersion.version)).where(db.ConfigVersion.domain == domain)
    )
    return int(value or 0)


async def latest_activation(
    session: AsyncSession, domain: ConfigDomainId
) -> db.ConfigActivation | None:
    return await session.scalar(
        select(db.ConfigActivation)
        .where(db.ConfigActivation.domain == domain)
        .order_by(db.ConfigActivation.activated_at.desc(), db.ConfigActivation.id.desc())
        .limit(1)
    )


async def activation_of_version(
    session: AsyncSession, row: db.ConfigVersion
) -> db.ConfigActivation | None:
    """The activation that made ``row`` the PROD version most recently."""
    return await session.scalar(
        select(db.ConfigActivation)
        .where(db.ConfigActivation.domain == row.domain, db.ConfigActivation.version_id == row.id)
        .order_by(db.ConfigActivation.activated_at.desc(), db.ConfigActivation.id.desc())
        .limit(1)
    )


def compiled_ok(row: db.ConfigVersion) -> bool:
    """The stored value hashes to ``compiled_sha256`` (CF-T7)."""
    text = compiled_text(row)
    return (
        text is not None
        and row.compiled_sha256 is not None
        and hashlib.sha256(text.encode()).hexdigest() == row.compiled_sha256
    )


def value_of(row: db.ConfigVersion) -> CompiledValue:
    """The version's compiled value in its domain's form, its hash checked and every
    guardrail run again on load (G16). 409 when it cannot be used."""
    text = compiled_text(row)
    if text is None or not compiled_ok(row):
        raise conflict("The compiled value of the version cannot be verified", "hash_mismatch")
    try:
        return spec_for(row.domain).load(text)
    except ConfigRefusedError:
        raise conflict(
            "The compiled value no longer passes the guardrails", "guardrails_failed"
        ) from None


def compiled_of(row: db.ConfigVersion) -> CompiledRbac:
    """An ``rbac`` version's compiled value (:func:`value_of`); 409 ``not_applicable`` for
    a version of another domain (the simulation, the people of an impact report)."""
    if row.domain is not ConfigDomainId.RBAC:
        raise conflict("Only an access rules version has this view", "not_applicable")
    return rbac_value(value_of(row))


def stored(compiled: CompiledValue) -> dict[str, object]:
    loaded: dict[str, object] = json.loads(compiled.to_json())
    return loaded


async def latest_impact(
    session: AsyncSession, row: db.ConfigVersion, *, at: datetime | None = None
) -> db.AccessImpact | None:
    """The latest impact report of the version (computed at or before ``at``)."""
    statement = select(db.AccessImpact).where(db.AccessImpact.version_id == row.id)
    if at is not None:
        statement = statement.where(db.AccessImpact.computed_at <= at)
    return await session.scalar(statement.order_by(db.AccessImpact.computed_at.desc()).limit(1))


async def latest_directory_sync(session: AsyncSession) -> datetime | None:
    """When a validated ID token last changed a person's roles, groups or clearance."""
    groups = await session.scalar(select(func.max(db.User.groups_synced_at)))
    roles = await session.scalar(select(func.max(db.User.roles_synced_at)))
    found = [t for t in (groups, roles) if t is not None]
    return max(found) if found else None
