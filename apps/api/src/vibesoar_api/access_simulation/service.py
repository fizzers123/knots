"""The impact report with read counts, and the simulation of one person (CF-022).

The pure parts are ``vibesoar_policy.config.impact``; this module feeds them with the
directory cache and the read counts of ``reads``. See ``README.md``.
"""

import asyncio
from datetime import datetime

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access_simulation import reads, rules
from vibesoar_api.access_simulation.rules import SimulationBasis
from vibesoar_api.config import store
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_api.tickets.service import not_found, require_readable
from vibesoar_contracts.config import (
    AUDIT_ACCESS_SIMULATED,
    COMPILED_STATUSES,
    AccessImpact,
    AccessSimulation,
    AccessSimulationRequest,
    ConfigDomainId,
    SimulationTarget,
    TicketProbe,
)
from vibesoar_contracts.enums import Classification, ErrorCode, Role
from vibesoar_db import models as db
from vibesoar_policy.config import impact
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.impact import Person, RoleSet, SimulationSide
from vibesoar_policy.policy_set import ALWAYS_ACTIVE

SUBJECT_AGGREGATE = "user"
"""The audit resource of a simulation is the person simulated (``user:<id>``)."""


def _person(
    user_id: str, roles: list[str], groups: list[str], clearance: Classification | None
) -> Person:
    return Person(
        user_id=user_id,
        eligible=reads.eligible_of(roles),
        group_ids=frozenset(groups or ()),
        clearance=clearance or Classification.INTERNAL,
    )


async def people(session: AsyncSession) -> list[Person]:
    """Every active person: eligible roles, IdP groups and clearance (C12)."""
    rows = await session.execute(
        select(db.User.id, db.User.roles, db.User.group_ids, db.User.clearance).where(
            db.User.active.is_(True)
        )
    )
    return [_person(*row) for row in rows]


async def _person_of(session: AsyncSession, user_id: str) -> Person | None:
    row = (
        await session.execute(
            select(db.User.id, db.User.roles, db.User.group_ids, db.User.clearance).where(
                db.User.id == user_id, db.User.active.is_(True)
            )
        )
    ).first()
    return None if row is None else _person(*row)


async def compute_impact(
    session: AsyncSession,
    *,
    impact_id: str,
    domain: ConfigDomainId,
    version: int,
    against_version: int,
    before: CompiledRbac,
    after: CompiledRbac,
    directory_synced_at: datetime,
    now: datetime,
) -> AccessImpact:
    """The impact report of ``after`` (the candidate) against ``before`` (PROD), with the
    read counts of every active person under each version's ``reader_scope`` and their
    row security. The caller's row security is the same afterwards. Called by
    ``vibesoar_api.config``."""
    directory = await people(session)
    counted = await reads.impact_reads(session, directory, before, after, now)
    return await asyncio.to_thread(
        lambda: impact.compute(
            impact_id=impact_id,
            domain=domain,
            version=version,
            against_version=against_version,
            before=before,
            after=after,
            people=directory,
            directory_synced_at=directory_synced_at,
            now=now,
            reads=counted,
        )
    )


def impact_for(principal: Principal, report: AccessImpact) -> AccessImpact:
    """The report as ``principal`` reads it: a platform admin without read counts
    (ADR 0017 section 5), everyone else in full."""
    if Role.PLATFORM_ADMIN in principal.roles:
        return impact.without_read_counts(report)
    return report


gainers = impact.gainers
losers = impact.losers


def _conflict(message: str, reason: str) -> ApiError:
    return store.conflict(message, reason)


async def _versions(
    session: AsyncSession, target: SimulationTarget | int
) -> tuple[db.ConfigVersion, db.ConfigVersion]:
    """PROD and the version to compare it with."""
    prod = await store.prod_row(session, ConfigDomainId.RBAC)
    if prod is None:
        raise _conflict("No version runs in PROD", "no_prod_version")
    if target is SimulationTarget.PROD:
        return prod, prod
    if target is SimulationTarget.CANDIDATE:
        candidate = await store.in_test_row(session, ConfigDomainId.RBAC)
        if candidate is None:
            raise _conflict("No version is in TEST", "no_candidate")
        return prod, candidate
    row = await store.version_row(session, ConfigDomainId.RBAC, int(target))
    if row.status not in COMPILED_STATUSES:
        raise _conflict("The version has no compiled value", "not_compiled")
    return prod, row


def _same_team(caller: Principal, person: Person, prod: CompiledRbac) -> bool:
    return bool(impact.teams_of(prod, caller.group_ids) & impact.teams_of(prod, person.group_ids))


def _requested(
    body: AccessSimulationRequest, person: Person, prod: CompiledRbac, other: CompiledRbac
) -> RoleSet | None:
    """The role set asked for, with the always-active roles the person holds anyway. It
    must be a set the person can hold under PROD or the other version (eligible roles
    only, no conflict): 409 ``roles_not_eligible`` otherwise."""
    if body.roles is None:
        return None
    requested = frozenset(body.roles) | (person.eligible & ALWAYS_ACTIVE)
    reachable = {
        *impact.role_sets(prod, person.eligible),
        *impact.role_sets(other, person.eligible),
    }
    if requested not in reachable:
        raise _conflict("The person cannot hold these roles together", "roles_not_eligible")
    return requested


def _sets(compiled: CompiledRbac, person: Person, requested: RoleSet | None) -> tuple[RoleSet, ...]:
    if requested is not None:
        return (requested,)
    return impact.role_sets(compiled, person.eligible)


def _payload(
    body: AccessSimulationRequest,
    found: SimulationBasis,
    prod_version: int,
    other_version: int,
) -> dict[str, JsonValue]:
    """Caller basis, subject, versions and what was asked: never a result."""
    roles: list[JsonValue] | None = None if body.roles is None else [r.value for r in body.roles]
    return {
        "subjectUserId": body.user_id,
        "basis": found.value,
        "target": body.version if isinstance(body.version, int) else body.version.value,
        "prodVersion": prod_version,
        "version": other_version,
        "roles": roles,
        "probedTicketId": body.ticket_id,
        "countsOnly": rules.counts_only(found),
    }


async def simulate(
    session: AsyncSession,
    principal: Principal,
    owner_group: str,
    body: AccessSimulationRequest,
    now: datetime,
) -> AccessSimulation:
    """``simulateAccess``: one person under PROD and another version, audited.

    - 403 without a rule (``rules``);
    - 404 for an unknown or inactive person, a person outside a SOC lead's teams, and a
      probed work item the caller does not read under PROD (the caller's own read, under
      this request's policy and row security), or any probe by a platform admin: the
      answer never tells whether a person or a ticket exists;
    - 409 ``no_prod_version``, ``no_candidate``, ``not_compiled``, ``roles_not_eligible``.
    """
    found = rules.require(principal, owner_group)
    only_counts = rules.counts_only(found)
    if body.ticket_id is not None and only_counts:
        raise not_found()
    person = await _person_of(session, body.user_id)
    if person is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Person not found")
    prod_row, other_row = await _versions(session, body.version)
    prod, other = store.compiled_of(prod_row), store.compiled_of(other_row)
    if found is SimulationBasis.SOC_LEAD and not _same_team(principal, person, prod):
        raise ApiError(404, ErrorCode.NOT_FOUND, "Person not found")
    requested = _requested(body, person, prod, other)
    resource = None
    if body.ticket_id is not None:
        resource = (await require_readable(session, principal, body.ticket_id, now)).resource
    prod_sets, other_sets = _sets(prod, person, requested), _sets(other, person, requested)
    prod_counts, other_counts = await reads.side_reads(
        session, person, prod_sets, prod, other, other_sets, now
    )
    prod_side = SimulationSide(prod_row.version, prod, prod_sets, prod_counts)
    other_side = SimulationSide(other_row.version, other, other_sets, other_counts)
    probed: TicketProbe | None = None
    if resource is not None and body.ticket_id is not None:
        probed = impact.probe(
            ticket_id=body.ticket_id,
            resource=resource,
            user_id=person.user_id,
            group_ids=person.group_ids,
            clearance=person.clearance,
            prod=prod_side,
            other=other_side,
        )
    result = impact.simulate(
        user_id=person.user_id,
        eligible=person.eligible,
        prod=prod_side,
        other=other_side,
        ticket_probe=probed,
        counts_only=only_counts,
    )
    await ensure_caller(session, principal)
    emit(
        session,
        event_type=AUDIT_ACCESS_SIMULATED,
        aggregate_type=SUBJECT_AGGREGATE,
        aggregate_id=person.user_id,
        actor_id=principal.user_id,
        payload=_payload(body, found, prod_row.version, other_row.version),
    )
    await session.flush()
    return result
