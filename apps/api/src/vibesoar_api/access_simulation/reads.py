"""Read counts of a person under one RBAC version, in the database (ADR 0017 section 3).

A count is what the list scope of KNOTS returns for that person: each version's
``reader_scope`` (``tickets.listing``) under the person's **row security**
(``authz.apply_row_security``: their clearance and the ``cid`` items they read masked),
then the read policy per item, both with that version as the active policy
(``use_policy``). The work items are counted by ticket type and classification, ``cid``
split into masked and revealed (``cid.reveal``). Nothing but the counts leaves.

The person is a synthetic subject built from the directory cache (``users.roles``,
``users.group_ids``, ``users.clearance``, written from validated tokens only, C12) with no
explicit grants: per-ticket grants are not directory facts.

The caller's own row security is saved before and restored after (``kept_row_security``):
the settings of the transaction, the person it declares (``vibesoar.actor_id``, else the
caller's next outbox event is refused as another person's, FT-080) and, defensively, the
scope the request keeps for its later transactions (``vibesoar_db.rls.keep_scope``; the
simulated person's scope is never kept), so the request goes on exactly as it was scoped.
The read policy is the pure ``vibesoar_policy`` decision, never ``authz.authorize``: a
simulated decision is not a PROD authorization, so it never enters the shadow counts
(CF-021).
"""

from collections import Counter
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz.rls import CLASSIFICATION_SETTING, GRANTS_SETTING, apply_row_security
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.listing import reader_scope
from vibesoar_api.tickets.service import Listing, scan_views
from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_db.outbox import ACTOR_SETTING
from vibesoar_db.rls import SYSTEM_SCOPE, kept_scope, restore_kept_scope
from vibesoar_policy import Action, PolicySet, can, use_policy
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.impact import (
    Person,
    ReadClass,
    ReadsByPerson,
    ReadTally,
    RoleSet,
    SetReads,
    read_class,
    reads_alike,
    role_sets,
)

_SETTINGS = (CLASSIFICATION_SETTING, GRANTS_SETTING, SYSTEM_SCOPE, ACTOR_SETTING)
_RESTORE_DEFAULT = {
    CLASSIFICATION_SETTING: Classification.INTERNAL.value,
    GRANTS_SETTING: "",
    SYSTEM_SCOPE: "",
    ACTOR_SETTING: "",
}
"""What an unset setting is restored as: the meaning the policies give a missing value."""


@asynccontextmanager
async def kept_row_security(session: AsyncSession) -> AsyncIterator[None]:
    """Run the block with any row security, then give the transaction back the scope it
    had (``set_config(..., true)``, like ``SET LOCAL``)."""
    await session.flush()
    saved: dict[str, str] = {}
    for name in _SETTINGS:
        value = await session.scalar(select(func.current_setting(name, True)))
        saved[name] = value if isinstance(value, str) and value else _RESTORE_DEFAULT[name]
    kept = kept_scope(session)
    try:
        yield
    finally:
        restore_kept_scope(session, kept)
        for name, value in saved.items():
            await session.execute(select(func.set_config(name, value, True)))


def subject(person: Person, roles: RoleSet) -> Principal:
    """The person as a principal working in ``roles``: ids, roles, groups and clearance."""
    return Principal(
        user_id=person.user_id,
        display_name=person.user_id,
        roles=roles,
        group_ids=person.group_ids,
        max_classification=person.clearance,
    )


async def tally(
    session: AsyncSession, person: Person, roles: RoleSet, policy: PolicySet, now: datetime
) -> ReadTally:
    """The work items ``person`` reads in ``roles`` under ``policy``, by type and read
    class. Changes the transaction's row security: call it inside
    :func:`kept_row_security`."""
    principal = subject(person, roles)
    counts: Counter[tuple[TicketType, ReadClass]] = Counter()
    with use_policy(policy):
        await apply_row_security(session, principal)
        found, _ = await scan_views(
            session,
            principal,
            Listing(filters=reader_scope(principal)),
            now,
            requester_view=True,
        )
        for ticket, _view in found:
            classification = ticket.model.classification
            revealed = classification is Classification.CID and bool(
                can(principal, Action.CID_REVEAL, ticket.resource)
            )
            counts[(ticket.model.type, read_class(classification, revealed=revealed))] += 1
    return dict(counts)


async def _pair(
    session: AsyncSession,
    person: Person,
    roles: RoleSet,
    before: CompiledRbac | None,
    after: CompiledRbac | None,
    now: datetime,
) -> SetReads:
    """The counts under both versions; one count where the set reads alike in both."""
    old = None if before is None else await tally(session, person, roles, before.policy, now)
    if after is None:
        return SetReads(old, None)
    if old is not None and before is not None and reads_alike(before.policy, after.policy, roles):
        return SetReads(old, old)
    return SetReads(old, await tally(session, person, roles, after.policy, now))


async def impact_reads(
    session: AsyncSession,
    people: Sequence[Person],
    before: CompiledRbac,
    after: CompiledRbac,
    now: datetime,
) -> ReadsByPerson:
    """The read counts of every person and every role set they can hold under PROD
    (``before``) or the candidate (``after``), for the impact report."""
    found: dict[str, dict[RoleSet, SetReads]] = {}
    async with kept_row_security(session):
        for person in people:
            sets_before = frozenset(role_sets(before, person.eligible))
            sets_after = frozenset(role_sets(after, person.eligible))
            per_set: dict[RoleSet, SetReads] = {}
            for roles in sorted(sets_before | sets_after, key=_key):
                per_set[roles] = await _pair(
                    session,
                    person,
                    roles,
                    before if roles in sets_before else None,
                    after if roles in sets_after else None,
                    now,
                )
            found[person.user_id] = per_set
    return found


async def side_reads(
    session: AsyncSession,
    person: Person,
    sets: Sequence[RoleSet],
    prod: CompiledRbac,
    other: CompiledRbac,
    other_sets: Sequence[RoleSet],
    now: datetime,
) -> tuple[dict[RoleSet, ReadTally], dict[RoleSet, ReadTally]]:
    """The read counts of a simulation: every role set of each side under that side's
    version (one count where a set reads alike in both)."""
    prod_counts: dict[RoleSet, ReadTally] = {}
    other_counts: dict[RoleSet, ReadTally] = {}
    async with kept_row_security(session):
        for roles in sets:
            prod_counts[roles] = await tally(session, person, roles, prod.policy, now)
        for roles in other_sets:
            if roles in prod_counts and reads_alike(prod.policy, other.policy, roles):
                other_counts[roles] = prod_counts[roles]
            else:
                other_counts[roles] = await tally(session, person, roles, other.policy, now)
    return prod_counts, other_counts


def _key(roles: RoleSet) -> list[str]:
    return sorted(r.value for r in roles)


def eligible_of(values: Sequence[str]) -> frozenset[Role]:
    """The known roles of ``users.roles``; anything else is dropped (deny by default)."""
    known = {r.value: r for r in Role}
    return frozenset(known[v] for v in values if v in known)
