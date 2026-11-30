"""Row level security per transaction (NFR-07).

PostgreSQL policies on ``tickets`` and ``activity_entries`` read two settings:

- ``vibesoar.max_classification``: the caller's clearance (``internal`` if unset), the
  widest of any ticket type (``vibesoar_policy.row_clearance``: a bound DPO approver who
  reveals its team's breaches gets ``cid`` here, while the engine keeps every other
  ``cid`` item masked or hidden, AN-046),
- ``vibesoar.ticket_grants``: comma separated ticket IDs the caller may read by grant
  (``vibesoar_policy.readable_grants``: no roles means no grants, and a plain read grant
  does not lift the ``platform_admin`` ban on business data).

Both are set with ``set_config(..., is_local => true)``, the same as ``SET LOCAL``: they end
with the transaction, so a pooled connection never carries them to the next request.
``authorize_reclassification`` sets ``vibesoar.reclassify_approved`` for the
transaction, which the database requires before it accepts a lower classification.

**Masked reads of ``cid`` tickets** (bug 5): without ``cid`` clearance, the people of a
``cid`` ticket (assignment group, assignee, requester, creator) and auditors read it
masked (``vibesoar_policy.masked_cid_read``). :func:`apply_row_security` looks those
ticket ids up first and adds them to ``vibesoar.ticket_grants``, so the database returns
the row; the serializers then mask it because ``cid.reveal`` is still denied. The lookup
runs with a ``cid`` ceiling but **without** system scope and reads ids and scope columns
only, then the person's own scope replaces it before anything else runs.

The same holds for the parent incident of a breach the person's DPO team works
(``breach_parent``, ADR 0028 PD7, AN-058): only the **direct** parent of a ``data_breach``
the person works (team or assignee), only a ticket type the policy reads that way, and
only for a role that works breaches. The row stays masked; never a grandparent, a sibling
or the parent of another team's breach.

A person's scope also declares the person (``vibesoar.actor_id``, migration 0040): the
database then refuses an outbox event of the transaction in another person's name
(``vibesoar_db.outbox``, FT-080).

A **request** keeps its person's scope over its own commits and rollbacks, and only for as
long as the request lasts: :func:`get_authorized_session` (and a request path that scopes
the request's session itself) opts in with ``apply_row_security(..., keep=True)``
(``vibesoar_db.rls.keep_scope``), so a request that commits before it answers (FT-002) or
rolls back to audit a refusal goes on in the same scope, instead of reading and appending
as nobody in its next transaction. The kept scope ends when the request's session
dependency ends (``get_authorized_session``, ``kernel.db.get_session``), on success and on
error. Both are function-scoped (AN-066): they end, and the request commits, before the
answer leaves. Without ``keep`` the scope is the current transaction's only, as every setting here.

A person's scope always switches ``vibesoar.system_scope`` off; only
:func:`apply_system_row_security` (``vibesoar_db.rls``) turns it on, which also reveals
outbox events without a ticket (migration 0010).

RLS binds only roles without ``BYPASSRLS``; since 0010 it is forced on the owner too, and
``action_runs``, ``access_sessions`` and ``outbox`` have policies for ``app_rw`` only. The
API connects as a member of ``app_rw``, never as the migration owner.
"""

import re
from collections.abc import AsyncIterator, Iterable
from typing import Annotated

from fastapi import Depends
from sqlalchemy import or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz.guard import authorize
from vibesoar_api.kernel.db import SESSION_SCOPE, SessionDep
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_contracts.enums import Classification, TicketType
from vibesoar_contracts.ids import TICKET_ID_PATTERN
from vibesoar_db.models import Ticket
from vibesoar_db.outbox import ACTOR_SETTING
from vibesoar_db.rls import SYSTEM_SCOPE, apply_system_scope, end_kept_scope, keep_scope
from vibesoar_policy import (
    Action,
    ApprovalRecord,
    Context,
    Decision,
    Resource,
    ResourceKind,
    TicketScope,
    active_policy,
    cleared_for,
    masked_cid_read,
    readable_grants,
    row_clearance,
)
from vibesoar_policy.classification import has_business_role, rank
from vibesoar_policy.config.vocabulary import BREACH_PARENT_TYPES
from vibesoar_policy.engine import Scope

CLASSIFICATION_SETTING = "vibesoar.max_classification"
GRANTS_SETTING = "vibesoar.ticket_grants"
RECLASSIFY_SETTING = "vibesoar.reclassify_approved"
_TICKET_ID = re.compile(TICKET_ID_PATTERN)

_SET = text(
    "SELECT set_config(:classification_setting, :classification, true), "
    "set_config(:grants_setting, :grants, true), "
    "set_config(:system_setting, '', true), "
    "set_config(:actor_setting, :actor, true)"
)


def row_security_settings(principal: Principal, masked_cid: Iterable[str] = ()) -> dict[str, str]:
    """The settings for ``principal``. Malformed grants are dropped, never passed on.

    ``masked_cid``: ``cid`` ticket ids the principal reads masked (:func:`masked_cid_ids`).
    """
    ids = readable_grants(principal) | frozenset(masked_cid)
    granted = sorted(i for i in ids if _TICKET_ID.match(i))
    return {
        CLASSIFICATION_SETTING: row_clearance(principal).value,
        GRANTS_SETTING: ",".join(granted),
    }


async def _apply(session: AsyncSession, classification: str, grants: str, actor: str) -> None:
    """A person's scope: clearance, grants and the person, never system scope."""
    await session.execute(
        _SET,
        {
            "classification_setting": CLASSIFICATION_SETTING,
            "classification": classification,
            "grants_setting": GRANTS_SETTING,
            "grants": grants,
            "system_setting": SYSTEM_SCOPE,
            "actor_setting": ACTOR_SETTING,
            "actor": actor,
        },
    )


def _breach_parent_types(principal: Principal) -> frozenset[TicketType]:
    """The ticket types the principal reads as a breach's parent (``breach_parent`` by
    type, for a role with ``ticket.read`` that works ``data_breach`` in their teams)."""
    policy = active_policy()
    return frozenset(
        t
        for role in principal.roles
        if Action.TICKET_READ in policy.rules.get(role, {})
        and policy.work_scope(role, TicketType.DATA_BREACH, principal.group_ids) is not None
        for t, scope in policy.type_read_rules.get(role, {}).items()
        if scope is Scope.BREACH_PARENT and t in BREACH_PARENT_TYPES
    )


async def _breach_children(
    session: AsyncSession, principal: Principal, parent_ids: list[str]
) -> dict[str, tuple[TicketScope, ...]]:
    """Per ``cid`` parent: the team and assignee of each direct ``data_breach`` child the
    principal works. Only those, so nothing else of a child ever counts here."""
    if not parent_ids:
        return {}
    worked = [Ticket.assignee_id == principal.user_id]
    if principal.group_ids:
        worked.append(Ticket.assignment_group_id.in_(sorted(principal.group_ids)))
    rows = await session.execute(
        select(Ticket.parent_id, Ticket.assignment_group_id, Ticket.assignee_id)
        .where(
            Ticket.type == TicketType.DATA_BREACH,
            Ticket.parent_id.in_(parent_ids),
            or_(*worked),
        )
        .distinct()
    )
    found: dict[str, list[TicketScope]] = {}
    for parent_id, group_id, assignee_id in rows:
        if parent_id is not None:
            found.setdefault(parent_id, []).append(
                TicketScope(assignment_group_id=group_id, assignee_id=assignee_id)
            )
    return {k: tuple(v) for k, v in found.items()}


async def masked_cid_ids(session: AsyncSession, principal: Principal) -> list[str]:
    """The ``cid`` tickets ``principal`` reads masked, decided by the policy per ticket.

    Nothing to look up for a principal cleared for ``cid`` (RLS already returns the rows)
    or without a business role (``platform_admin`` sees no business data).

    The policy sees a ticket's type only where it opens a breach parent: every other masked
    read is decided as before, on the scope columns alone.
    """
    if not has_business_role(principal) or cleared_for(principal, Classification.CID):
        return []
    await _apply(session, Classification.CID.value, "", principal.user_id)
    rows = list(
        await session.execute(
            select(
                Ticket.id,
                Ticket.type,
                Ticket.assignment_group_id,
                Ticket.assignee_id,
                Ticket.requester_id,
                Ticket.created_by,
            ).where(Ticket.classification == Classification.CID)
        )
    )
    parent_types = _breach_parent_types(principal)
    children = await _breach_children(
        session, principal, [row[0] for row in rows if row[1] in parent_types]
    )
    return [
        ticket_id
        for ticket_id, ticket_type, group_id, assignee_id, requester_id, created_by in rows
        if masked_cid_read(
            principal,
            Resource(
                kind=ResourceKind.TICKET,
                id=ticket_id,
                ticket_id=ticket_id,
                ticket_type=ticket_type if ticket_id in children else None,
                classification=Classification.CID,
                assignment_group_id=group_id,
                assignee_id=assignee_id,
                requester_id=requester_id,
                creator_id=created_by,
                breach_children=children.get(ticket_id, ()),
            ),
        )
    ]


async def apply_row_security(
    session: AsyncSession, principal: Principal, *, keep: bool = False
) -> None:
    """Scope the current transaction of ``session`` to what ``principal`` may see.

    ``keep``: the request path's opt-in (module doc). The scope is then also kept over the
    request's ``commit()`` and ``rollback()`` until the request's session dependency ends
    it. Only a request path passes it; scoping alone never outlives the transaction.
    """
    masked = await masked_cid_ids(session, principal)
    settings = row_security_settings(principal, masked)
    await _apply(
        session, settings[CLASSIFICATION_SETTING], settings[GRANTS_SETTING], principal.user_id
    )
    if not keep:
        return
    keep_scope(
        session,
        {
            CLASSIFICATION_SETTING: settings[CLASSIFICATION_SETTING],
            GRANTS_SETTING: settings[GRANTS_SETTING],
            SYSTEM_SCOPE: "",
            ACTOR_SETTING: principal.user_id,
        },
    )


async def apply_system_row_security(session: AsyncSession) -> None:
    """For KNOTS' own writers (activity, audit, workers) that act on every ticket.

    Every classification plus system scope (``vibesoar.system_scope = 'on'``). Never use
    this in a request on behalf of a user.
    """
    await apply_system_scope(session)


async def get_authorized_session(
    session: SessionDep,
    principal: Annotated[Principal, Depends(get_principal)],
) -> AsyncIterator[AsyncSession]:
    """FastAPI dependency: the request's session with row level security applied and kept
    over the request's commits and rollbacks, until the request ends (success or error).

    Declared with ``scope="function"`` (:data:`AuthorizedSessionDep`), as its own
    ``get_session`` is (``kernel.db.SESSION_SCOPE``, AN-066): the request commits before it
    answers. FastAPI refuses a request-scoped generator over a function-scoped one
    (``DependencyScopeError``), so a ``Depends(get_authorized_session)`` without the scope
    fails when its route is declared."""
    try:
        await apply_row_security(session, principal, keep=True)
        yield session
    finally:
        end_kept_scope(session)


AuthorizedSessionDep = Annotated[AsyncSession, Depends(get_authorized_session, scope=SESSION_SCOPE)]
"""The request's session under the caller's row level security, committed before the
answer leaves (AN-066)."""


async def authorize_reclassification(
    session: AsyncSession,
    principal: Principal,
    ticket: Resource,
    new_classification: Classification,
    approvals: tuple[ApprovalRecord, ...],
) -> Decision:
    """Authorize a reclassification and, only for an allowed downgrade, tell the database.

    Raises ``ApiError`` 403 when the policy denies it. Upgrades need no database flag.
    """
    context = Context(approvals=approvals, new_classification=new_classification)
    decision = authorize(principal, Action.TICKET_RECLASSIFY, ticket, context)
    if rank(new_classification) < rank(ticket.classification):
        await session.execute(
            text("SELECT set_config(:setting, 'on', true)"), {"setting": RECLASSIFY_SETTING}
        )
    return decision
