"""Who may read, comment and see references on the activity feed (NFR-04, NFR-07).

Reading and commenting use **the same decision as the tickets module**: the ticket is
loaded with ``vibesoar_api.tickets.service`` (row level security plus data owner and
provenance links) and passes ``can(ticket.read)`` or ``can(ticket.comment)`` from
``vibesoar_policy``. A ticket the caller may not read answers 404 on every activity route,
exactly like ``getTicket`` (bug 4: this module used to check the classification only).

- ``platform_admin`` alone sees no business data; ``auditor`` reads but never writes.
- Entries above the caller's clearance appear only on a ticket the caller may read by
  grant or masked ``cid`` read, and then masked unless ``cid.reveal`` is allowed.
- References become links only if the reader may see the target: a ticket the reader may
  read (same decision) or an existing firewall rule. Mentions link on syntax alone, so no
  login can be probed. **A reference to an insider case is never a link**, for any reader,
  its own readers included (ADR 0029 IR4, AN-023): it stays the text its author wrote,
  so the renderer neither leads from a work item to a case nor tells whether the id names
  one (the generic ticket page answers 404 for a case anyway).
- No mention ever notifies about an insider case (its comments take no mentions; AN-022).
- Mentions notify only active users who can already read the ticket (full view), and
  only on internal tickets. A mention never grants access (security review L1): the
  notification only puts the ticket in the person's ``involved`` list while they can
  read it. A reply written in the requester view notifies nobody.
- Requester view (ADR 0012, KN-011): see ``ActivityPolicy.view``.
"""

from collections.abc import Iterable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket, hydrate
from vibesoar_contracts.enums import Classification, EntityKind, Role, TicketType
from vibesoar_db.models import Entity, GroupMember, Ticket, User
from vibesoar_markdown import Reference, RefKind
from vibesoar_policy import Action, Actor, TicketView, can, clearance, ticket_view

READ_ROLES = frozenset(
    {
        Role.ANALYST_L1,
        Role.ANALYST_L2,
        Role.INCIDENT_RESPONDER,
        Role.SOC_LEAD,
        Role.APPROVER,
        Role.AUDITOR,
    }
)
"""Business roles that read tickets. ``employee`` is not one: a mention never makes a
portal user involved (``Scope.NAMED`` has no mentions), so they are never notified."""
COMMENT_ROLES = READ_ROLES - {Role.AUDITOR}
_RANK = {c: i for i, c in enumerate(Classification)}


def rank(classification: Classification) -> int:
    return _RANK[classification]


def classifications_up_to(ceiling: Classification) -> list[Classification]:
    return [c for c in Classification if rank(c) <= rank(ceiling)]


class ActivityPolicy(Protocol):
    def view(self, principal: Principal, ticket: LoadedTicket) -> TicketView | None:
        """The caller's view of the ticket (ADR 0012), ``None`` if they may not read it.
        In the requester view the feed shows only ``requester`` entries and state
        changes, and every comment the caller writes is a ``requester`` reply."""
        ...

    def can_read_ticket(self, principal: Principal, ticket: LoadedTicket) -> bool: ...

    def can_comment(self, principal: Principal, ticket: LoadedTicket) -> bool: ...

    def may_reveal(self, principal: Principal, ticket: LoadedTicket) -> bool:
        """Whether entries holding CID are shown unmasked (``cid.reveal``)."""
        ...

    def entry_ceiling(self, principal: Principal, ticket: LoadedTicket) -> Classification:
        """The most restricted activity entry the caller may see on ``ticket``."""
        ...

    async def visible_references(
        self, session: AsyncSession, principal: Principal, refs: Iterable[Reference]
    ) -> frozenset[Reference]: ...

    async def mention_recipients(
        self, session: AsyncSession, ticket: LoadedTicket, user_ids: Iterable[str]
    ) -> list[str]:
        """The mentioned users who may already read ``ticket``. Others get nothing."""
        ...


class DefaultActivityPolicy:
    def view(self, principal: Principal, ticket: LoadedTicket) -> TicketView | None:
        return ticket.view(principal)

    def can_read_ticket(self, principal: Principal, ticket: LoadedTicket) -> bool:
        return bool(can(principal, Action.TICKET_READ, ticket.resource))

    def can_comment(self, principal: Principal, ticket: LoadedTicket) -> bool:
        return bool(can(principal, Action.TICKET_COMMENT, ticket.resource))

    def may_reveal(self, principal: Principal, ticket: LoadedTicket) -> bool:
        return bool(can(principal, Action.CID_REVEAL, ticket.resource))

    def entry_ceiling(self, principal: Principal, ticket: LoadedTicket) -> Classification:
        """A reader of the ticket (by grant or as a masked cid read) sees its entries,
        masked if needed; anyone else only up to their own clearance."""
        own = clearance(principal)
        if not self.can_read_ticket(principal, ticket):
            return own
        return max(ticket.row.classification, own, key=rank)

    async def visible_references(
        self, session: AsyncSession, principal: Principal, refs: Iterable[Reference]
    ) -> frozenset[Reference]:
        """The references of ``refs`` that ``principal`` may see linked.

        All rule numbers are looked up in one query, by the id suffix
        (``firewall_rule:fw-zh-01-88``) or the attribute ``number``. Mentions are linked on
        syntax alone, so a preview never reveals whether a login exists (review M2).
        Notifications go only to readers (``mention_recipients``).
        """
        by_kind: dict[RefKind, set[str]] = {kind: set() for kind in RefKind}
        for ref in refs:
            by_kind[ref.kind].add(ref.key)
        visible: set[Reference] = set()

        if by_kind[RefKind.TICKET]:
            referenced = await session.scalars(
                select(Ticket)
                .where(
                    Ticket.id.in_(by_kind[RefKind.TICKET]),
                    Ticket.type != TicketType.INSIDER_CASE,
                )
                .execution_options(populate_existing=True)
            )
            loaded = await hydrate(session, list(referenced), datetime.now(UTC))
            visible.update(
                Reference(RefKind.TICKET, ticket.row.id)
                for ticket in loaded
                if self.can_read_ticket(principal, ticket)
            )

        if by_kind[RefKind.RULE] and principal.roles & READ_ROLES:
            suffix = func.substring(Entity.id, r"-([0-9]+)$")
            number = func.jsonb_extract_path_text(Entity.attributes, "number")
            wanted = sorted(by_kind[RefKind.RULE])
            rows = await session.execute(
                select(suffix, number).where(
                    Entity.kind == EntityKind.FIREWALL_RULE,
                    or_(suffix.in_(wanted), number.in_(wanted)),
                )
            )
            for found_suffix, found_number in rows:
                for key in (found_suffix, found_number):
                    if key in by_kind[RefKind.RULE]:
                        visible.add(Reference(RefKind.RULE, key))

        visible.update(Reference(RefKind.MENTION, login) for login in by_kind[RefKind.MENTION])

        return frozenset(visible)

    async def mention_recipients(
        self, session: AsyncSession, ticket: LoadedTicket, user_ids: Iterable[str]
    ) -> list[str]:
        """Active users who can already read the ticket in the full view, without the
        mention (security review L1), on internal tickets only.

        Each candidate is evaluated with ``vibesoar_policy.ticket_view`` from the
        directory cache: their roles and teams, ``internal`` clearance and no grants
        (the cache holds no clearance or grants, so this never overestimates). A mention
        is not involvement for reading, so it cannot make itself true. Confidential and
        CID tickets notify no one until clearance lookups exist (NFR-07, deny by
        default). ``employee`` never gets a notification: the requester view has no
        internal notes to point to. Nor does a DPO who reads the ticket only as the parent
        incident of their breach (``breach_parent``, ADR 0028 PD7, AN-058): that read is
        read only, so the breach children never count here.
        """
        wanted = list(dict.fromkeys(user_ids))
        if not wanted or ticket.row.classification is not Classification.INTERNAL:
            return []
        if ticket.row.type is TicketType.INSIDER_CASE:
            return []
        rows = await session.execute(
            select(User.id, User.roles).where(User.id.in_(wanted), User.active)
        )
        roles = {user_id: _roles(names) for user_id, names in rows}
        teams: dict[str, set[str]] = {}
        if roles:
            memberships = await session.execute(
                select(GroupMember.user_id, GroupMember.group_id).where(
                    GroupMember.user_id.in_(list(roles))
                )
            )
            for user_id, group_id in memberships:
                teams.setdefault(user_id, set()).add(group_id)
        resource = replace(ticket.resource, breach_children=())
        readers = {
            user_id
            for user_id, held in roles.items()
            if held & READ_ROLES
            and ticket_view(
                Actor(
                    user_id=user_id,
                    roles=held,
                    group_ids=frozenset(teams.get(user_id, set())),
                    max_classification=Classification.INTERNAL,
                ),
                resource,
            )
            is TicketView.FULL
        }
        return [u for u in wanted if u in readers]


def _roles(names: Iterable[str]) -> frozenset[Role]:
    known = {r.value: r for r in Role}
    return frozenset(known[n] for n in names if n in known)


def get_activity_policy() -> ActivityPolicy:
    """FastAPI dependency. VS-011 replaces the default; tests override it."""
    return DefaultActivityPolicy()
