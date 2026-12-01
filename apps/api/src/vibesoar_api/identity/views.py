"""Turn stored records into the HTTP models, with provenance and approvals.

A membership copies moments and texts of the tickets behind it, so it is masked like them
for the caller (NFR-07, AN-107, AN-109, AN-112), in the identity answers and in the entity
graph alike (:func:`membership_masking`, AN-118). Every ticket of one answer is loaded once,
in one batch, under the caller's row level security (``entities.masking.load_tickets``). A
ticket that does not load for the caller masks every copy (fail closed):

- the request's approvals (notes and decision times) only for a request the caller reads
  unmasked (``readable_unmasked``);
- the provenance ``reason`` through AN-109's rule (``reason_masked``), and its
  ``nextReviewAt`` where the request masks its dates (``masks_dates``): provisioning sets
  it to the instant the pass implements the request plus ``REVIEW_INTERVAL``;
- ``updatedAt`` where a ticket it can equal masks its dates (:func:`_moment_tickets`);
- the removal's ``reason`` like a provenance reason, decided on the incident, and its
  ``restoredAt`` where the incident masks its dates: the restore follows the incident's
  resolution within one pass.

``review.decidedAt`` and ``temporaryRemoval.requestedAt`` stay: deciding a review item and
asking for a removal never write the ticket row, so neither is the instant of a ticket
date, only a lower bound of the ticket's ``closedAt``.
"""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from pydantic import JsonValue, ValidationError
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.entities.masking import dates_masked, load_tickets, reason_masked
from vibesoar_api.identity.actions import approval_contract as approval_model
from vibesoar_api.identity.store import (
    MEMBERSHIP,
    GroupInfo,
    MembershipRecord,
    StoredMembership,
    StoredUserIdentity,
    attr,
    is_membership,
    user_entity_id,
    user_identity,
)
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket, readable_unmasked
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.entities import Provenance, ProvenanceMaskedField
from vibesoar_contracts.enums import ApprovalSubjectType, TicketType
from vibesoar_contracts.identity import (
    IdentityGroup,
    LeaverSchedule,
    Membership,
    MembershipMaskedField,
    MembershipReview,
    MembershipState,
    TemporaryRemoval,
    UserIdentity,
)
from vibesoar_contracts.ids import ticket_type_for_id
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import Entity as EntityRow
from vibesoar_db.models import Provenance as ProvenanceRow
from vibesoar_policy import mask_fields

PROVENANCE: Final = "provenance"
TEMPORARY_REMOVAL: Final = "temporaryRemoval"
REASON: Final = "reason"
REASON_TEXT: Final = (REASON,)
"""The free text among the masked fields of a provenance and a removal: it keeps the
marker, every other masked field is ``null``."""
USER_PREFIX: Final = "user:"


@dataclass(frozen=True)
class MembershipMasking:
    """The caller's decisions on the memberships of one answer and the tickets behind them
    (module docstring), shared by the identity answers and the entity graph (AN-118)."""

    principal: Principal
    tickets: Mapping[str, LoadedTicket]
    provenance: Mapping[str, ProvenanceRow]
    """Each membership's provenance row, by membership entity id."""
    moments: Mapping[str, set[str]]
    """Per membership entity id, the tickets whose dates ``updatedAt`` can equal."""

    def unmasked(self, ticket_id: str) -> bool:
        ticket = self.tickets.get(ticket_id)
        return ticket is not None and readable_unmasked(self.principal, ticket)

    def dates_masked(self, ticket_id: str) -> bool:
        """The ticket masks its dates for the caller, or does not load for them."""
        return dates_masked(self.principal, self.tickets.get(ticket_id))

    def reason_masked(self, ticket_id: str) -> bool:
        return reason_masked(self.principal, self.tickets.get(ticket_id))

    def masked_fields(
        self, membership_id: str, data: StoredMembership
    ) -> list[MembershipMaskedField]:
        """What the membership ``membership_id`` withholds for the caller, in the order of
        ``MembershipMaskedField``."""
        named: list[MembershipMaskedField] = []
        if any(self.dates_masked(t) for t in sorted(self.moments[membership_id])):
            named.append(MembershipMaskedField.UPDATED_AT)
        removal = data.temporary_removal
        if removal is not None:
            incident = removal.incident_ticket_id
            if removal.reason and self.reason_masked(incident):
                named.append(MembershipMaskedField.TEMPORARY_REMOVAL_REASON)
            if removal.restored_at is not None and self.dates_masked(incident):
                named.append(MembershipMaskedField.TEMPORARY_REMOVAL_RESTORED_AT)
        return named

    def provenance_masked(self, provenance: Provenance) -> list[ProvenanceMaskedField]:
        """What a membership's provenance withholds: the reason through AN-109's rule, the
        next review where the request masks its dates."""
        ticket_id = provenance.request_ticket_id
        if ticket_id is None:
            return []
        named: list[ProvenanceMaskedField] = []
        if provenance.reason and self.reason_masked(ticket_id):
            named.append(ProvenanceMaskedField.REASON)
        if provenance.next_review_at is not None and self.dates_masked(ticket_id):
            named.append(ProvenanceMaskedField.NEXT_REVIEW_AT)
        return named


def _named_tickets(data: StoredMembership, row: ProvenanceRow | None) -> set[str]:
    """Every ticket the membership names: its request, the ticket of its pending change and
    of its scheduled removal, its review and the incident of its removal."""
    named = {
        None if row is None else row.request_ticket_id,
        data.request_ticket_id,
        None if data.pending is None else data.pending.ticket_id,
        None if data.scheduled_removal is None else data.scheduled_removal.ticket_id,
        None if data.review is None else data.review.ticket_id,
        None if data.temporary_removal is None else data.temporary_removal.incident_ticket_id,
    }
    return {t for t in named if t is not None}


def _moment_tickets(
    data: StoredMembership, row: ProvenanceRow | None, lifecycle: Mapping[str, set[str]]
) -> set[str]:
    """The tickets whose dates ``updatedAt`` can equal. Submitting a request moves its
    ticket and writes the membership in one instant, and the reconciler's pass that settles
    the last run implements the request in the same instant. A removed membership adds the
    person's mover and leaver tickets (:func:`_lifecycle_tickets`)."""
    named = _named_tickets(data, row)
    if data.state is MembershipState.REMOVED:
        named |= lifecycle.get(data.user_id, set())
    return named


def _is_mover(ticket_id: str) -> bool:
    try:
        return ticket_type_for_id(ticket_id) is TicketType.MOVER
    except ValueError:
        return False


def _stored_membership(row: EntityRow) -> StoredMembership | None:
    if row.attributes.get("objectType") != MEMBERSHIP:
        return None
    try:
        return StoredMembership.model_validate(row.attributes)
    except ValidationError:
        return None


async def _lifecycle_tickets(
    session: AsyncSession, user_ids: Collection[str]
) -> dict[str, set[str]]:
    """Per person, their leaver ticket and the movers that granted them a group, in one
    query. Removing a group for a mover or a leaver ends the membership's link to that
    ticket, though the pass that finishes the removal implements the ticket in the same
    instant."""
    if not user_ids:
        return {}
    users = sorted(user_ids)
    rows = await session.scalars(
        select(EntityRow).where(
            or_(
                EntityRow.id.in_([user_entity_id(u) for u in users]),
                is_membership() & attr("userId").in_(users),
            )
        )
    )
    found: dict[str, set[str]] = {u: set() for u in users}
    for row in rows:
        data = _stored_membership(row)
        if data is not None:
            ticket = data.request_ticket_id
            if ticket is not None and data.user_id in found and _is_mover(ticket):
                found[data.user_id].add(ticket)
            continue
        user_id = row.id.removeprefix(USER_PREFIX)
        leaver = user_identity(row).leaver
        if leaver is not None and user_id in found:
            found[user_id].add(leaver.ticket_id)
    return found


async def membership_masking(
    session: AsyncSession,
    principal: Principal,
    stored: Mapping[str, StoredMembership],
    now: datetime,
) -> MembershipMasking:
    """The caller's decisions on the memberships ``stored`` (membership entity id: stored
    record). The same statements for one membership or many: provenance, the people's
    lifecycle tickets when one is removed, the tickets."""
    object_ids = sorted(stored)
    provenance: dict[str, ProvenanceRow] = {}
    if object_ids:
        for row in await session.scalars(
            select(ProvenanceRow).where(ProvenanceRow.object_id.in_(object_ids))
        ):
            provenance[row.object_id] = row
    lifecycle = await _lifecycle_tickets(
        session, {d.user_id for d in stored.values() if d.state is MembershipState.REMOVED}
    )
    moments = {
        entity_id: _moment_tickets(data, provenance.get(entity_id), lifecycle)
        for entity_id, data in stored.items()
    }
    tickets = await load_tickets(session, [t for ids in moments.values() for t in ids], now)
    return MembershipMasking(principal, tickets, provenance, moments)


async def memberships(
    session: AsyncSession,
    principal: Principal,
    records: Sequence[MembershipRecord],
    now: datetime,
) -> list[Membership]:
    """The memberships masked like their tickets for the caller (module docstring). The
    request ticket id itself is always shown. The same statements for one membership or
    many: :func:`membership_masking`, then the approvals."""
    masking = await membership_masking(session, principal, {r.row.id: r.data for r in records}, now)
    provenance = masking.provenance
    visible = sorted(
        {
            p.request_ticket_id
            for p in provenance.values()
            if p.request_ticket_id and masking.unmasked(p.request_ticket_id)
        }
    )
    approvals: dict[str, list[Approval]] = {}
    if visible:
        for a in await session.scalars(
            select(ApprovalRow)
            .where(
                ApprovalRow.subject_type == ApprovalSubjectType.TICKET,
                ApprovalRow.subject_id.in_(visible),
            )
            .order_by(ApprovalRow.step, ApprovalRow.created_at)
        ):
            approvals.setdefault(a.subject_id, []).append(approval_model(a))
    return [
        _masked(
            masking,
            _membership(r, provenance.get(r.row.id), approvals),
            masking.masked_fields(r.row.id, r.data),
        )
        for r in records
    ]


def _without(value: JsonValue, names: Sequence[str]) -> JsonValue:
    if isinstance(value, dict):
        return mask_fields(value, names, reveal=False, text_fields=REASON_TEXT)
    return value


def _masked(
    masking: MembershipMasking, model: Membership, named: list[MembershipMaskedField]
) -> Membership:
    """``model`` with what its tickets mask for the caller (``named`` and its provenance's)
    replaced and named; ``model`` itself, byte for byte, where nothing is."""
    in_provenance = masking.provenance_masked(model.provenance)
    if not named and not in_provenance:
        return model
    payload: dict[str, JsonValue] = model.model_dump(mode="json", by_alias=True)
    top = [str(n) for n in named if not str(n).startswith(f"{TEMPORARY_REMOVAL}.")]
    removal = [
        str(n).removeprefix(f"{TEMPORARY_REMOVAL}.")
        for n in named
        if str(n).startswith(f"{TEMPORARY_REMOVAL}.")
    ]
    if top:
        payload = mask_fields(payload, top, reveal=False)
    if removal:
        payload[TEMPORARY_REMOVAL] = _without(payload.get(TEMPORARY_REMOVAL), removal)
    if in_provenance:
        shown = _without(payload.get(PROVENANCE), [str(n) for n in in_provenance])
        if isinstance(shown, dict):
            shown["maskedFields"] = [
                str(n) for n in (*model.provenance.masked_fields, *in_provenance)
            ]
        payload[PROVENANCE] = shown
    payload["maskedFields"] = [str(n) for n in named]
    return Membership.model_validate(payload)


def _membership(
    record: MembershipRecord,
    row: ProvenanceRow | None,
    approvals: dict[str, list[Approval]],
) -> Membership:
    data = record.data
    ticket_id = row.request_ticket_id if row is not None else data.request_ticket_id
    removal = data.temporary_removal
    review = data.review
    return Membership(
        id=record.row.id,
        user_id=data.user_id,
        group_id=data.group_id,
        group_name=data.group_name,
        directory=data.directory,
        state=data.state,
        provenance=Provenance(
            object_id=record.row.id,
            request_ticket_id=ticket_id,
            business_owner_id=None if row is None else row.business_owner_id,
            technical_owner_group_id=None if row is None else row.technical_owner_group_id,
            reason="" if row is None else row.reason,
            approvals=approvals.get(ticket_id, []) if ticket_id else [],
            next_review_at=None if row is None else row.next_review_at,
        ),
        pending_run_ids=[] if data.pending is None else list(data.pending.run_ids),
        temporary_removal=None
        if removal is None
        else TemporaryRemoval(
            incident_ticket_id=removal.incident_ticket_id,
            requested_by=removal.requested_by,
            requested_at=removal.requested_at,
            reason=removal.reason,
            restored_at=removal.restored_at,
            cancelled=removal.cancelled,
        ),
        review=None
        if review is None
        else MembershipReview(
            ticket_id=review.ticket_id,
            decision=review.decision,
            decided_by=review.decided_by,
            decided_at=review.decided_at,
        ),
        scheduled_removal_at=None
        if data.scheduled_removal is None
        else data.scheduled_removal.effective_at,
        updated_at=data.updated_at,
    )


def group(info: GroupInfo) -> IdentityGroup:
    return IdentityGroup(
        id=info.id,
        entity_id=info.entity_id,
        display_name=info.display_name,
        directory=info.directory,
        owner_id=info.owner_id,
        technical_owner_group_id=info.technical_owner_group_id,
    )


def user(
    user_id: str,
    display_name: str,
    identity: StoredUserIdentity,
    items: list[Membership],
) -> UserIdentity:
    leaver = identity.leaver
    return UserIdentity(
        user_id=user_id,
        entity_id=user_entity_id(user_id),
        display_name=display_name,
        template_id=identity.template_id,
        leaver=None
        if leaver is None
        else LeaverSchedule(
            ticket_id=leaver.ticket_id,
            effective_at=leaver.effective_at,
            status=leaver.status,
            run_ids=list(leaver.run_ids),
        ),
        memberships=items,
    )
