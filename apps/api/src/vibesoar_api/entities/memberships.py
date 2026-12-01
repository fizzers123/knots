"""A membership in the graph, masked exactly like the identity answer masks it (NFR-07,
AN-118).

A membership ``group:<g>:member:<u>`` stores the record the identity module serves as
``Membership``. ``getEntity`` and ``getEntityNeighbourhood`` serve those stored attributes,
so they withhold what the identity answer withholds, decided by the identity module's own
rules (``identity.views.membership_masking``, AN-112): a reader must not learn from the
difference between the two answers.

- ``updatedAt`` and the removal's ``restoredAt`` are withheld (``null``) and the removal's
  ``reason`` keeps the marker, each where its ticket masks it for the caller;
- the approvers the record stores (``pending.approvedBy``, ``temporaryRemoval.approvedBy``)
  follow the rule of a provenance's approvals (AN-109): shown only where the caller reads
  the ticket they approved unmasked (``readable_unmasked``), otherwise withheld;
- ``review.decidedAt`` and ``temporaryRemoval.requestedAt`` stay, as in the identity
  answer: deciding a review item and asking for a removal never move the ticket.

A record that does not validate withholds every one of these it holds, and a ticket that
does not load for the caller masks every copy of it (fail closed). Every ticket of one
answer is loaded once, in one batch, so one membership and five run the same statements;
an answer without a membership runs none. The identity module is imported in the call: it
imports this package at load.
"""

from collections.abc import Sequence
from datetime import datetime
from typing import TYPE_CHECKING, Final

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.entities.masking import mask_attributes
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.entities import (
    ATTRIBUTES_PREFIX,
    MEMBERSHIP_ATTRIBUTES,
    Entity,
    EntityMaskedField,
)
from vibesoar_contracts.enums import EntityKind
from vibesoar_contracts.identity import MembershipMaskedField

if TYPE_CHECKING:
    from vibesoar_api.identity.store import StoredMembership
    from vibesoar_api.identity.views import MembershipMasking

OBJECT_TYPE_KEY: Final = "objectType"
MEMBERSHIP: Final = "membership"
"""``attributes.objectType`` of a membership (``identity.store.MEMBERSHIP``)."""
EVERY_FIELD: Final = tuple(name for name in EntityMaskedField if name in MEMBERSHIP_ATTRIBUTES)
PENDING_APPROVED_BY: Final = EntityMaskedField.ATTRIBUTES_PENDING_APPROVED_BY
REMOVAL_APPROVED_BY: Final = EntityMaskedField.ATTRIBUTES_TEMPORARY_REMOVAL_APPROVED_BY


def is_membership(entity: Entity) -> bool:
    return entity.kind is EntityKind.GROUP and entity.attributes.get(OBJECT_TYPE_KEY) == MEMBERSHIP


def entity_field(name: MembershipMaskedField) -> EntityMaskedField:
    """The membership's masked field as the entity's attribute path."""
    return EntityMaskedField(f"{ATTRIBUTES_PREFIX}{name}")


def _approvers_masked(
    masking: "MembershipMasking", data: "StoredMembership"
) -> list[EntityMaskedField]:
    named: list[EntityMaskedField] = []
    removal = data.temporary_removal
    if (
        removal is not None
        and removal.approved_by is not None
        and not masking.unmasked(removal.incident_ticket_id)
    ):
        named.append(REMOVAL_APPROVED_BY)
    pending = data.pending
    if (
        pending is not None
        and pending.approved_by is not None
        and not masking.unmasked(pending.ticket_id)
    ):
        named.append(PENDING_APPROVED_BY)
    return named


def _names(
    masking: "MembershipMasking", entity_id: str, data: "StoredMembership"
) -> list[EntityMaskedField]:
    return [
        *(entity_field(name) for name in masking.masked_fields(entity_id, data)),
        *_approvers_masked(masking, data),
    ]


async def mask_memberships(
    session: AsyncSession, principal: Principal, entities: Sequence[Entity], now: datetime
) -> list[Entity]:
    """``entities`` with every membership masked for ``principal``; every other entity as it
    is. The caller applies the caller's row level security first."""
    from vibesoar_api.identity.store import StoredMembership
    from vibesoar_api.identity.views import membership_masking

    stored: dict[str, StoredMembership] = {}
    for entity in entities:
        if not is_membership(entity):
            continue
        try:
            stored[entity.id] = StoredMembership.model_validate(entity.attributes)
        except ValidationError:
            continue
    masking = await membership_masking(session, principal, stored, now)
    result: list[Entity] = []
    for entity in entities:
        if not is_membership(entity):
            result.append(entity)
            continue
        data = stored.get(entity.id)
        names = list(EVERY_FIELD) if data is None else _names(masking, entity.id, data)
        result.append(mask_attributes(entity, names))
    return result
