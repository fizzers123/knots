"""The firewall's records and a rule's next review in the graph, masked like their tickets
(NFR-07, AN-109).

- A **change record** ``<rule>~<FW-CHG>`` stores its change: the graph masks exactly what
  ``getFirewallChange`` masks, decided by AN-107's :func:`changes.to_model` (the reason on
  a ``cid`` change without ``cid.reveal``; the push and verification times, unless the
  caller's own act, and the assessment where the ticket's dates are masked). The masked
  attributes are named in the entity's ``maskedFields`` (``attributes.`` plus the change's
  name).
- A **recertification record** ``<rule>~<FW-RCT>`` withholds ``appliedAt`` where its
  ticket's dates are masked (``masks_dates``): applying moves the ticket to
  ``implemented`` in the same instant.
- A rule's provenance withholds ``nextReviewAt`` where an applied recertification set it
  (the moment of applying plus ``REVIEW_INTERVAL``) and that recertification's dates are
  masked for the caller. No reader needs it from here for their own work: the
  recertification campaign reads the stored value, and the person who applies a
  recertification gets the next review in that answer.

A record whose ticket does not load for the caller, or that does not validate, masks every
one of these attributes it holds (fail closed). Every ticket is loaded once per answer, in
one batch (:func:`vibesoar_api.entities.masking.load_tickets`).
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from pydantic import JsonValue, ValidationError
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.entities.masking import load_tickets
from vibesoar_api.firewall import store
from vibesoar_api.firewall.changes import to_model
from vibesoar_api.firewall.importer import REVIEW_INTERVAL
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket, masked_for
from vibesoar_contracts.entities import (
    ATTRIBUTES_PREFIX,
    MASKED_TEXT_ATTRIBUTES,
    Entity,
    EntityMaskedField,
    Provenance,
    ProvenanceMaskedField,
    attribute_at,
)
from vibesoar_contracts.enums import Classification, EntityKind
from vibesoar_contracts.firewall import FirewallChangeMaskedField
from vibesoar_db.models import Entity as EntityRow
from vibesoar_policy import CID_MASK
from vibesoar_policy.masking import masks_dates

RECORD_KEY: Final = "record"
TICKET_KEY: Final = "ticketId"
APPLIED_AT: Final = EntityMaskedField.ATTRIBUTES_APPLIED_AT


def entity_field(name: FirewallChangeMaskedField) -> EntityMaskedField:
    """The change's masked field as the change record's attribute path."""
    return EntityMaskedField(f"{ATTRIBUTES_PREFIX}{name}")


CHANGE_FIELDS: Final = tuple(entity_field(name) for name in FirewallChangeMaskedField)


@dataclass(frozen=True)
class MaskedEntities:
    entities: list[Entity]
    unmasked_cid: list[LoadedTicket]
    """The ``cid`` changes whose record the caller reads unmasked: one read audit each."""


def record_kind(entity: Entity) -> str | None:
    """``firewall_change`` or ``rule_recertification`` for a firewall record, else ``None``."""
    if entity.kind is not EntityKind.FIREWALL_RULE or store.RECORD_SEPARATOR not in entity.id:
        return None
    kind = entity.attributes.get(RECORD_KEY)
    if kind in (store.CHANGE_RECORD, store.RECERTIFICATION_RECORD):
        return str(kind)
    return None


def _ticket_of(entity: Entity) -> str | None:
    ticket = entity.attributes.get(TICKET_KEY)
    return ticket if isinstance(ticket, str) else None


def _replaced(
    container: dict[str, JsonValue], steps: Sequence[str], value: JsonValue
) -> dict[str, JsonValue]:
    """A copy of ``container`` with ``value`` at the path ``steps``; the input is never
    changed."""
    head, *rest = steps
    result = dict(container)
    if not rest:
        result[head] = value
        return result
    child = result.get(head)
    if isinstance(child, dict):
        result[head] = _replaced(child, rest, value)
    return result


def _withheld(
    attributes: dict[str, JsonValue], names: Sequence[EntityMaskedField]
) -> tuple[dict[str, JsonValue], list[EntityMaskedField]]:
    """``attributes`` with each named attribute that holds a value replaced: a free text by
    the marker, anything else by ``null``. Returns the names it replaced; an absent or
    ``null`` attribute is left as it is and not named."""
    result = attributes
    replaced: list[EntityMaskedField] = []
    for name in names:
        path = name.removeprefix(ATTRIBUTES_PREFIX)
        if attribute_at(result, path) is None:
            continue
        masked: JsonValue = CID_MASK if name in MASKED_TEXT_ATTRIBUTES else None
        result = _replaced(result, path.split("."), masked)
        replaced.append(name)
    return result, replaced


def _change_names(
    principal: Principal, entity: Entity, ticket: LoadedTicket | None
) -> tuple[list[EntityMaskedField], bool]:
    """The attributes to mask, and whether the reason is shown (for the read audit)."""
    try:
        record = store.ChangeRecord.model_validate(entity.attributes)
    except ValidationError:
        return list(CHANGE_FIELDS), False
    if ticket is None or record.ticket_id != ticket.row.id:
        return list(CHANGE_FIELDS), False
    change = to_model(principal, ticket, record)
    names = [entity_field(name) for name in change.masked_fields]
    return names, FirewallChangeMaskedField.REASON_MD not in change.masked_fields


def _recertification_names(
    principal: Principal, ticket: LoadedTicket | None
) -> list[EntityMaskedField]:
    if ticket is None or masks_dates(masked_for(principal, ticket)):
        return [APPLIED_AT]
    return []


async def mask_records(
    session: AsyncSession, principal: Principal, entities: Sequence[Entity], now: datetime
) -> MaskedEntities:
    """``entities`` with every firewall record masked for ``principal``; every other entity
    as it is. The caller applies the caller's row level security first."""
    referenced = [t for e in entities if record_kind(e) is not None and (t := _ticket_of(e))]
    tickets = await load_tickets(session, referenced, now)
    result: list[Entity] = []
    unmasked_cid: dict[str, LoadedTicket] = {}
    for entity in entities:
        kind = record_kind(entity)
        if kind is None:
            result.append(entity)
            continue
        ticket_id = _ticket_of(entity)
        ticket = tickets.get(ticket_id) if ticket_id is not None else None
        if kind == store.CHANGE_RECORD:
            names, reason_shown = _change_names(principal, entity, ticket)
            if (
                reason_shown
                and ticket is not None
                and ticket.model.classification is Classification.CID
            ):
                unmasked_cid[ticket.row.id] = ticket
        else:
            names = _recertification_names(principal, ticket)
        attributes, replaced = _withheld(entity.attributes, names)
        if not replaced:
            result.append(entity)
            continue
        result.append(
            Entity.model_validate(
                {
                    **entity.model_dump(mode="json", by_alias=True),
                    "attributes": attributes,
                    "maskedFields": [str(name) for name in replaced],
                }
            )
        )
    return MaskedEntities(entities=result, unmasked_cid=list(unmasked_cid.values()))


async def _recertifications_behind(
    session: AsyncSession, reviews: Mapping[str, datetime]
) -> dict[str, list[str]]:
    """Per object, the recertification tickets whose applying set its next review (one
    query for every object)."""
    if not reviews:
        return {}
    rows = await session.scalars(
        select(EntityRow).where(
            EntityRow.kind == EntityKind.FIREWALL_RULE,
            or_(
                *(
                    EntityRow.id.startswith(f"{o}{store.RECORD_SEPARATOR}", autoescape=True)
                    for o in reviews
                )
            ),
        )
    )
    found: dict[str, list[str]] = {}
    for row in rows:
        try:
            record = store.RecertificationRecord.model_validate(row.attributes)
        except ValidationError:
            continue
        review = reviews.get(record.rule_id)
        applied = record.applied_at
        if review is not None and applied is not None and applied + REVIEW_INTERVAL == review:
            found.setdefault(record.rule_id, []).append(record.ticket_id)
    return found


async def masked_next_reviews(
    session: AsyncSession, principal: Principal, reviews: Mapping[str, datetime], now: datetime
) -> frozenset[str]:
    """The objects among ``reviews`` (object id: next review) whose next review a
    recertification set whose dates are masked for the caller, or that does not load for
    them (fail closed). Every recertification ticket is loaded once, in one batch."""
    behind = await _recertifications_behind(session, reviews)
    tickets = await load_tickets(session, [t for ids in behind.values() for t in ids], now)

    def masked(ticket_id: str) -> bool:
        ticket = tickets.get(ticket_id)
        return ticket is None or masks_dates(masked_for(principal, ticket))

    return frozenset(o for o, ids in behind.items() if any(masked(t) for t in ids))


async def without_next_review(
    session: AsyncSession, principal: Principal, provenance: Provenance, now: datetime
) -> Provenance:
    """``provenance`` without ``nextReviewAt`` where a recertification whose dates are
    masked for the caller (or that does not load for them) set it."""
    if provenance.next_review_at is None:
        return provenance
    reviews = {provenance.object_id: provenance.next_review_at}
    if provenance.object_id not in await masked_next_reviews(session, principal, reviews, now):
        return provenance
    return provenance.model_copy(
        update={
            "next_review_at": None,
            "masked_fields": [*provenance.masked_fields, ProvenanceMaskedField.NEXT_REVIEW_AT],
        }
    )
