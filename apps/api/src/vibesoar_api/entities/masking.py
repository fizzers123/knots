"""What the graph's answers carry of a ticket, masked like the ticket (NFR-07, AN-109).

A firewall record (``<rule>~<ticket>``), a membership (``group:<g>:member:<u>``, AN-118)
and a provenance row copy fields of the tickets they belong to. The graph's routes mask
those copies exactly where the ticket masks its own fields for the caller. The tickets are
read under the caller's row level security, so a ticket reclassified after the copy was
made is masked by what it is now. A ticket that does not load for the caller (hidden by
its classification, an insider case, unknown) masks every copy (fail closed).
"""

from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Final

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket, hydrate, masked_for, not_insider_case
from vibesoar_contracts.entities import (
    ATTRIBUTES_PREFIX,
    MASKED_TEXT_ATTRIBUTES,
    Entity,
    EntityMaskedField,
    attribute_at,
)
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy import CID_MASK
from vibesoar_policy.masking import masks_dates

DESCRIPTION: Final = "descriptionMd"
"""The ticket field a request's justification repeats: a provenance ``reason``."""


async def load_tickets(
    session: AsyncSession, ticket_ids: Iterable[str], now: datetime
) -> dict[str, LoadedTicket]:
    """Each ticket once, in one batch, as the caller's row level security returns it (the
    route applies it first). A ticket that is absent from the answer did not load for the
    caller."""
    wanted = sorted(set(ticket_ids))
    if not wanted:
        return {}
    rows = await session.scalars(
        select(TicketRow).where(TicketRow.id.in_(wanted), not_insider_case())
    )
    return {ticket.row.id: ticket for ticket in await hydrate(session, list(rows), now)}


def reason_masked(principal: Principal, ticket: LoadedTicket | None) -> bool:
    """A provenance ``reason`` is the request's justification: masked where the request
    ticket masks its description for the caller, or does not load for them (fail closed)."""
    return ticket is None or DESCRIPTION in masked_for(principal, ticket)


def dates_masked(principal: Principal, ticket: LoadedTicket | None) -> bool:
    """The ticket masks its dates for the caller (``masks_dates``), or does not load for
    them (fail closed): every time that can equal one of its dates is withheld too."""
    return ticket is None or masks_dates(masked_for(principal, ticket))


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


def mask_attributes(entity: Entity, names: Sequence[EntityMaskedField]) -> Entity:
    """``entity`` with each named attribute that holds a value replaced, a free text by the
    marker, anything else by ``null``, and the replaced ones named in ``maskedFields``. An
    absent or ``null`` attribute is left as it is and not named; ``entity`` itself, byte for
    byte, where nothing is replaced."""
    attributes = entity.attributes
    replaced: list[EntityMaskedField] = []
    for name in names:
        path = name.removeprefix(ATTRIBUTES_PREFIX)
        if attribute_at(attributes, path) is None:
            continue
        masked: JsonValue = CID_MASK if name in MASKED_TEXT_ATTRIBUTES else None
        attributes = _replaced(attributes, path.split("."), masked)
        replaced.append(name)
    if not replaced:
        return entity
    return Entity.model_validate(
        {
            **entity.model_dump(mode="json", by_alias=True),
            "attributes": attributes,
            "maskedFields": [str(name) for name in replaced],
        }
    )
