"""What the graph's answers carry of a ticket, masked like the ticket (NFR-07, AN-109).

A firewall record (``<rule>~<ticket>``) and a provenance row copy fields of the ticket
they belong to. The graph's routes mask those copies exactly where the ticket masks its
own fields for the caller. The tickets are read under the caller's row level security, so
a ticket reclassified after the copy was made is masked by what it is now. A ticket that
does not load for the caller (hidden by its classification, an insider case, unknown)
masks every copy (fail closed).
"""

from collections.abc import Iterable
from datetime import datetime
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket, hydrate, masked_for, not_insider_case
from vibesoar_db.models import Ticket as TicketRow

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
