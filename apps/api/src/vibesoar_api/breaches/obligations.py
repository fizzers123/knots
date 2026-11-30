"""The breach's reporting obligations as the closure, the register and the awareness view
count them (AN-059): the person's decisions, the clocks of the versions in flight, the
submissions and the data-subject clocks met by a notice or not required.

Its own module, so the delay reasons (``delay_reasons``, AN-081) and the workflow read the
same obligations without importing each other.
"""

from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.breaches.records import Breach, breach_row
from vibesoar_api.breaches.store import notice_state
from vibesoar_api.compliance.service import (
    load_stored,
    obligation,
    recorded_assessment,
    regimes_in_flight,
    reportable,
)
from vibesoar_api.compliance.versions import started_catalogs
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_compliance import Catalog, RegimeDocument
from vibesoar_contracts.compliance import Assessment, ReportingObligation
from vibesoar_contracts.enums import AssessmentStatus


async def started_catalog(session: AsyncSession, ticket: LoadedTicket) -> Catalog | None:
    """The catalog of the ``compliance`` version the breach's obligations started under."""
    return (await started_catalogs(session, [ticket])).get(ticket.model.id)


async def breach_obligations(
    session: AsyncSession, ticket: LoadedTicket, catalog: Catalog
) -> list[tuple[RegimeDocument, ReportingObligation]]:
    """The breach's reporting obligations as stored (the person's decisions, the clocks,
    the submissions, the data-subject clocks met by a notice or not required), without
    suggestions."""
    if not await reportable(session, ticket):
        return []
    stored = await load_stored(session, [ticket.model.id])
    started = await started_catalog(session, ticket)
    record = await breach_row(session, ticket.model.id)
    notice = None if record is None else await notice_state(session, Breach(ticket, record))
    found: list[tuple[RegimeDocument, ReportingObligation]] = []
    for doc in regimes_in_flight(catalog, started, ticket.model.type.value):
        key = (ticket.model.id, doc.id)
        row = stored.rows.get(key)
        assessment = recorded_assessment(row) or Assessment(status=AssessmentStatus.PENDING)
        item = obligation(
            doc, ticket, assessment, row, stored.submissions.get(key, []), started, notice
        )
        found.append((doc, item))
    return found
