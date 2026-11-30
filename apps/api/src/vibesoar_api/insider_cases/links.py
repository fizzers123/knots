"""The insider case's link for legal holds (AN-024's ``legal_holds.collect.LINK_SOURCES``).

A hold over an insider case with ``includeLinks`` also holds the case's trigger incident
(ADR 0029 IR7: "one or more tickets with their children and links"; IR1: the case links
to its trigger, never as its child). The link is followed **one way only**, from the case
to its trigger: a hold over an incident never brings in an insider case about a person
(IR4: no path from a person, or from the trigger's links, to a case). Runs in the hold's
system scope; ids only.
"""

from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import InsiderCaseRecord


async def trigger_of_cases(session: AsyncSession, ids: Sequence[str]) -> set[str]:
    """The trigger incidents of the insider cases among ``ids``."""
    if not ids:
        return set()
    rows = await session.scalars(
        select(InsiderCaseRecord.trigger_ticket_id).where(
            InsiderCaseRecord.ticket_id.in_(ids), InsiderCaseRecord.trigger_ticket_id.is_not(None)
        )
    )
    return {t for t in rows if t is not None}
