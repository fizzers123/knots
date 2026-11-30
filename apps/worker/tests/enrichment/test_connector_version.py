"""LY-012: a context section records the connector definition version that answered
(``context_sections.connector_version``, the lineage of ADR 0019 section 4); ``NULL`` for
a code connector, which every enrichment provider is today."""

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.context import ContextSection
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus
from vibesoar_db.models import ContextSection as ContextRow
from vibesoar_worker.enrichment import store

from .conftest import MakeTicket

TICKET = "SEC-INC-90512"
AT = datetime(2026, 10, 27, 8, 0, tzinfo=UTC)


async def _save(sessions: async_sessionmaker[AsyncSession], version: int | None) -> int | None:
    section = ContextSection(
        kind=ContextSectionKind.ENDPOINT,
        status=ContextStatus.OK,
        source="defender-endpoint",
        fetched_at=AT,
        connector_version=version,
        data={"devices": []},
    )
    async with sessions() as session, session.begin():
        await store.scope_to_system(session)
        await store.save_section(session, TICKET, section)
    async with sessions() as session, session.begin():
        await store.scope_to_system(session)
        return await session.scalar(
            select(ContextRow.connector_version).where(
                ContextRow.ticket_id == TICKET, ContextRow.kind == ContextSectionKind.ENDPOINT
            )
        )


async def test_a_code_connector_section_has_no_connector_version(
    sessions: async_sessionmaker[AsyncSession], make_ticket: MakeTicket
) -> None:
    await make_ticket(TICKET)
    assert await _save(sessions, None) is None


async def test_a_definition_version_is_stored_and_a_code_refresh_clears_it(
    sessions: async_sessionmaker[AsyncSession], make_ticket: MakeTicket
) -> None:
    await make_ticket(TICKET)
    assert await _save(sessions, 3) == 3
    assert await _save(sessions, None) is None
