"""NB-024: a context section keeps the sealed items a requests notebook cited (ND8,
``context_sections.bronze_refs``, the lineage). The answered parts' refs are merged in
order, without duplicates and at most 64; a refresh replaces them."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.context import MAX_BRONZE_REFS, ContextSection
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus
from vibesoar_db.models import ContextSection as ContextRow
from vibesoar_worker.enrichment import store
from vibesoar_worker.enrichment.pipeline import combine

from .conftest import MakeTicket

TICKET = "SEC-INC-90513"
AT = datetime(2026, 11, 7, 8, 0, tzinfo=UTC)
REFS = [str(uuid.uuid5(uuid.NAMESPACE_URL, f"nb024-ref-{n}")) for n in range(70)]


def part(
    status: ContextStatus, refs: list[str], source: str = "defender-endpoint"
) -> ContextSection:
    return ContextSection(
        kind=ContextSectionKind.ENDPOINT,
        status=status,
        source=source,
        fetched_at=AT,
        bronze_refs=refs,
        data={"devices": []},
    )


def test_combine_merges_the_refs_of_answered_parts_once() -> None:
    combined = combine(
        ContextSectionKind.ENDPOINT,
        [
            part(ContextStatus.OK, REFS[:2]),
            part(ContextStatus.OK, REFS[1:3], source="defender-xdr"),
            part(ContextStatus.DEGRADED, [REFS[5]], source="tenable"),
        ],
    )
    assert combined.bronze_refs == REFS[:3]


def test_combine_keeps_at_most_64_refs() -> None:
    combined = combine(
        ContextSectionKind.ENDPOINT,
        [part(ContextStatus.OK, REFS[:40]), part(ContextStatus.OK, REFS[40:70], "defender-xdr")],
    )
    assert combined.bronze_refs == REFS[:MAX_BRONZE_REFS]


async def _save(sessions: async_sessionmaker[AsyncSession], refs: list[str]) -> list[uuid.UUID]:
    async with sessions() as session, session.begin():
        await store.scope_to_system(session)
        await store.save_section(session, TICKET, part(ContextStatus.OK, refs))
    async with sessions() as session, session.begin():
        await store.scope_to_system(session)
        found = await session.scalar(
            select(ContextRow.bronze_refs).where(
                ContextRow.ticket_id == TICKET, ContextRow.kind == ContextSectionKind.ENDPOINT
            )
        )
    assert found is not None
    return list(found)


async def test_the_refs_are_stored_and_a_refresh_replaces_them(
    sessions: async_sessionmaker[AsyncSession], make_ticket: MakeTicket
) -> None:
    await make_ticket(TICKET)
    assert await _save(sessions, REFS[:2]) == [uuid.UUID(r) for r in REFS[:2]]
    assert await _save(sessions, []) == []
