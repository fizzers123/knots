"""The read-access audit helper other API modules call (NFR-06, NFR-07)."""

from collections.abc import AsyncIterator

import pytest
from fastapi import Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.audit import Outcome, SensitiveResource, record_read, record_ticket_read
from vibesoar_api.kernel.principal import Principal
from vibesoar_audit.writer import append_pending
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db.models import AuditRecord, OutboxEvent
from vibesoar_db.settings import sqlalchemy_url

ANALYST = Principal(user_id="rkeller", display_name="R. Keller", roles=frozenset({Role.ANALYST_L2}))


def request_from(host: str) -> Request:
    return Request({"type": "http", "client": (host, 50123), "headers": []})


@pytest.fixture
async def session(module_database_url: str) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(sqlalchemy_url(module_database_url), poolclass=NullPool)
    async with AsyncSession(engine) as s:
        await s.begin()
        yield s
        await s.rollback()
    await engine.dispose()


async def pending(session: AsyncSession) -> list[OutboxEvent]:
    await session.flush()
    stmt = select(OutboxEvent).where(OutboxEvent.audit_processed_at.is_(None))
    return list(await session.scalars(stmt))


async def test_cid_ticket_read_is_audited(session: AsyncSession) -> None:
    audited = await record_ticket_read(
        session,
        ANALYST,
        "SEC-INC-47702",
        Classification.CID,
        request=request_from("198.51.100.9"),
        commit=False,
    )

    assert audited is True
    [event] = await pending(session)
    assert event.event_type == "ticket.read"
    assert event.aggregate_id == "SEC-INC-47702"
    assert event.actor_id == "rkeller"
    assert event.activity_processed_at is not None, "reads must not reach the activity feed"
    assert event.payload == {
        "classification": "cid",
        "audit": {"outcome": "success", "sourceIp": "198.51.100.9"},
    }


@pytest.mark.parametrize("classification", [Classification.INTERNAL, Classification.CONFIDENTIAL])
async def test_other_ticket_reads_are_not_audited(
    session: AsyncSession, classification: Classification
) -> None:
    assert await record_ticket_read(session, ANALYST, "SEC-INC-48213", classification) is False
    assert await pending(session) == []


@pytest.mark.parametrize(
    "resource", [SensitiveResource.ACCESS_SESSION, SensitiveResource.SECRET_REF]
)
async def test_sensitive_reads_become_one_chained_record(
    session: AsyncSession, resource: SensitiveResource
) -> None:
    await record_read(
        session,
        ANALYST,
        resource,
        "ref-1",
        request=request_from("2001:db8::7"),
        outcome=Outcome.DENIED,
        commit=False,
    )
    await session.flush()

    appended = await session.run_sync(lambda s: append_pending(s))
    records = list(await session.scalars(select(AuditRecord)))

    assert appended == 1
    [record] = records
    assert record.action == f"{resource.value}.read"
    assert record.resource == f"{resource.value}:ref-1"
    assert record.outcome == "denied"
    assert str(record.source_ip) == "2001:db8::7"


async def test_read_without_request_or_principal(session: AsyncSession) -> None:
    await record_read(session, None, SensitiveResource.SECRET_REF, "ref-2", commit=False)
    [event] = await pending(session)
    assert event.actor_id is None
    assert event.payload == {"audit": {"outcome": "success"}}


async def test_record_read_commits_by_default(module_database_url: str) -> None:
    """M2: the audit event is durable before the caller returns the data."""
    engine = create_async_engine(sqlalchemy_url(module_database_url), poolclass=NullPool)
    marker = "commit-check-1"
    try:
        async with AsyncSession(engine) as writer:
            await record_read(writer, ANALYST, SensitiveResource.SECRET_REF, marker)
            async with AsyncSession(engine) as other:
                seen = await other.scalar(
                    select(OutboxEvent.id).where(OutboxEvent.aggregate_id == marker)
                )
            assert seen is not None
    finally:
        await engine.dispose()


async def test_commit_false_leaves_the_commit_to_the_caller(module_database_url: str) -> None:
    engine = create_async_engine(sqlalchemy_url(module_database_url), poolclass=NullPool)
    marker = "commit-check-2"
    try:
        async with AsyncSession(engine) as writer:
            await record_read(writer, ANALYST, SensitiveResource.SECRET_REF, marker, commit=False)
            await writer.flush()
            async with AsyncSession(engine) as other:
                seen = await other.scalar(
                    select(OutboxEvent.id).where(OutboxEvent.aggregate_id == marker)
                )
            assert seen is None
            await writer.rollback()
    finally:
        await engine.dispose()
