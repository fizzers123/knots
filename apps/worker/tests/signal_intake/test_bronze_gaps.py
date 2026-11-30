"""The daily purge counts the gaps of a loaded external backend first (LY-031): in the
purge's transaction, with its cutoff, before ``bronze_purge`` drops the days."""

import secrets
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import datetime

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import event, text
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.signals import retention

from .conftest import _server_url, _with_database

Sessions = async_sessionmaker[AsyncSession]


@pytest.fixture(scope="module")
def empty_database_url(database_url: str) -> Iterator[str]:
    """A database of this module's own, with no Bronze rows: the session's database holds
    the other tests' rows, and those of fixed demo dates (``test_backfill``) fall out of
    the retention as the calendar moves on. ``database_url`` first, for its skip."""
    server = _server_url()
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    with psycopg.connect(server, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = _with_database(server, name)
    try:
        upgrade(url)
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def empty_sessions(empty_database_url: str) -> AsyncIterator[Sessions]:
    """Sessions as ``app_rw`` on the empty database, as the conftest's ``sessions``."""
    engine = async_engine(empty_database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@dataclass
class Recorder:
    calls: list[tuple[int, datetime | None, int]] = field(default_factory=list)

    async def record_gaps(
        self, session: AsyncSession, *, retention_days: int, before: datetime | None = None
    ) -> int:
        backend_pid = int(await session.scalar(text("SELECT pg_backend_pid()")) or 0)
        self.calls.append((retention_days, before, backend_pid))
        return 0


def test_an_adapter_with_record_gaps_is_a_gap_recorder() -> None:
    assert isinstance(Recorder(), retention.GapRecorder)
    assert not isinstance(object(), retention.GapRecorder)


async def test_the_purge_asks_the_recorder_first_in_its_transaction(
    empty_sessions: Sessions,
) -> None:
    recorder = Recorder()
    settings = BronzeSettings(retention_days=14)
    report = await retention.purge_bronze(empty_sessions, settings=settings, gaps=recorder)
    assert report.purged == 0
    assert [(days, before) for days, before, _pid in recorder.calls] == [(14, None)]
