"""The real World and Store of the live reset: the mock world's admin API and PostgreSQL.

The store connects as the database owner (local databases only, like the seed): only the
owner may call ``ticket_numbers_start_at``. Every read runs in system scope. The one
write besides the sequence is a queued enrichment job for a seeded work item (the worker
runs it; this process never fills a section itself).

**Local demo databases only (LR-9).** :func:`local_target` reads the URL as libpq will
(``psycopg.conninfo.conninfo_to_dict`` on the URL without the SQLAlchemy driver), refuses
the ``host``, ``hostaddr`` and ``service`` query parameters and the ``PGHOSTADDR`` and
``PGSERVICE`` variables (each would move the connection elsewhere), and accepts only
loopback hosts. :func:`require_demo_database` then asks the database itself for the demo
marker, a ``COMMENT ON DATABASE`` of ``DEMO_MARKER`` that ``scripts/demo_reset.sh`` sets
when it creates the database. The store checks both before its first statement;
``scripts/demo_flows.py`` and the reset use the same functions.
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Final

import psycopg
from psycopg.conninfo import conninfo_to_dict
from pydantic import TypeAdapter
from sqlalchemy import BigInteger, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError, DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorError, SecretsProvider
from vibesoar_connectors_mock.remote import WorldAdmin
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ActivityKind, ContextSectionKind
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.models import START_TICKET_NUMBERS_AT
from vibesoar_db.rls import apply_system_scope
from vibesoar_demo_stories.live.driver import (
    LiveError,
    SectionFacts,
    SignalFacts,
    TicketFacts,
    WorldSignals,
)
from vibesoar_demo_stories.plant import PART_SUFFIX

LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DEMO_MARKER: Final = "knots-demo"
"""``COMMENT ON DATABASE <db> IS 'knots-demo'``: set by the demo reset on the database it
creates; nothing is dropped, seeded or planted into a database without it."""
REFUSED_PARAMETERS: Final = frozenset({"host", "hostaddr", "service"})
REFUSED_ENVIRONMENT: Final = ("PGHOSTADDR", "PGSERVICE")
MARKER_QUERY: Final = (
    "SELECT pg_catalog.shobj_description(d.oid, 'pg_database') "
    "FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database()"
)


class NotLocalError(ValueError):
    """The URL would reach a database that is not on this machine, or is not a demo one.
    The message names hosts and parameter names, never a password."""


@dataclass(frozen=True)
class LocalTarget:
    host: str
    port: str
    user: str
    database: str
    conninfo: str
    """The libpq URL (no SQLAlchemy driver), with the password: never print it."""


def local_target(url: str, environ: Mapping[str, str] | None = None) -> LocalTarget:
    """The effective connection parameters of ``url``, refused unless all of them are on
    this machine (loopback over TCP)."""
    env = os.environ if environ is None else environ
    try:
        parsed = make_url(url)
    except ArgumentError:
        msg = "the database URL is not a URL"
        raise NotLocalError(msg) from None
    if parsed.get_backend_name() != "postgresql":
        msg = "only PostgreSQL URLs are accepted"
        raise NotLocalError(msg)
    named = sorted(REFUSED_PARAMETERS & {key.lower() for key in parsed.query})
    if named:
        msg = f"refusing the URL parameter {named[0]!r}: it overrides the host"
        raise NotLocalError(msg)
    for variable in REFUSED_ENVIRONMENT:
        if env.get(variable):
            msg = f"refusing {variable} in the environment: it overrides the host"
            raise NotLocalError(msg)
    conninfo = parsed.set(drivername="postgresql").render_as_string(hide_password=False)
    try:
        params = conninfo_to_dict(conninfo)
    except psycopg.ProgrammingError:
        msg = "the database URL is not valid for libpq"
        raise NotLocalError(msg) from None
    leftover = sorted((REFUSED_PARAMETERS - {"host"}) & set(params))
    if leftover:
        msg = f"refusing the connection parameter {leftover[0]!r}"
        raise NotLocalError(msg)
    hosts = str(params.get("host", "")).split(",")
    for host in hosts:
        if host not in LOCAL_HOSTS:
            shown = host if host and len(host) <= 100 else "(none)"
            msg = f"refusing a database on {shown!r}; only local databases are accepted"
            raise NotLocalError(msg)
    database = str(params.get("dbname", ""))
    user = str(params.get("user", ""))
    if not database or not user:
        msg = "the database URL needs a user and a database name"
        raise NotLocalError(msg)
    return LocalTarget(
        host=hosts[0],
        port=str(params.get("port", "5432")),
        user=user,
        database=database,
        conninfo=conninfo,
    )


def _unmarked(database: str) -> NotLocalError:
    return NotLocalError(
        f"database {database!r} carries no demo marker; only a database created by "
        f"scripts/demo_reset.sh is changed (COMMENT ON DATABASE ... IS '{DEMO_MARKER}')"
    )


def require_demo_database(url: str) -> LocalTarget:
    """``local_target`` plus the demo marker, read from the database libpq reaches."""
    target = local_target(url)
    try:
        with psycopg.connect(target.conninfo, connect_timeout=5) as connection:
            row = connection.execute(MARKER_QUERY).fetchone()
    except psycopg.Error as error:
        msg = f"cannot check database {target.database!r} ({type(error).__name__})"
        raise NotLocalError(msg) from None
    if row is None or row[0] != DEMO_MARKER:
        raise _unmarked(target.database)
    return target


def require_local(url: str) -> str:
    """The reset only touches databases on this machine (the marker is checked on first
    use, :meth:`SqlStore.ensure_demo`)."""
    try:
        local_target(url)
    except NotLocalError as error:
        raise LiveError(f"{error}; the live reset is for local databases only") from None
    return url


class HttpWorld:
    """``WorldAdmin`` over ``/_world/*`` (token ``mock-world/admin-token``)."""

    def __init__(self, url: str, secrets: SecretsProvider) -> None:
        self.admin = WorldAdmin(url, secrets)

    async def aclose(self) -> None:
        await self.admin.aclose()

    async def check_planters(self, story_ids: list[str]) -> None:
        """The mock world must have the stories' planters (the image has the entry point)."""
        try:
            known = set(await self.admin.planters())
        except ConnectorError as error:
            msg = f"the mock world's admin API is not reachable ({type(error).__name__})"
            raise LiveError(msg) from None
        wanted = {s + suffix for s in story_ids for suffix in PART_SUFFIX.values()}
        missing = sorted(wanted - known)
        if missing:
            msg = (
                f"the mock world has no planter {missing[0]} ({len(missing)} missing): "
                "rebuild and restart it (make docker-build) so it loads vibesoar_demo_stories"
            )
            raise LiveError(msg)

    async def reset(self, signals: WorldSignals) -> None:
        try:
            await self.admin.reset(baseline="inventory", signals=signals)
        except ConnectorError as error:
            msg = f"the mock world refused the reset ({type(error).__name__})"
            raise LiveError(msg) from None

    async def plant(self, planter: str, start: datetime) -> None:
        try:
            await self.admin.plant(planter, start)
        except ConnectorError as error:
            msg = f"{planter}: the mock world refused the plant ({type(error).__name__})"
            raise LiveError(msg) from None


class SqlStore:
    def __init__(self, url: str) -> None:
        self._database = local_target(require_local(url)).database
        self.engine: AsyncEngine = async_engine(url)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        self._queue_open = False
        self._demo_checked = False

    async def ensure_demo(self) -> None:
        """The demo marker, once, on the database this engine reaches (LR-9)."""
        if self._demo_checked:
            return
        async with self.engine.connect() as connection:
            marker = await connection.scalar(text(MARKER_QUERY))
        if marker != DEMO_MARKER:
            raise LiveError(str(_unmarked(self._database)))
        self._demo_checked = True

    async def aclose(self) -> None:
        if self._queue_open:
            from vibesoar_worker.app import app

            await app.close_async()
        await self.engine.dispose()

    async def _scoped(self) -> AsyncSession:
        await self.ensure_demo()
        session = self.sessions()
        await session.begin()
        await apply_system_scope(session)
        return session

    async def start_numbers_at(self, number: int) -> None:
        await self.ensure_demo()
        async with self.sessions() as session, session.begin():
            try:
                await session.execute(START_TICKET_NUMBERS_AT, {"next": number})
            except DBAPIError:
                msg = f"the database refused to start numbers at {number}"
                raise LiveError(msg) from None

    async def ticket(self, ticket_id: str) -> TicketFacts | None:
        session = await self._scoped()
        try:
            row = await session.scalar(select(db.Ticket).where(db.Ticket.id == ticket_id))
            if row is None:
                return None
            return TicketFacts(
                id=row.id,
                type=row.type.value,
                title=row.title,
                priority=row.priority.value,
                team=row.assignment_group_id,
                classification=row.classification.value,
                source=row.source,
                state=row.state,
                requester=row.requester_id,
            )
        finally:
            await session.close()

    async def sections(self, ticket_id: str) -> dict[ContextSectionKind, SectionFacts]:
        session = await self._scoped()
        try:
            rows = await session.scalars(
                select(db.ContextSection).where(db.ContextSection.ticket_id == ticket_id)
            )
            found: dict[ContextSectionKind, SectionFacts] = {}
            for row in rows:
                data = TypeAdapter(dict[str, JsonValue]).validate_python(row.data)
                found[ContextSectionKind(row.kind)] = SectionFacts(row.status.value, data)
            return found
        finally:
            await session.close()

    async def story_signals(self, story_id: str) -> list[SignalFacts]:
        session = await self._scoped()
        try:
            rows = await session.execute(
                select(db.Signal.external_id, db.Signal.disposition, db.Signal.ticket_id).where(
                    db.Signal.external_id.contains(f"story-{story_id}-")
                )
            )
            return [
                SignalFacts(str(external), str(getattr(disposition, "value", disposition)), owner)
                for external, disposition, owner in rows
            ]
        finally:
            await session.close()

    async def highest_number(self) -> int:
        session = await self._scoped()
        try:
            number = func.split_part(db.Ticket.id, "-", 3).cast(BigInteger)
            highest = await session.scalar(select(func.max(number)))
            return int(highest or 0)
        finally:
            await session.close()

    async def find_created(self, above: int, ticket_type: str, requester: str | None) -> str | None:
        """The requester's own new item first; else the first new one of the type (a SOC lead
        opens an exception for an employee, so the lead is the requester)."""
        session = await self._scoped()
        try:
            number = func.split_part(db.Ticket.id, "-", 3).cast(BigInteger)
            query = select(db.Ticket.id).where(number > above, db.Ticket.type == ticket_type)
            order = [number] if requester is None else [db.Ticket.requester_id != requester, number]
            found = await session.scalar(query.order_by(*order).limit(1))
            return str(found) if found is not None else None
        finally:
            await session.close()

    async def system_refs(self, ticket_id: str) -> set[str]:
        session = await self._scoped()
        try:
            rows = await session.scalars(
                select(db.ActivityEntry.entity_ref)
                .where(
                    db.ActivityEntry.ticket_id == ticket_id,
                    db.ActivityEntry.kind == ActivityKind.SYSTEM,
                    db.ActivityEntry.entity_ref.is_not(None),
                )
                .distinct()
            )
            return {str(ref) for ref in rows}
        finally:
            await session.close()

    async def request_enrichment(self, ticket_id: str, entity_ids: list[str]) -> None:
        """Queue ``vibesoar.enrichment.enrich_ticket`` for the worker (Procrastinate). The
        worker's queue is imported on demand."""
        from vibesoar_worker.app import app
        from vibesoar_worker.enrichment.tasks import defer_enrichment

        await self.ensure_demo()
        if not self._queue_open:
            await app.open_async()
            self._queue_open = True
        await defer_enrichment(ticket_id, entity_ids=entity_ids)
