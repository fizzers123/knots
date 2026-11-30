"""Row level security in PostgreSQL (migration 0004) with the settings from ``authz.rls``.

Runs on a fresh migrated database from VIBESOAR_TEST_DATABASE_URL, else
VIBESOAR_DATABASE_URL (``.env``). Without a reachable server the tests skip, unless
VIBESOAR_REQUIRE_DB=1 (set in CI).
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import (
    apply_row_security,
    apply_system_row_security,
    authorize_reclassification,
)
from vibesoar_api.authz.rls import masked_cid_ids
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings
from vibesoar_policy import ApprovalRecord, Resource, ResourceKind


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_authz_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


TICKETS = {
    "SEC-INC-10001": Classification.INTERNAL,
    "SEC-INC-10002": Classification.CONFIDENTIAL,
    "SEC-INC-10003": Classification.CID,
}


@pytest.fixture
async def session(database_url: str) -> AsyncIterator[AsyncSession]:
    """Seeded as the table owner, then switched to ``app_rw``; rolled back afterwards."""
    engine = async_engine(database_url)
    try:
        async with AsyncSession(engine) as s, s.begin():
            await s.execute(
                text(
                    "INSERT INTO assignment_groups (id, name, capability) "
                    "VALUES ('soc-l2', 'SOC L2', 'detection')"
                )
            )
            for ticket_id, classification in TICKETS.items():
                await s.execute(
                    text(
                        "INSERT INTO tickets (id, type, title, state, priority, classification,"
                        " assignment_group_id) VALUES (:id, 'incident', 'Test', 'new', 'high',"
                        " :c, 'soc-l2')"
                    ),
                    {"id": ticket_id, "c": classification.value},
                )
                await s.execute(
                    text(
                        "INSERT INTO activity_entries (ticket_id, kind, text_md, classification)"
                        " VALUES (:id, 'system', 'note', :c)"
                    ),
                    {"id": ticket_id, "c": classification.value},
                )
            await s.execute(text("SET LOCAL ROLE app_rw"))
            yield s
            await s.rollback()
    finally:
        await engine.dispose()


async def visible(s: AsyncSession, table: str = "tickets") -> set[str]:
    column = "id" if table == "tickets" else "ticket_id"
    rows = await s.execute(text(f"SELECT {column} FROM {table}"))  # noqa: S608 - fixed tables
    return {str(row[0]) for row in rows}


def principal(
    *roles: Role,
    clearance: Classification = Classification.INTERNAL,
    grants: frozenset[str] = frozenset(),
) -> Principal:
    return Principal(
        user_id="u1",
        display_name="U",
        roles=frozenset(roles),
        max_classification=clearance,
        grants=grants,
    )


async def test_without_settings_only_internal_rows_are_visible(session: AsyncSession) -> None:
    assert await visible(session) == {"SEC-INC-10001"}
    assert await visible(session, "activity_entries") == {"SEC-INC-10001"}


@pytest.mark.parametrize(
    ("clearance", "expected"),
    [
        (Classification.INTERNAL, {"SEC-INC-10001"}),
        (Classification.CONFIDENTIAL, {"SEC-INC-10001", "SEC-INC-10002"}),
        (Classification.CID, set(TICKETS)),
    ],
)
async def test_clearance_limits_rows(
    session: AsyncSession, clearance: Classification, expected: set[str]
) -> None:
    await apply_row_security(session, principal(Role.ANALYST_L2, clearance=clearance))
    assert await visible(session) == expected
    assert await visible(session, "activity_entries") == expected


async def test_platform_admin_cannot_read_cid_ticket_without_grant(session: AsyncSession) -> None:
    await apply_row_security(session, principal(Role.PLATFORM_ADMIN, clearance=Classification.CID))
    assert await visible(session) == {"SEC-INC-10001"}


async def test_platform_admin_read_grant_shows_nothing_more(session: AsyncSession) -> None:
    granted = principal(Role.PLATFORM_ADMIN, grants=frozenset({"ticket:SEC-INC-10003"}))
    await apply_row_security(session, granted)
    assert await visible(session) == {"SEC-INC-10001"}


async def test_explicit_grant_shows_only_that_ticket(session: AsyncSession) -> None:
    granted = principal(Role.PLATFORM_ADMIN, grants=frozenset({"reveal:ticket:SEC-INC-10003"}))
    await apply_row_security(session, granted)
    assert await visible(session) == {"SEC-INC-10001", "SEC-INC-10003"}
    assert await visible(session, "activity_entries") == {"SEC-INC-10001", "SEC-INC-10003"}


async def test_uncleared_caller_cannot_write_cid_rows(session: AsyncSession) -> None:
    await apply_row_security(session, principal(Role.ANALYST_L2))
    result = await session.execute(
        text("UPDATE tickets SET title = 'changed' WHERE id = 'SEC-INC-10003' RETURNING id")
    )
    assert result.all() == []


async def test_system_writers_see_everything(session: AsyncSession) -> None:
    await apply_system_row_security(session)
    assert await visible(session) == set(TICKETS)


async def test_settings_end_with_the_transaction(database_url: str) -> None:
    engine = async_engine(database_url)
    try:
        async with AsyncSession(engine) as s:
            async with s.begin():
                await apply_row_security(
                    s, principal(Role.ANALYST_L2, clearance=Classification.CID)
                )
                inside = await s.scalar(
                    text("SELECT current_setting('vibesoar.max_classification', true)")
                )
            async with s.begin():
                after = await s.scalar(
                    text("SELECT current_setting('vibesoar.max_classification', true)")
                )
        assert inside == "cid"
        assert after in {None, ""}
    finally:
        await engine.dispose()


async def test_rls_is_enabled_by_migration(session: AsyncSession) -> None:
    rows = await session.execute(
        text(
            "SELECT relname FROM pg_class WHERE relrowsecurity "
            "AND relname IN ('tickets', 'activity_entries')"
        )
    )
    assert {str(r[0]) for r in rows} == {"tickets", "activity_entries"}


def _ticket(classification: Classification) -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-10003",
        classification=classification,
        assignment_group_id="soc-l2",
        data_owner_id="rhuber",
    )


WORKER = Principal(
    user_id="rkeller",
    display_name="R",
    roles=frozenset({Role.ANALYST_L2}),
    group_ids=frozenset({"soc-l2"}),
    max_classification=Classification.CID,
)


async def _flag(s: AsyncSession) -> str | None:
    value = await s.scalar(text("SELECT current_setting('vibesoar.reclassify_approved', true)"))
    return None if value is None else str(value)


async def test_approved_downgrade_sets_the_database_flag(session: AsyncSession) -> None:
    owner_ok = (ApprovalRecord(step=1, approver_id="rhuber", approved=True),)
    await authorize_reclassification(
        session, WORKER, _ticket(Classification.CID), Classification.INTERNAL, owner_ok
    )
    assert await _flag(session) == "on"


async def test_unapproved_downgrade_raises_and_leaves_the_flag_unset(
    session: AsyncSession,
) -> None:
    with pytest.raises(ApiError) as caught:
        await authorize_reclassification(
            session, WORKER, _ticket(Classification.CID), Classification.INTERNAL, ()
        )
    assert caught.value.status == 403
    assert await _flag(session) in {None, ""}


async def test_upgrade_does_not_set_the_flag(session: AsyncSession) -> None:
    await authorize_reclassification(
        session, WORKER, _ticket(Classification.INTERNAL), Classification.CID, ()
    )
    assert await _flag(session) in {None, ""}


def member(
    *roles: Role, groups: frozenset[str] = frozenset({"soc-l2"}), user: str = "u1"
) -> Principal:
    return Principal(
        user_id=user,
        display_name="U",
        roles=frozenset(roles),
        group_ids=groups,
        max_classification=Classification.CONFIDENTIAL,
    )


WORKS_THE_TICKETS_GROUP = member(Role.ANALYST_L2)
INTERNAL_AUDIT = member(Role.AUDITOR, groups=frozenset({"internal-audit"}))


@pytest.mark.parametrize("who", [WORKS_THE_TICKETS_GROUP, INTERNAL_AUDIT])
async def test_cid_ticket_rows_for_its_group_and_auditors(
    session: AsyncSession, who: Principal
) -> None:
    """Cid ticket rows are read masked (bug 5): the person's scope replaces the lookup's
    cid ceiling, and the system scope stays off."""
    await apply_row_security(session, who)
    assert await visible(session) == set(TICKETS)
    assert await visible(session, "activity_entries") == set(TICKETS)
    assert await session.scalar(
        text("SELECT current_setting('vibesoar.max_classification', true)")
    ) == ("confidential")
    assert await session.scalar(text("SELECT current_setting('vibesoar.system_scope', true)")) == ""
    assert await masked_cid_ids(session, who) == ["SEC-INC-10003"]


async def test_cid_ticket_rows_for_its_creator(session: AsyncSession) -> None:
    await apply_system_row_security(session)
    await session.execute(
        text("INSERT INTO users (id, display_name) VALUES ('avogel', 'A. Vogel')")
    )
    await session.execute(
        text("UPDATE tickets SET created_by = 'avogel' WHERE id = 'SEC-INC-10003'")
    )
    creator = member(Role.ANALYST_L1, groups=frozenset({"soc-l1"}), user="avogel")
    await apply_row_security(session, creator)
    assert "SEC-INC-10003" in await visible(session)
    outsider = member(Role.ANALYST_L1, groups=frozenset({"soc-l1"}), user="someone")
    await apply_row_security(session, outsider)
    assert "SEC-INC-10003" not in await visible(session)


async def test_platform_admin_in_the_group_still_sees_no_cid_row(session: AsyncSession) -> None:
    admin = member(Role.PLATFORM_ADMIN)
    await apply_row_security(session, admin)
    assert await visible(session) == {"SEC-INC-10001"}
    assert await masked_cid_ids(session, admin) == []
