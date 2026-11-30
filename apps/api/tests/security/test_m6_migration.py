"""Migration 0010 (VS-011 review M6, VS-040 review L1) does what it claims.

It runs on its own throwaway database migrated to head. Rows are inserted by the bootstrap
superuser (which bypasses RLS); every check then switches to a non-superuser role.
"""

import asyncio
from collections.abc import Iterator

import psycopg
import pytest
from psycopg import errors, sql
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from vibesoar_api.authz import apply_row_security, apply_system_row_security
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.security import Violation
from vibesoar_db.dbrole import database_probe
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.models import OutboxEvent, Ticket
from vibesoar_db.rls import system_sessions
from vibesoar_db.seed import run_scenario

from .conftest import Conn, LoginRoles, libpq

INTERNAL = "SEC-INC-50001"
CID_TICKET = "SEC-INC-50002"
FORCED = (
    "tickets",
    "activity_entries",
    "activity_entry_versions",
    "action_runs",
    "access_sessions",
    "outbox",
)


@pytest.fixture(scope="module")
def migrated(database_url: str) -> str:
    with psycopg.connect(libpq(database_url), autocommit=True) as conn:
        conn.execute(
            """
            INSERT INTO users (id, display_name) VALUES ('rkeller', 'R. Keller'),
                                                        ('skaufmann', 'S. Kaufmann');
            INSERT INTO assignment_groups (id, name, capability)
                VALUES ('soc-l2', 'SOC L2', 'detection');
            INSERT INTO tickets (id, type, title, state, priority, classification,
                                 assignment_group_id)
                VALUES ('SEC-INC-50001', 'incident', 'Internal', 'new', 'low', 'internal',
                        'soc-l2'),
                       ('SEC-INC-50002', 'incident', 'Client data', 'new', 'high', 'cid',
                        'soc-l2');
            INSERT INTO entities (id, kind, display_name)
                VALUES ('device:laptop-zh-0412', 'device', 'LAPTOP-ZH-0412');
            INSERT INTO action_runs (action_id, ticket_id, status, requested_by,
                                     idempotency_key)
                VALUES ('defender.isolate', 'SEC-INC-50001', 'pending', 'rkeller', 'k1'),
                       ('defender.isolate', 'SEC-INC-50002', 'pending', 'rkeller', 'k2');
            INSERT INTO access_sessions (ticket_id, target_entity_id, requested_by, role,
                                         pam_provider, account, method, status)
                VALUES ('SEC-INC-50001', 'device:laptop-zh-0412', 'rkeller', 'edr', 'pim',
                        'rkeller', 'edr_live_response', 'active'),
                       ('SEC-INC-50002', 'device:laptop-zh-0412', 'rkeller', 'edr', 'pim',
                        'rkeller', 'edr_live_response', 'active');
            INSERT INTO outbox (event_type, aggregate_type, aggregate_id, payload)
                VALUES ('ticket.created', 'ticket', 'SEC-INC-50001', '{}'),
                       ('ticket.created', 'ticket', 'SEC-INC-50002', '{}'),
                       ('action_run.queued', 'action_run', 'x',
                        '{"ticketId": "SEC-INC-50002"}'),
                       ('auth.login_succeeded', 'user', 'rkeller', '{}');
            """
        )
    return database_url


@pytest.fixture
def conn(migrated: str) -> Iterator[Conn]:
    with psycopg.connect(libpq(migrated)) as connection:
        yield connection
        connection.rollback()


def as_role(
    conn: Conn,
    role: str,
    clearance: str | None = None,
    grants: str = "",
    *,
    system: bool = False,
) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
    if clearance is not None:
        conn.execute("SELECT set_config('vibesoar.max_classification', %s, true)", (clearance,))
    conn.execute("SELECT set_config('vibesoar.ticket_grants', %s, true)", (grants,))
    if system:
        conn.execute("SELECT set_config('vibesoar.system_scope', 'on', true)")


def tickets_of(conn: Conn, table: str) -> set[object]:
    query = sql.SQL("SELECT ticket_id FROM {}").format(sql.Identifier(table))
    return {row[0] for row in conn.execute(query)}


def test_every_relation_is_owned_by_the_owner_role(migrated: str) -> None:
    with psycopg.connect(libpq(migrated), autocommit=True) as conn:
        owners = conn.execute(
            "SELECT DISTINCT pg_get_userbyid(c.relowner) FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm')"
        ).fetchall()
    assert owners == [("vibesoar_owner",)]


def test_no_function_or_standalone_sequence_is_left_with_the_bootstrap_user(
    conn: Conn,
) -> None:
    leftovers = conn.execute(
        """
        SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public' AND pg_get_userbyid(p.proowner) <> 'vibesoar_owner'
          AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e')
        UNION ALL
        SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind = 'S'
          AND pg_get_userbyid(c.relowner) <> 'vibesoar_owner'
        """
    ).fetchall()
    assert leftovers == []


def test_rls_is_enabled_and_forced(conn: Conn) -> None:
    rows = conn.execute(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = ANY(%s)",
        (list(FORCED),),
    ).fetchall()
    assert sorted(rows) == sorted((name, True, True) for name in FORCED)


def test_the_owner_role_is_filtered_too(conn: Conn) -> None:
    as_role(conn, "vibesoar_owner")
    assert {r[0] for r in conn.execute("SELECT id FROM tickets")} == {INTERNAL}


@pytest.mark.parametrize("table", ["action_runs", "access_sessions", "outbox"])
@pytest.mark.parametrize("role", ["vibesoar_owner", "readonly"])
def test_ticket_scoped_policies_apply_to_app_rw_only(conn: Conn, table: str, role: str) -> None:
    """No policy names the owner or readonly, so FORCE leaves them nothing (review L1)."""
    as_role(conn, role, clearance="cid", system=True)
    query = sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table))
    assert conn.execute(query).fetchone() == (0,)


def test_the_owner_sees_everything_only_with_an_explicit_clearance(conn: Conn) -> None:
    as_role(conn, "vibesoar_owner", clearance="cid")
    assert {r[0] for r in conn.execute("SELECT id FROM tickets")} == {INTERNAL, CID_TICKET}


@pytest.mark.parametrize("table", ["action_runs", "access_sessions"])
def test_ticket_scoped_tables_follow_ticket_visibility(conn: Conn, table: str) -> None:
    as_role(conn, "app_rw", clearance="internal")
    assert tickets_of(conn, table) == {INTERNAL}


@pytest.mark.parametrize("table", ["action_runs", "access_sessions"])
def test_a_grant_or_clearance_reveals_the_rows(conn: Conn, table: str) -> None:
    conn.execute("SAVEPOINT s")
    as_role(conn, "app_rw", clearance="internal", grants=CID_TICKET)
    assert tickets_of(conn, table) == {INTERNAL, CID_TICKET}
    conn.execute("ROLLBACK TO SAVEPOINT s")
    as_role(conn, "app_rw", clearance="cid")
    assert tickets_of(conn, table) == {INTERNAL, CID_TICKET}


def test_an_action_run_cannot_be_created_for_an_invisible_ticket(conn: Conn) -> None:
    as_role(conn, "app_rw", clearance="internal")
    with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):
        conn.execute(
            "INSERT INTO action_runs (action_id, ticket_id, status, requested_by, "
            "idempotency_key) VALUES ('x', %s, 'pending', 'rkeller', 'k3')",
            (CID_TICKET,),
        )


def test_an_invisible_action_run_cannot_be_changed(conn: Conn) -> None:
    as_role(conn, "app_rw", clearance="internal")
    changed = conn.execute(
        "UPDATE action_runs SET status = 'failed' WHERE ticket_id = %s", (CID_TICKET,)
    )
    assert changed.rowcount == 0


def test_outbox_reads_follow_ticket_visibility(conn: Conn) -> None:
    as_role(conn, "app_rw", clearance="internal")
    rows = conn.execute("SELECT event_type, aggregate_id FROM outbox ORDER BY id").fetchall()
    assert rows == [("ticket.created", INTERNAL)]


def test_events_without_a_ticket_need_system_scope_not_clearance(conn: Conn) -> None:
    """A cid-cleared person still does not read auth or entity events (review L1): only
    both ``ticket.created`` events and the ``action_run.queued`` of the cid ticket."""
    conn.execute("SAVEPOINT s")
    as_role(conn, "app_rw", clearance="cid")
    types = {r[0] for r in conn.execute("SELECT event_type FROM outbox")}
    assert "auth.login_succeeded" not in types
    assert len(types) == 2
    conn.execute("ROLLBACK TO SAVEPOINT s")
    as_role(conn, "app_rw", clearance="cid", system=True)
    assert conn.execute("SELECT count(*) FROM outbox").fetchone() == (4,)


def test_outbox_append_works_for_users(conn: Conn) -> None:
    as_role(conn, "app_rw", clearance="internal")
    row = conn.execute(
        "INSERT INTO outbox (event_type, aggregate_type, aggregate_id) "
        "VALUES ('x.y', 'ticket', %s) RETURNING id",
        (INTERNAL,),
    ).fetchone()
    assert row is not None
    conn.execute(
        "INSERT INTO outbox (event_type, aggregate_type, aggregate_id) "
        "VALUES ('auth.logout', 'user', 'rkeller')"
    )


def test_returning_a_non_ticket_event_needs_system_scope(conn: Conn) -> None:
    """Why kernel ``emit`` must insert non-ticket events without RETURNING (prerequisite)."""
    conn.execute("SAVEPOINT s")
    as_role(conn, "app_rw", clearance="internal")
    with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):
        conn.execute(
            "INSERT INTO outbox (event_type, aggregate_type, aggregate_id) "
            "VALUES ('auth.logout', 'user', 'rkeller') RETURNING id"
        )
    conn.execute("ROLLBACK TO SAVEPOINT s")
    as_role(conn, "app_rw", clearance="internal", system=True)
    assert conn.execute(
        "INSERT INTO outbox (event_type, aggregate_type, aggregate_id) "
        "VALUES ('auth.logout', 'user', 'rkeller') RETURNING id"
    ).fetchone()


def test_the_activity_consumer_marks_events_in_system_scope(conn: Conn) -> None:
    as_role(conn, "app_rw", clearance="cid", system=True)
    marked = conn.execute("UPDATE outbox SET activity_processed_at = now()")
    assert marked.rowcount == 4


def test_users_cannot_mark_events_they_cannot_see(conn: Conn) -> None:
    as_role(conn, "app_rw", clearance="internal")
    marked = conn.execute("UPDATE outbox SET activity_processed_at = now()")
    assert marked.rowcount == 1


def test_the_api_still_cannot_delete_or_reorder_outbox_events(conn: Conn) -> None:
    as_role(conn, "app_rw", clearance="cid")
    with pytest.raises(errors.InsufficientPrivilege):
        conn.execute("DELETE FROM outbox")


def test_the_audit_writer_sees_every_event(conn: Conn) -> None:
    as_role(conn, "audit_append")
    assert conn.execute("SELECT count(*) FROM outbox").fetchone() == (4,)
    marked = conn.execute("UPDATE outbox SET audit_processed_at = now()")
    assert marked.rowcount == 4


def test_the_append_only_audit_trigger_still_binds_the_owner(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO audit_log (seq, action, resource, outcome, prev_hash, hash) "
        "VALUES (1, 'x', 'y', 'success', %s, %s)",
        ("0" * 64, "a" * 64),
    )
    as_role(conn, "vibesoar_owner")
    with pytest.raises(errors.InsufficientPrivilege, match="append-only"):
        conn.execute("DELETE FROM audit_log")


@pytest.mark.usefixtures("migrated")
async def test_the_api_login_role_passes_the_startup_check(login_roles: LoginRoles) -> None:
    """The dev/compose API role: LOGIN, member of app_rw, nothing else."""
    url = login_roles.create(
        "NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB INHERIT", member_of=("app_rw",)
    )
    assert (await database_probe(url)()).status == "ok"


@pytest.mark.usefixtures("migrated")
async def test_a_migration_login_role_fails_the_startup_check(login_roles: LoginRoles) -> None:
    url = login_roles.create(member_of=("app_rw", "vibesoar_owner"))
    posture = await database_probe(url)()
    assert {Violation.TABLE_OWNER, Violation.SCHEMA_CREATE} <= posture.violations


TOPOLOGY_COUNTS_POLICY = "action_runs_topology_counts"
"""GP-011, migration 0018: the one exception, like ``signals_stats`` on signals (0011). The
NOLOGIN owner reads action runs only inside ``topology_counts()``, which returns counts."""


def test_the_policies_name_app_rw_or_audit_append_only(conn: Conn) -> None:
    """Exactly one policy names anyone else."""
    rows = conn.execute(
        "SELECT policyname, unnest(roles)::text FROM pg_policies "
        "WHERE tablename IN ('action_runs', 'access_sessions', 'outbox')"
    ).fetchall()
    roles = {str(role) for name, role in rows if name != TOPOLOGY_COUNTS_POLICY}
    assert sorted(roles) == ["app_rw", "audit_append"]
    others = {str(name) for name, role in rows if role not in ("app_rw", "audit_append")}
    assert others == {TOPOLOGY_COUNTS_POLICY}


def test_the_one_owner_policy_is_exactly_the_topology_counts_one(conn: Conn) -> None:
    """GP-011 (0018): ``action_runs_topology_counts`` is SELECT only, permissive, for the
    NOLOGIN owner alone, and holds only while ``vibesoar.topology_counts`` is on."""
    row = conn.execute(
        "SELECT tablename, cmd, roles::text[], permissive, qual FROM pg_policies "
        "WHERE policyname = %s",
        (TOPOLOGY_COUNTS_POLICY,),
    ).fetchone()
    assert row is not None
    table, cmd, roles, permissive, qual = row
    assert (table, cmd, roles, permissive) == (
        "action_runs",
        "SELECT",
        ["vibesoar_owner"],
        "PERMISSIVE",
    )
    normalised = " ".join(str(qual).replace("(", " ").replace(")", " ").split())
    assert normalised == (
        "COALESCE current_setting 'vibesoar.topology_counts'::text, true , ''::text = 'on'::text"
    )
    login = conn.execute(
        "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'vibesoar_owner'"
    ).fetchone()
    assert login == (False,)


def test_topology_counts_is_a_closed_definer_that_clears_its_setting(conn: Conn) -> None:
    """The only way to that policy: SECURITY DEFINER with a fixed search_path, not
    executable by PUBLIC, and its setting is transaction-local and cleared on return. Set
    by hand, the setting opens nothing for app_rw."""
    row = conn.execute(
        "SELECT prosecdef, proconfig, pg_get_userbyid(proowner), prosrc, "
        "has_function_privilege('public', p.oid, 'EXECUTE') FROM pg_proc p "
        "WHERE proname = 'topology_counts'"
    ).fetchone()
    assert row is not None
    secdef, config, owner, source, public = row
    assert (secdef, config, owner, public) == (
        True,
        ["search_path=public, pg_temp"],
        "vibesoar_owner",
        False,
    )
    assert "set_config('vibesoar.topology_counts', 'on', true)" in str(source)
    assert "set_config('vibesoar.topology_counts', '', true)" in str(source)
    as_role(conn, "app_rw", "internal")
    conn.execute("SELECT count(*) FROM topology_counts(now() - interval '1 day')").fetchone()
    flag = conn.execute("SELECT current_setting('vibesoar.topology_counts', true)").fetchone()
    assert flag == ("",)
    conn.execute("SELECT set_config('vibesoar.topology_counts', 'on', true)")
    visible = conn.execute(
        "SELECT count(*) FROM action_runs WHERE ticket_id = %s", (CID_TICKET,)
    ).fetchone()
    assert visible == (0,)


def test_the_migration_login_is_a_member_of_the_owner_role(conn: Conn) -> None:
    row = conn.execute("SELECT pg_has_role(current_user, 'vibesoar_owner', 'MEMBER')").fetchone()
    assert row == (True,)


def test_new_objects_get_the_default_grants(conn: Conn) -> None:
    """A table created by a later migration (as the owner) is usable by app_rw at once."""
    conn.execute("SET LOCAL ROLE vibesoar_owner")
    conn.execute("CREATE TABLE m6_probe (id bigserial PRIMARY KEY, note text)")
    conn.execute("RESET ROLE")
    as_role(conn, "app_rw")
    conn.execute("INSERT INTO m6_probe (note) VALUES ('x')")
    assert conn.execute("SELECT count(*) FROM m6_probe").fetchone() == (1,)


@pytest.fixture
def session(migrated: str) -> Iterator[Session]:
    engine = sync_engine(migrated)
    try:
        with Session(engine) as db:
            db.begin()
            yield db
            db.rollback()
    finally:
        engine.dispose()


def _as_person(db: Session, clearance: str = "internal") -> None:
    db.execute(text("SET LOCAL ROLE app_rw"))
    db.execute(text("SELECT set_config('vibesoar.max_classification', :c, true)"), {"c": clearance})


@pytest.mark.parametrize(
    ("aggregate_type", "aggregate_id"),
    [("user", "rkeller"), ("entity", "device:laptop-zh-0412")],
)
def test_a_person_appends_events_it_cannot_read_back(
    session: Session, aggregate_type: str, aggregate_id: str
) -> None:
    """``OutboxEvent`` inserts use no RETURNING, so kernel ``emit`` and the auth event sink
    work without system scope (prerequisite of 0010)."""
    _as_person(session)
    event = OutboxEvent(
        event_type="x.appended",
        aggregate_type=aggregate_type,
        aggregate_id=aggregate_id,
        actor_id="rkeller",
        payload={},
    )
    session.add(event)
    session.flush()
    assert event.id > 0
    visible = session.scalar(
        select(func.count()).select_from(OutboxEvent).where(OutboxEvent.id == event.id)
    )
    assert visible == 0


def test_a_person_never_appends_an_event_for_a_ticket_it_cannot_see(session: Session) -> None:
    """Migration 0040 (FT-080, finding F-OUTBOX-APPEND): until then this case was allowed
    (``WITH CHECK (true)``); now the database refuses it."""
    _as_person(session)
    session.add(
        OutboxEvent(
            event_type="x.appended",
            aggregate_type="ticket",
            aggregate_id=CID_TICKET,
            actor_id="rkeller",
            payload={},
        )
    )
    with pytest.raises(DBAPIError, match="row-level security"):
        session.flush()


def test_kernel_emit_appends_a_ticket_less_event(migrated: str) -> None:
    async def run() -> None:
        engine = async_engine(migrated)
        try:
            async with AsyncSession(engine) as db, db.begin():
                await db.execute(text("SET LOCAL ROLE app_rw"))
                emit(
                    db,
                    event_type="auth.logout",
                    aggregate_type="user",
                    aggregate_id="rkeller",
                    actor_id="rkeller",
                )
                await db.flush()
                await db.rollback()
        finally:
            await engine.dispose()

    asyncio.run(run())


def test_system_sessions_scope_every_transaction(migrated: str) -> None:
    """``SET LOCAL`` ends with each transaction; the next is scoped again."""

    async def count_twice() -> list[int | None]:
        engine = async_engine(migrated)
        counts: list[int | None] = []
        try:
            sessions = system_sessions(engine)
            for _ in range(2):
                async with sessions() as db, db.begin():
                    await db.execute(text("SET LOCAL ROLE app_rw"))
                    counts.append(await db.scalar(select(func.count()).select_from(OutboxEvent)))
        finally:
            await engine.dispose()
        return counts

    assert asyncio.run(count_twice()) == [4, 4]


async def test_person_scope_switches_system_scope_off(migrated: str) -> None:
    engine = async_engine(migrated)
    try:
        async with AsyncSession(engine) as db, db.begin():
            await db.execute(text("SET LOCAL ROLE app_rw"))
            await apply_system_row_security(db)
            assert await db.scalar(select(func.count()).select_from(OutboxEvent)) == 4
            principal = Principal(user_id="rkeller", display_name="R. Keller", roles=frozenset())
            await apply_row_security(db, principal)
            types = set(await db.scalars(select(OutboxEvent.event_type)))
            assert "auth.login_succeeded" not in types
    finally:
        await engine.dispose()


def test_the_seed_writes_as_app_rw_in_system_scope(session: Session) -> None:
    """The session's own role is restored after the seed."""
    run_scenario("smoke", session)
    role = session.execute(text("SELECT current_user")).fetchone()
    assert role is not None
    assert role[0] != "app_rw"
    session.execute(text("SET LOCAL ROLE vibesoar_owner"))
    session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    assert (
        session.scalar(select(func.count()).select_from(Ticket).where(Ticket.id == "SEC-INC-0001"))
        == 1
    )
