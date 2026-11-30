"""Migration 0040 (FT-080): the outbox refuses forged events.

Rows are inserted by the test server's login (past row level security); every check then
switches to ``app_rw``. Each append runs in a savepoint, so a refusal leaves the test's
transaction usable; everything is rolled back afterwards, including the test roles (``CREATE
ROLE`` is transactional, so the shared cluster never sees them).
"""

import importlib.util
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType

import psycopg
import pytest
from psycopg import errors, sql

from vibesoar_db.outbox import (
    ACTOR_SETTING,
    SYSTEM_EVENT_PREFIXES,
    SYSTEM_EVENT_TYPES,
    is_system_kind,
    register_system_login,
)

type Conn = psycopg.Connection[tuple[object, ...]]

INTERNAL = "SEC-INC-60001"
CID = "SEC-INC-60002"
VERSIONS = Path(__file__).resolve().parents[1] / "src/vibesoar_db/migrations/versions"
MIGRATION = VERSIONS / "0040_outbox_append_check.py"
CTI_READS = "cti_reads"
"""The table of the migration that last replaced ``outbox_system_kind`` (AN-050, 0060):
found by its table, so a renumbering at a merge keeps the test."""
SYSTEM_KINDS = (*SYSTEM_EVENT_TYPES, "playbook.started", "playbook.approval_gate")
ORDINARY_KINDS = (
    "ticket.created",
    "ticket.transitioned",
    "action_run.requested",
    "action_run.approved",
    "bronze.integrity_failed",
    "signal.raw_viewed",
    "auth.login_succeeded",
    "playbooks.x",
    "xplaybook.started",
)


@pytest.fixture
def tickets(conn: Conn) -> Conn:
    conn.execute(
        """
        INSERT INTO users (id, display_name) VALUES ('rkeller', 'R. Keller'),
                                                    ('avogel', 'A. Vogel');
        INSERT INTO assignment_groups (id, name, capability)
            VALUES ('soc-l2-ft080', 'SOC L2', 'detection');
        INSERT INTO tickets (id, type, title, state, priority, classification,
                             assignment_group_id)
            VALUES ('SEC-INC-60001', 'incident', 'Internal', 'new', 'low', 'internal',
                    'soc-l2-ft080'),
                   ('SEC-INC-60002', 'incident', 'Client data', 'new', 'high', 'cid',
                    'soc-l2-ft080');
        """
    )
    return conn


def scope(
    conn: Conn,
    *,
    clearance: str = "internal",
    actor: str | None = None,
    grants: str = "",
    system: bool = False,
) -> None:
    """``app_rw`` with a person's scope (or system scope), as the API and worker set it."""
    conn.execute("SET LOCAL ROLE app_rw")
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', %s, true), "
        "set_config('vibesoar.system_scope', %s, true), "
        "set_config(%s, %s, true)",
        (clearance, grants, "on" if system else "", ACTOR_SETTING, actor or ""),
    )


def append(
    conn: Conn,
    *,
    event_type: str = "ticket.commented",
    aggregate_type: str = "ticket",
    aggregate_id: str = INTERNAL,
    actor: str | None = "rkeller",
    payload: str = "{}",
) -> None:
    """One insert the way ``OutboxEvent`` writes it (no RETURNING), in a savepoint."""
    with conn.transaction():
        conn.execute(
            "INSERT INTO outbox (event_type, aggregate_type, aggregate_id, actor_id, payload) "
            "VALUES (%s, %s, %s, %s, %s::jsonb)",
            (event_type, aggregate_type, aggregate_id, actor, payload),
        )


@contextmanager
def refused() -> Iterator[None]:
    with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):
        yield


def test_a_person_never_appends_an_event_for_a_ticket_it_cannot_see(tickets: Conn) -> None:
    """The ticket named in the payload counts, as for reads (0010), and a ticket that does not
    exist is not one the session sees."""
    scope(tickets, actor="rkeller")
    with refused():
        append(tickets, aggregate_id=CID)
    with refused():
        append(
            tickets,
            event_type="action_run.requested",
            aggregate_type="action_run",
            aggregate_id="00000000-0000-4000-8000-000000000001",
            payload=f'{{"ticketId": "{CID}"}}',
        )
    with refused():
        append(tickets, aggregate_id="SEC-INC-69999")


def test_a_person_appends_for_tickets_it_sees_and_ticketless_events(tickets: Conn) -> None:
    """A cid ticket is seen through the clearance or an explicit grant (a masked cid read)."""
    scope(tickets, actor="rkeller")
    append(tickets)
    append(tickets, event_type="auth.logout", aggregate_type="user", aggregate_id="rkeller")
    scope(tickets, actor="rkeller", clearance="cid")
    append(tickets, aggregate_id=CID)
    scope(tickets, actor="rkeller", grants=CID)
    append(tickets, aggregate_id=CID)


def test_a_declared_actor_never_writes_in_another_persons_name(tickets: Conn) -> None:
    """No declared actor is KNOTS itself, for example a transition in the person's request."""
    scope(tickets, actor="rkeller")
    with refused():
        append(tickets, actor="avogel")
    with refused():
        append(tickets, actor="avogel", aggregate_type="user", aggregate_id="avogel")
    append(tickets, actor="rkeller")
    append(tickets, actor=None)


def test_without_a_declared_actor_only_the_ticket_is_checked(tickets: Conn) -> None:
    """The auth sink before a session exists: no scope, ticket-less events. The actor
    cannot be bound without a declaration (documented residual, LT-C5)."""
    scope(tickets)
    append(tickets, event_type="auth.login_succeeded", aggregate_type="user", actor="avogel")
    append(tickets, actor="avogel")
    with refused():
        append(tickets, actor="avogel", aggregate_id=CID)


def test_system_scope_appends_for_every_ticket_and_actor(tickets: Conn) -> None:
    """Also in a system savepoint inside a person's request."""
    scope(tickets, system=True)
    append(tickets, aggregate_id=CID, actor="avogel")
    append(tickets, aggregate_id=CID, actor=None)
    append(tickets, event_type="entity.upserted", aggregate_type="entity", aggregate_id="x:y")
    scope(tickets, system=True, actor="rkeller")
    append(tickets, aggregate_id=CID, actor="avogel")


@pytest.mark.parametrize("event_type", SYSTEM_KINDS)
def test_system_kinds_need_system_scope(tickets: Conn, event_type: str) -> None:
    scope(tickets, clearance="cid", actor="rkeller")
    with refused():
        append(tickets, event_type=event_type, actor="rkeller")
    with refused():
        append(tickets, event_type=event_type, actor=None)
    scope(tickets, clearance="cid")
    with refused():
        append(tickets, event_type=event_type, actor=None)
    scope(tickets, system=True)
    append(tickets, event_type=event_type, actor=None)


def _load(path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"migration_{path.stem}", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _migration() -> ModuleType:
    """The latest migration that replaces ``outbox_system_kind``: AN-050's ``cti_reads``."""
    for path in sorted(VERSIONS.glob("[0-9][0-9][0-9][0-9]_*.py"), reverse=True):
        if f'TABLE = "{CTI_READS}"' in path.read_text(encoding="utf-8"):
            return _load(path)
    msg = "no migration creates cti_reads"
    raise AssertionError(msg)


def test_the_kinds_of_the_module_and_the_migration_are_the_same(conn: Conn) -> None:
    migration = _migration()
    assert migration.SYSTEM_EVENT_TYPES == SYSTEM_EVENT_TYPES
    assert migration.SYSTEM_EVENT_PREFIXES == SYSTEM_EVENT_PREFIXES
    first = _load(MIGRATION)
    assert first.SYSTEM_EVENT_TYPES == migration.SYSTEM_EVENT_TYPES_0040
    assert first.SYSTEM_EVENT_PREFIXES == SYSTEM_EVENT_PREFIXES
    assert set(first.SYSTEM_EVENT_TYPES) | {"cti.ingested"} == set(SYSTEM_EVENT_TYPES)
    for event_type in (*SYSTEM_KINDS, *ORDINARY_KINDS):
        row = conn.execute("SELECT outbox_system_kind(%s)", (event_type,)).fetchone()
        assert row == (is_system_kind(event_type),), event_type
    assert all(is_system_kind(k) for k in SYSTEM_KINDS)
    assert not any(is_system_kind(k) for k in ORDINARY_KINDS)


def test_app_rw_reads_the_system_logins_but_never_changes_them(conn: Conn) -> None:
    scope(conn, system=True)
    conn.execute("SELECT count(*) FROM outbox_system_logins").fetchone()
    for statement in (
        "INSERT INTO outbox_system_logins (login) VALUES ('vibesoar_app')",
        "DELETE FROM outbox_system_logins",
        "UPDATE outbox_system_logins SET login = 'vibesoar_app'",
        "TRUNCATE outbox_system_logins",
    ):
        with pytest.raises(errors.InsufficientPrivilege), conn.transaction():
            conn.execute(statement)


@pytest.fixture
def logins(tickets: Conn) -> tuple[str, str]:
    """Two roles in ``app_rw`` (an API and a worker login), only inside this transaction.

    ``SET LOCAL SESSION AUTHORIZATION`` changes ``session_user`` and needs the test server's
    login to be a superuser (the development and CI server); otherwise the test skips.
    """
    row = tickets.execute("SELECT rolsuper FROM pg_roles WHERE rolname = session_user").fetchone()
    if row != (True,):
        pytest.skip("needs a superuser test server to change session_user")
    suffix = secrets.token_hex(4)
    api, worker = f"vs_test_api_{suffix}", f"vs_test_worker_{suffix}"
    for name in (api, worker):
        tickets.execute(
            sql.SQL("CREATE ROLE {} NOLOGIN NOSUPERUSER NOBYPASSRLS IN ROLE app_rw").format(
                sql.Identifier(name)
            )
        )
    return api, worker


def as_login(conn: Conn, login: str) -> None:
    conn.execute(sql.SQL("SET LOCAL SESSION AUTHORIZATION {}").format(sql.Identifier(login)))
    scope(conn, system=True)


def back_to_the_server_login(conn: Conn) -> None:
    conn.execute("RESET SESSION AUTHORIZATION")
    conn.execute("SET LOCAL ROLE NONE")


def test_a_registered_system_login_binds_the_system_kinds(
    tickets: Conn, logins: tuple[str, str]
) -> None:
    """Before any login is registered, system scope is enough, as before. Registering is
    idempotent; the other system-scope events stay open for the API's login. Last, the
    migration and seed login (here the superuser) under ``SET ROLE app_rw``."""
    api, worker = logins
    as_login(tickets, api)
    append(tickets, event_type="action_run.succeeded", actor=None)
    back_to_the_server_login(tickets)

    register_system_login(tickets, worker)
    register_system_login(tickets, worker)

    as_login(tickets, api)
    with refused():
        append(tickets, event_type="action_run.succeeded", actor=None)
    with refused():
        append(tickets, event_type="playbook.completed", aggregate_id=CID, actor=None)
    append(tickets, aggregate_id=CID, actor=None)
    back_to_the_server_login(tickets)

    as_login(tickets, worker)
    append(tickets, event_type="action_run.succeeded", actor=None)
    append(tickets, event_type="playbook.completed", aggregate_id=CID, actor=None)
    back_to_the_server_login(tickets)

    scope(tickets, system=True)
    append(tickets, event_type="bronze.sealed", aggregate_type="bronze", actor=None)
