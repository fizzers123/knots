"""Migration 0064 (AN-060, ADR 0028 PD1, NFR-05): the four-eyes correction of a breach's
awareness.

Forced row level security (a row follows its breach's ticket, added only for a
``data_breach``), no grant to ``readonly``, no update or delete for anyone (append-only), a
correction earlier only, a plain reason of 20 to 500 characters and a hex SHA-256;
``ck_approvals_approval_subject_type`` gains ``breach_discovery`` and keeps every earlier
subject type, and a ``breach_discovery`` approval is never decided by its requester; the
downgrade refuses while a request would be lost. Fictional: ``SEC-PDB-0971``,
``SEC-PDB-0972`` and the incident ``SEC-INC-0973``."""

import secrets
from collections.abc import Iterator

import psycopg
import pytest
from alembic.script import ScriptDirectory
from psycopg import errors, sql
from sqlalchemy.engine import make_url

from vibesoar_contracts.enums import ApprovalSubjectType
from vibesoar_db.migrate import alembic_config, current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

BREACH, OTHER, INCIDENT = "SEC-PDB-0971", "SEC-PDB-0972", "SEC-INC-0973"
TABLE = "breach_discovery_requests"
SHA = "e" * 64
REASON = "The processor's first mail reached the DPO earlier than noted."
INSERT = (
    f"INSERT INTO {TABLE} (ticket_id, previous_at, discovered_at, reason, sha256, "  # noqa: S608 - test constants, no input
    "requested_by) VALUES (%s, %s, %s, %s, %s, 'dpo1') RETURNING id"
)
AWARE, EARLIER = "2026-10-27T08:12:00Z", "2026-10-27T07:42:00Z"


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def as_app(conn: Conn, clearance: str = "cid") -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', '', true)",
        (clearance,),
    )


def _tickets(conn: Conn) -> None:
    """``BREACH`` is ``cid``, ``OTHER`` ``confidential``, ``INCIDENT`` an incident."""
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('dpo1', 'D', '{approver}'), ('dpo2', 'E', '{approver}')"
    )
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability) VALUES ('dpo', 'DPO', 'ticketing')"
    )
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id, discovered_at) VALUES "
        "(%s, 'data_breach', 'Breach', 'new', 'high', 'cid', 'dpo', %s), "
        "(%s, 'data_breach', 'Breach', 'new', 'high', 'confidential', 'dpo', %s), "
        "(%s, 'incident', 'Incident', 'new', 'high', 'confidential', 'dpo', %s)",
        (BREACH, AWARE, OTHER, AWARE, INCIDENT, AWARE),
    )
    as_app(conn)


def _request(conn: Conn, ticket_id: str = BREACH) -> object:
    row = conn.execute(INSERT, (ticket_id, AWARE, EARLIER, REASON, SHA)).fetchone()
    assert row is not None
    return row[0]


@pytest.fixture
def tickets(conn: Conn) -> str:
    _tickets(conn)
    return BREACH


def test_forced_row_level_security_and_no_readonly_grant_update_or_delete(conn: Conn) -> None:
    row = conn.execute(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = %s", (TABLE,)
    ).fetchone()
    assert row == (True, True)
    granted = conn.execute(
        "SELECT has_table_privilege('readonly', %s, 'SELECT'), "
        "has_table_privilege('app_rw', %s, 'DELETE'), "
        "has_table_privilege('app_rw', %s, 'UPDATE'), "
        "has_table_privilege('app_rw', %s, 'INSERT')",
        (TABLE, TABLE, TABLE, TABLE),
    ).fetchone()
    assert granted == (False, False, False, True)


def test_a_row_follows_its_breach_and_only_a_breach_gets_one(conn: Conn, tickets: str) -> None:
    _request(conn, BREACH)
    _request(conn, OTHER)
    seen = f"SELECT ticket_id FROM {TABLE} ORDER BY ticket_id"  # noqa: S608 - constant
    assert [r[0] for r in conn.execute(seen).fetchall()] == [BREACH, OTHER]
    as_app(conn, "confidential")
    assert [r[0] for r in conn.execute(seen).fetchall()] == [OTHER]
    hidden = fails(conn, INSERT, (BREACH, AWARE, EARLIER, REASON, SHA))
    assert isinstance(hidden, errors.InsufficientPrivilege)
    incident = fails(conn, INSERT, (INCIDENT, AWARE, EARLIER, REASON, SHA))
    assert isinstance(incident, errors.InsufficientPrivilege)


def test_earlier_only_a_plain_reason_and_a_hex_hash(conn: Conn, tickets: str) -> None:
    for params in (
        (BREACH, AWARE, AWARE, REASON, SHA),
        (BREACH, EARLIER, AWARE, REASON, SHA),
        (BREACH, AWARE, EARLIER, "Too short.", SHA),
        (BREACH, AWARE, EARLIER, f" {REASON}", SHA),
        (BREACH, AWARE, EARLIER, f"{REASON}\nmore", SHA),
        (BREACH, AWARE, EARLIER, REASON, "E" * 64),
    ):
        error = fails(conn, INSERT, params)
        assert isinstance(error, errors.CheckViolation), params


def test_a_request_never_changes_and_is_never_deleted(conn: Conn, tickets: str) -> None:
    first = _request(conn)
    for statement in (
        f"UPDATE {TABLE} SET reason = reason WHERE id = %s",  # noqa: S608 - test constants, no input
        f"DELETE FROM {TABLE} WHERE id = %s",  # noqa: S608 - test constants, no input
    ):
        error = fails(conn, statement, (first,))
        assert isinstance(error, errors.InsufficientPrivilege), statement
    conn.execute("RESET ROLE")
    owner = fails(conn, f"DELETE FROM {TABLE} WHERE id = %s", (first,))  # noqa: S608 - test constants, no input
    assert isinstance(owner, errors.InsufficientPrivilege), "not even for the owner"


def test_the_subject_check_keeps_every_subject_type_and_four_eyes_holds(
    conn: Conn, tickets: str
) -> None:
    row = conn.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conname = 'ck_approvals_approval_subject_type'"
    ).fetchone()
    assert row is not None
    for subject in ApprovalSubjectType:
        assert f"'{subject.value}'" in str(row[0]), subject
    request = _request(conn)
    conn.execute("RESET ROLE")
    approval = conn.execute(
        "INSERT INTO approvals (subject_type, subject_id, step, requested_by, "
        "approver_group_id) VALUES ('breach_discovery', %s, 1, 'dpo1', 'dpo') RETURNING id",
        (str(request),),
    ).fetchone()
    assert approval is not None
    own = fails(
        conn,
        "UPDATE approvals SET approver_id = 'dpo1', decision = 'approve', decided_at = now() "
        "WHERE id = %s",
        (approval[0],),
    )
    assert isinstance(own, errors.CheckViolation), "the requester never approves"
    conn.execute(
        "UPDATE approvals SET approver_id = 'dpo2', decision = 'approve', decided_at = now() "
        "WHERE id = %s",
        (approval[0],),
    )


def _dsn(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _below(url: str) -> str:
    """The revision under this migration, found by its file (a renumbering at merge keeps
    the test right)."""
    for script in ScriptDirectory.from_config(alembic_config(url)).walk_revisions():
        if str(script.path).endswith("_breach_discovery_requests.py"):
            below = script.down_revision
            assert isinstance(below, str)
            return below
    msg = "migration of AN-060 not found"
    raise AssertionError(msg)


@pytest.fixture
def scratch(database_url: str) -> Iterator[str]:
    """A database of this test alone, on the server of the session database."""
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    with psycopg.connect(_dsn(database_url), autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(database_url).set(database=name).render_as_string(hide_password=False)
    try:
        yield url
    finally:
        with psycopg.connect(_dsn(database_url), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _exists(conn: Conn) -> bool:
    row = conn.execute("SELECT to_regclass(%s) IS NOT NULL", (TABLE,)).fetchone()
    return bool(row and row[0])


def test_upgrade_and_downgrade_and_the_refused_downgrade(scratch: str) -> None:
    upgrade(scratch)
    head = current_revision(scratch)
    below = _below(scratch)
    downgrade(below, scratch)
    assert current_revision(scratch) == below
    with psycopg.connect(_dsn(scratch)) as conn:
        assert not _exists(conn)
        row = conn.execute(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conname = 'ck_approvals_approval_subject_type'"
        ).fetchone()
        assert row is not None
        assert "'breach_discovery'" not in str(row[0])
        assert "'insider_start'" in str(row[0])
    upgrade(scratch)
    assert current_revision(scratch) == head
    with psycopg.connect(_dsn(scratch)) as conn:
        assert _exists(conn)
        _tickets(conn)
        _request(conn)
        conn.commit()
    with pytest.raises(Exception, match="would lose them"):
        downgrade(below, scratch)
    assert current_revision(scratch) == head
