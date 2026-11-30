"""Migration 0057 (AN-044, ADR 0029 IR2): Legal's approval before a whistleblowing case
leaves ``open``.

Forced row level security (a row follows its case's ticket), no grant to ``readonly``, no
delete for anyone; a request is decided once, never by its requester, one open request per
case; ``ck_approvals_approval_subject_type`` gains ``insider_start`` and keeps every earlier
subject type; the downgrade refuses while a decision would be lost. Fictional: the cases
``SEC-ITP-0971`` and ``SEC-ITP-0972``."""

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

CASE, OTHER = "SEC-ITP-0971", "SEC-ITP-0972"
TABLE = "insider_start_approvals"
SHA = "e" * 64
SUMMARY = "A whistleblowing report names a person; the report stays there."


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


def _cases(conn: Conn) -> None:
    """Two whistleblowing cases: ``CASE`` is ``cid``, ``OTHER`` (another team's) is
    ``confidential``."""
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('irt1', 'I', '{analyst_l2}'), ('legal1', 'L', '{legal_counsel}')"
    )
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability) VALUES "
        "('irt', 'IR', 'ueba'), ('irt-eu', 'IR EU', 'ueba')"
    )
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id) VALUES (%s, 'insider_case', 'Insider risk case', 'open', "
        "'medium', 'cid', 'irt'), (%s, 'insider_case', 'Insider risk case', 'open', 'medium', "
        "'confidential', 'irt-eu')",
        (CASE, OTHER),
    )
    as_app(conn)
    for case_id in (CASE, OTHER):
        conn.execute(
            "INSERT INTO insider_cases (ticket_id, trigger_kind, trigger_reference, "
            "trigger_summary, legal_entity_id, opened_by, opened_at, review_at, config_sha256) "
            "VALUES (%s, 'whistleblowing_report', 'WB-2026-0007', %s, 'example-privatbank-ag', "
            "'irt1', now(), now() + interval '30 days', %s)",
            (case_id, SUMMARY, SHA),
        )


@pytest.fixture
def cases(conn: Conn) -> str:
    _cases(conn)
    return CASE


def _request(conn: Conn, case_id: str = CASE) -> object:
    row = conn.execute(
        f"INSERT INTO {TABLE} (case_id, requested_by, requested_at) "  # noqa: S608 - constant
        "VALUES (%s, 'irt1', now()) RETURNING id",
        (case_id,),
    ).fetchone()
    assert row is not None
    return row[0]


def test_forced_row_level_security_and_no_readonly_grant_or_delete(conn: Conn) -> None:
    row = conn.execute(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = %s", (TABLE,)
    ).fetchone()
    assert row == (True, True)
    granted = conn.execute(
        "SELECT has_table_privilege('readonly', %s, 'SELECT'), "
        "has_table_privilege('app_rw', %s, 'DELETE'), "
        "has_table_privilege('app_rw', %s, 'UPDATE')",
        (TABLE, TABLE, TABLE),
    ).fetchone()
    assert granted == (False, False, True)


def test_a_row_follows_its_case_under_row_level_security(conn: Conn, cases: str) -> None:
    """A reader below the cid case's classification (not Legal in system scope, not the
    owning team) sees the other case's row only, never this one's."""
    _request(conn, CASE)
    _request(conn, OTHER)
    seen = f"SELECT case_id FROM {TABLE} ORDER BY case_id"  # noqa: S608 - constant
    assert [r[0] for r in conn.execute(seen).fetchall()] == [CASE, OTHER]
    as_app(conn, "confidential")
    assert [r[0] for r in conn.execute(seen).fetchall()] == [OTHER]
    as_app(conn, "internal")
    assert conn.execute(seen).fetchall() == []
    hidden = fails(
        conn,
        f"INSERT INTO {TABLE} (case_id, requested_by, requested_at) "  # noqa: S608 built from test constants
        "VALUES (%s, 'irt1', now())",
        (CASE,),
    )
    assert isinstance(hidden, errors.InsufficientPrivilege)


def test_one_open_request_decided_once_never_by_its_requester(conn: Conn, cases: str) -> None:
    """After a rejection, the team may ask again: the last request must succeed."""
    first = _request(conn)
    second = fails(
        conn,
        f"INSERT INTO {TABLE} (case_id, requested_by, requested_at) "  # noqa: S608 built from test constants
        "VALUES (%s, 'legal1', now())",
        (CASE,),
    )
    assert isinstance(second, errors.UniqueViolation), "one open request per case"
    own = fails(
        conn,
        f"UPDATE {TABLE} SET status = 'approved', decided_by = 'irt1', "  # noqa: S608 built from test constants
        "decided_at = now() WHERE id = %s",
        (first,),
    )
    assert isinstance(own, errors.CheckViolation)
    half = fails(
        conn,
        f"UPDATE {TABLE} SET status = 'approved' WHERE id = %s",  # noqa: S608 built from test constants
        (first,),
    )
    assert isinstance(half, errors.CheckViolation)
    conn.execute(
        f"UPDATE {TABLE} SET status = 'rejected', decided_by = 'legal1', "  # noqa: S608 built from test constants
        "decided_at = now() WHERE id = %s",
        (first,),
    )
    for statement in (
        f"UPDATE {TABLE} SET status = 'approved' WHERE id = %s",  # noqa: S608 built from test constants
        f"UPDATE {TABLE} SET requested_by = 'legal1' WHERE id = %s",  # noqa: S608 built from test constants
        f"DELETE FROM {TABLE} WHERE id = %s",  # noqa: S608 built from test constants
    ):
        error = fails(conn, statement, (first,))
        assert isinstance(error, errors.InsufficientPrivilege | errors.CheckViolation), statement
    _request(conn)


def test_the_subject_check_keeps_every_subject_type_and_gains_insider_start(conn: Conn) -> None:
    row = conn.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conname = 'ck_approvals_approval_subject_type'"
    ).fetchone()
    assert row is not None
    definition = str(row[0])
    for subject in ApprovalSubjectType:
        assert f"'{subject.value}'" in definition, subject


def _dsn(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _below(url: str) -> str:
    """The revision under this migration, found by its file (a renumbering at merge keeps
    the test right)."""
    for script in ScriptDirectory.from_config(alembic_config(url)).walk_revisions():
        if str(script.path).endswith("_insider_start_approvals.py"):
            below = script.down_revision
            assert isinstance(below, str)
            return below
    msg = "migration of AN-044 not found"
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
        assert "'insider_start'" not in str(row[0])
        assert "'legal_hold_release'" in str(row[0])
    upgrade(scratch)
    assert current_revision(scratch) == head
    with psycopg.connect(_dsn(scratch)) as conn:
        assert _exists(conn)
        _cases(conn)
        approval = _request(conn)
        conn.execute(
            f"UPDATE {TABLE} SET status = 'approved', decided_by = 'legal1', "  # noqa: S608 built from test constants
            "decided_at = now() WHERE id = %s",
            (approval,),
        )
    with pytest.raises(Exception, match="would lose Legal"):
        downgrade(below, scratch)
    assert current_revision(scratch) == head
