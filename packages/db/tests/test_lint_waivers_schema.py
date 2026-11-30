"""Migration 0066 (AN-071): the content lint's stored findings and the audited waiver of a
blocking finding.

A result is written once and never changed or deleted; a waiver request is decided once,
never by its requester, expires after its request and at most 90 days after it, and has one
open request per binding (version row, content hash, rule, location); nothing of the request
changes; nothing is deleted, for the owner too; ``app_rw`` updates only the decision; the
downgrade refuses while a row would be lost. Fictional ids only."""

import secrets
from collections.abc import Iterator

import psycopg
import pytest
from alembic.script import ScriptDirectory
from psycopg import errors, sql
from sqlalchemy.engine import make_url

from vibesoar_db.migrate import alembic_config, current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

RESULTS = "lint_results"
WAIVERS = "lint_waivers"
HASH = "a" * 64
RULES = "b" * 64
ANOTHER_RULE_SET = "c" * 64
ANOTHER_LOCATION = "cell2:line9"
REF = "00000000-0000-4000-8000-0000000000f2"
REASON = "The literal is the vendor's documented test range; CHG-48412."
NOTE = "Reviewed the finding and the vendor documentation."


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def as_app(conn: Conn) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))


def _users(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('admin1', 'A1', '{platform_admin}'), ('admin2', 'A2', '{platform_admin}'), "
        "('admin3', 'A3', '{platform_admin}') ON CONFLICT DO NOTHING"
    )


@pytest.fixture
def users(conn: Conn) -> None:
    _users(conn)


def _waiver_args(
    *,
    rule: str = "KL-12",
    location: str = "cell2:line4",
    expires: str = "now() + interval '30 days'",
    reason: str = REASON,
    requested_by: str = "admin3",
) -> tuple[str, tuple[object, ...]]:
    return (
        f"INSERT INTO {WAIVERS} (subject_kind, subject_id, version, version_ref, "  # noqa: S608 built from test constants
        "content_sha256, rule_id, location, requested_by, requested_at, expires_at, reason) "
        f"VALUES ('connector', 'taxii-cti', 2, %s, %s, %s, %s, %s, now(), {expires}, %s) "
        "RETURNING id",
        (REF, HASH, rule, location, requested_by, reason),
    )


def _request(conn: Conn, **kwargs: str) -> object:
    row = conn.execute(*_waiver_args(**kwargs)).fetchone()
    assert row is not None
    return row[0]


def _result(conn: Conn, rules: str = RULES) -> None:
    conn.execute(
        f"INSERT INTO {RESULTS} (content_kind, content_sha256, rules_sha256, findings, "  # noqa: S608 built from test constants
        "ruff_ran, linted_at) VALUES ('action_script', %s, %s, '[]'::jsonb, false, now())",
        (HASH, rules),
    )


def test_app_rw_inserts_results_and_decides_waivers_only(conn: Conn) -> None:
    granted = conn.execute(
        "SELECT has_table_privilege('app_rw', %s, 'INSERT'), "
        "has_table_privilege('app_rw', %s, 'UPDATE'), "
        "has_table_privilege('app_rw', %s, 'DELETE'), "
        "has_table_privilege('app_rw', %s, 'INSERT'), "
        "has_table_privilege('app_rw', %s, 'DELETE'), "
        "has_column_privilege('app_rw', %s, 'status', 'UPDATE'), "
        "has_column_privilege('app_rw', %s, 'reason', 'UPDATE'), "
        "has_column_privilege('app_rw', %s, 'expires_at', 'UPDATE')",
        (RESULTS, RESULTS, RESULTS, WAIVERS, WAIVERS, WAIVERS, WAIVERS, WAIVERS),
    ).fetchone()
    assert granted == (True, False, False, True, False, True, False, False)


def test_a_result_is_written_once_per_hash_and_rule_set(conn: Conn) -> None:
    as_app(conn)
    _result(conn)
    twice = fails(
        conn,
        f"INSERT INTO {RESULTS} (content_kind, content_sha256, rules_sha256, findings, "  # noqa: S608 built from test constants
        "ruff_ran, linted_at) VALUES ('action_script', %s, %s, '[]'::jsonb, true, now())",
        (HASH, RULES),
    )
    assert isinstance(twice, errors.UniqueViolation)
    _result(conn, rules=ANOTHER_RULE_SET)
    not_array = fails(
        conn,
        f"INSERT INTO {RESULTS} (content_kind, content_sha256, rules_sha256, findings, "  # noqa: S608 built from test constants
        "ruff_ran, linted_at) VALUES ('notebook', %s, %s, '{}'::jsonb, false, now())",
        (HASH, RULES),
    )
    assert isinstance(not_array, errors.CheckViolation)


def test_a_result_never_changes_even_for_the_owner(conn: Conn) -> None:
    _result(conn)
    for statement in (
        f"UPDATE {RESULTS} SET ruff_ran = true",  # noqa: S608 built from test constants
        f"DELETE FROM {RESULTS}",  # noqa: S608 built from test constants
    ):
        error = fails(conn, statement)
        assert isinstance(error, errors.InsufficientPrivilege), statement


def test_a_waiver_expires_within_90_days_and_names_a_rule(conn: Conn, users: None) -> None:
    as_app(conn)
    late = fails(conn, *_waiver_args(expires="now() + interval '91 days'"))
    assert isinstance(late, errors.CheckViolation), "at most 90 days"
    past = fails(conn, *_waiver_args(expires="now() - interval '1 day'"))
    assert isinstance(past, errors.CheckViolation), "after the request"
    other = fails(conn, *_waiver_args(rule="E501"))
    assert isinstance(other, errors.CheckViolation), "a KL or BL rule"
    short = fails(conn, *_waiver_args(reason="Too short."))
    assert isinstance(short, errors.CheckViolation), "a reason of 20 to 2000 characters"
    _request(conn, expires="now() + interval '90 days'")


def test_one_open_request_decided_once_never_by_its_requester(conn: Conn, users: None) -> None:
    as_app(conn)
    first = _request(conn)
    second = fails(conn, *_waiver_args())
    assert isinstance(second, errors.UniqueViolation), "one open request per binding"
    own = fails(
        conn,
        f"UPDATE {WAIVERS} SET status = 'approved', decided_by = 'admin3', "  # noqa: S608 built from test constants
        "decided_at = now(), decision_note = %s WHERE id = %s",
        (NOTE, first),
    )
    assert isinstance(own, errors.CheckViolation), "never the requester (NFR-05)"
    conn.execute(
        f"UPDATE {WAIVERS} SET status = 'approved', decided_by = 'admin2', "  # noqa: S608 built from test constants
        "decided_at = now(), decision_note = %s WHERE id = %s",
        (NOTE, first),
    )
    for statement in (
        f"UPDATE {WAIVERS} SET status = 'rejected' WHERE id = %s",  # noqa: S608 built from test constants
        f"DELETE FROM {WAIVERS} WHERE id = %s",  # noqa: S608 built from test constants
    ):
        error = fails(conn, statement, (first,))
        assert isinstance(error, errors.InsufficientPrivilege), statement
    _request(conn, location=ANOTHER_LOCATION)


def test_the_request_never_changes_even_for_the_owner(conn: Conn, users: None) -> None:
    first = _request(conn)
    for column, value in (
        ("reason", "Another reason that is long enough."),
        ("rule_id", "KL-13"),
        ("location", "line1"),
        ("requested_by", "admin2"),
    ):
        error = fails(
            conn,
            f"UPDATE {WAIVERS} SET {column} = %s WHERE id = %s",  # noqa: S608 - constants
            (value, first),
        )
        assert isinstance(error, errors.InsufficientPrivilege), column
    expiry = fails(
        conn,
        f"UPDATE {WAIVERS} SET expires_at = expires_at + interval '1 day' WHERE id = %s",  # noqa: S608 built from test constants
        (first,),
    )
    assert isinstance(expiry, errors.InsufficientPrivilege)


def _dsn(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _below(url: str) -> str:
    """The revision under this migration, found by its file (a renumbering keeps it)."""
    for script in ScriptDirectory.from_config(alembic_config(url)).walk_revisions():
        if str(script.path).endswith("_lint_results_and_waivers.py"):
            below = script.down_revision
            assert isinstance(below, str)
            return below
    msg = "migration of AN-071 not found"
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


def _exists(conn: Conn, table: str) -> bool:
    row = conn.execute("SELECT to_regclass(%s) IS NOT NULL", (table,)).fetchone()
    return bool(row and row[0])


def test_upgrade_and_downgrade_and_the_refused_downgrade(scratch: str) -> None:
    upgrade(scratch)
    head = current_revision(scratch)
    below = _below(scratch)
    downgrade(below, scratch)
    assert current_revision(scratch) == below
    with psycopg.connect(_dsn(scratch)) as conn:
        assert not _exists(conn, RESULTS)
        assert not _exists(conn, WAIVERS)
    upgrade(scratch)
    assert current_revision(scratch) == head
    with psycopg.connect(_dsn(scratch)) as conn:
        assert _exists(conn, WAIVERS)
        _result(conn)
    with pytest.raises(Exception, match="would lose them"):
        downgrade(below, scratch)
    with psycopg.connect(_dsn(scratch), autocommit=True) as conn:
        conn.execute(f"ALTER TABLE {RESULTS} DISABLE TRIGGER {RESULTS}_guard")
        conn.execute(f"DELETE FROM {RESULTS}")  # noqa: S608 built from test constants
        conn.execute(f"ALTER TABLE {RESULTS} ENABLE TRIGGER {RESULTS}_guard")
        _users(conn)
        _request(conn)
    with pytest.raises(Exception, match="would lose them"):
        downgrade(below, scratch)
    assert current_revision(scratch) == head
