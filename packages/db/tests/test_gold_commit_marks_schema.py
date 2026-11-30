"""Migration 0058 (AN-043): ``gold_commit_marks``, whose Gold version each capability's
stored Gold is, and ``gold_equivalence_runs.code``.

Forced row level security in system scope only, as ``scheduled_reads``: ``app_rw`` reads
and writes a mark only in system scope, never deletes one, ``readonly`` has no grant. A
run's code is one of the worker's codes and only on a failed run. Downgrade removes both;
upgrade brings them back."""

import psycopg
import pytest
from alembic.script import ScriptDirectory
from psycopg import errors, sql
from sqlalchemy.engine import make_url

from vibesoar_db.migrate import alembic_config, current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

SHA = "a" * 64
JUSTIFICATION = "Evidence for switching Detection to Gold (CHG-2026-114)"


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def as_app(conn: Conn, *, system: bool) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', 'internal', true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', %s, true)",
        ("on" if system else "",),
    )


def test_the_marks_have_forced_row_level_security_and_no_delete_or_readonly_grant(
    conn: Conn,
) -> None:
    row = conn.execute(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
        "WHERE relname = 'gold_commit_marks'"
    ).fetchone()
    assert row == (True, True)
    granted = conn.execute(
        "SELECT has_table_privilege('app_rw', 'gold_commit_marks', 'SELECT'), "
        "has_table_privilege('app_rw', 'gold_commit_marks', 'INSERT'), "
        "has_table_privilege('app_rw', 'gold_commit_marks', 'UPDATE'), "
        "has_table_privilege('app_rw', 'gold_commit_marks', 'DELETE'), "
        "has_table_privilege('readonly', 'gold_commit_marks', 'SELECT')"
    ).fetchone()
    assert granted == (True, True, True, False, False)


def test_app_rw_writes_and_reads_a_mark_only_in_system_scope(conn: Conn) -> None:
    insert = (
        "INSERT INTO gold_commit_marks (capability, notebook_version, notebook_sha256, "
        "committed_at, caught_up_at) VALUES ('detection', 1, %s, now(), now())"
    )
    as_app(conn, system=False)
    refused = fails(conn, insert, (SHA,))
    assert isinstance(refused, errors.InsufficientPrivilege)
    as_app(conn, system=True)
    conn.execute(insert, (SHA,))
    assert conn.execute("SELECT count(*) FROM gold_commit_marks").fetchone() == (1,)
    as_app(conn, system=False)
    assert conn.execute("SELECT count(*) FROM gold_commit_marks").fetchone() == (0,)
    as_app(conn, system=True)
    deleted = fails(conn, "DELETE FROM gold_commit_marks")
    assert isinstance(deleted, errors.InsufficientPrivilege)


@pytest.mark.parametrize(
    ("capability", "version", "sha", "late"),
    [
        ("orchestration", 1, SHA, 0),
        ("detection", 0, SHA, 0),
        ("detection", 1, "not-a-hash", 0),
        ("detection", 1, SHA, 1),
    ],
)
def test_a_mark_names_a_capability_with_gold_a_version_a_hash_and_an_earlier_catch_up(
    conn: Conn, capability: str, version: int, sha: str, late: int
) -> None:
    as_app(conn, system=True)
    error = fails(
        conn,
        "INSERT INTO gold_commit_marks (capability, notebook_version, notebook_sha256, "
        "committed_at, caught_up_at) VALUES (%s, %s, %s, now(), now() + make_interval(secs => %s))",
        (capability, version, sha, late),
    )
    assert isinstance(error, errors.CheckViolation)


def _run(conn: Conn, status: str, code: str | None) -> None:
    conn.execute(
        "INSERT INTO gold_equivalence_runs (capability, gold_version, requested_by, "
        "justification, started_at, ended_at, status, consumers, compared, differing, code) "
        "VALUES ('detection', 1, 'admin1', %s, now() - interval '1 minute', now(), %s, "
        "'[\"correlation\"]', %s, 0, %s)",
        (JUSTIFICATION, status, 1 if status == "passed" else 0, code),
    )


def test_a_runs_code_is_a_known_one_and_only_on_a_failed_run(conn: Conn) -> None:
    for code in ("version_mismatch", "no_consumer", "candidate_failed", "gold_not_current"):
        _run(conn, "failed", code)
    _run(conn, "failed", None)
    _run(conn, "passed", None)
    conn.execute("SAVEPOINT known")
    for status, code in (("failed", "found some differences"), ("passed", "gold_not_current")):
        try:
            _run(conn, status, code)
        except errors.CheckViolation:
            conn.execute("ROLLBACK TO SAVEPOINT known")
        else:
            msg = f"{status} run with code {code!r} accepted"
            raise AssertionError(msg)


def _revision(database_url: str) -> tuple[str, str]:
    """This migration's revision and the one before it, by its table (the number may move
    at a merge, as 0055 and 0056 did)."""
    script = ScriptDirectory.from_config(alembic_config(database_url))
    for rev in script.walk_revisions():
        if getattr(rev.module, "TABLE", None) == "gold_commit_marks":
            down = rev.down_revision
            assert isinstance(down, str)
            return rev.revision, down
    msg = "no migration creates gold_commit_marks"
    raise AssertionError(msg)


def test_downgrade_removes_both_and_upgrade_brings_them_back(database_url: str, head: str) -> None:
    libpq = (
        make_url(database_url).set(drivername="postgresql").render_as_string(hide_password=False)
    )

    def present() -> tuple[object, ...] | None:
        with psycopg.connect(libpq) as conn:
            return conn.execute(
                "SELECT to_regclass('gold_commit_marks') IS NOT NULL, EXISTS (SELECT 1 FROM "
                "information_schema.columns WHERE table_name = 'gold_equivalence_runs' "
                "AND column_name = 'code')"
            ).fetchone()

    _, before = _revision(database_url)
    assert present() == (True, True)
    downgrade(before, database_url)
    try:
        assert current_revision(database_url) == before
        assert present() == (False, False)
    finally:
        upgrade(database_url)
    assert current_revision(database_url) == head
    assert present() == (True, True)
