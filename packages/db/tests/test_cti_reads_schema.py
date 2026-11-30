"""Migration 0060 (AN-050): ``cti_reads``, the latest read of each TAXII collection, and
``cti.ingested`` as a system kind.

Forced row level security in system scope only, as ``scheduled_reads``: ``app_rw`` reads
and writes a row only in system scope, never deletes one, ``readonly`` has no grant. The
columns hold ids, counts and codes only. Downgrade removes the table and the kind; upgrade
brings them back."""

import psycopg
import pytest
from alembic.script import ScriptDirectory
from psycopg import errors, sql
from sqlalchemy.engine import make_url

from vibesoar_db.migrate import alembic_config, current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

COLLECTION = "ebc76be2-9180-5b2d-810d-269de39a3b17"
READ_ID = "3f0d1a52-8c1e-5b8a-9a43-0d6f2f7f9e11"
INSERT = (
    "INSERT INTO cti_reads (instance_id, collection_id, read_id, finished_at, read, accepted, "
    "context, refused, failed) VALUES (%s, %s, %s, now(), %s, %s, %s, %s::jsonb, %s)"
)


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


def _row(**changes: object) -> tuple[object, ...]:
    values: dict[str, object] = {
        "instance": "cti-mock",
        "collection": COLLECTION,
        "read": 14,
        "accepted": 9,
        "context": 2,
        "refused": '{"tlp_red_refused": 1, "not_read": 2}',
        "failed": None,
    }
    values.update(changes)
    return (
        values["instance"],
        values["collection"],
        READ_ID,
        values["read"],
        values["accepted"],
        values["context"],
        values["refused"],
        values["failed"],
    )


def test_the_reads_have_forced_row_level_security_and_no_delete_or_readonly_grant(
    conn: Conn,
) -> None:
    row = conn.execute(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'cti_reads'"
    ).fetchone()
    assert row == (True, True)
    granted = conn.execute(
        "SELECT has_table_privilege('app_rw', 'cti_reads', 'SELECT'), "
        "has_table_privilege('app_rw', 'cti_reads', 'INSERT'), "
        "has_table_privilege('app_rw', 'cti_reads', 'UPDATE'), "
        "has_table_privilege('app_rw', 'cti_reads', 'DELETE'), "
        "has_table_privilege('readonly', 'cti_reads', 'SELECT')"
    ).fetchone()
    assert granted == (True, True, True, False, False)


def test_app_rw_writes_and_reads_a_read_only_in_system_scope(conn: Conn) -> None:
    as_app(conn, system=False)
    refused = fails(conn, INSERT, _row())
    assert isinstance(refused, errors.InsufficientPrivilege)
    as_app(conn, system=True)
    conn.execute(INSERT, _row())
    assert conn.execute("SELECT count(*) FROM cti_reads").fetchone() == (1,)
    as_app(conn, system=False)
    assert conn.execute("SELECT count(*) FROM cti_reads").fetchone() == (0,)
    as_app(conn, system=True)
    deleted = fails(conn, "DELETE FROM cti_reads")
    assert isinstance(deleted, errors.InsufficientPrivilege)


def test_a_failed_read_keeps_its_code(conn: Conn) -> None:
    as_app(conn, system=True)
    conn.execute(INSERT, _row(accepted=3, context=0, refused="{}", failed="silver_failed"))
    assert conn.execute("SELECT failed FROM cti_reads").fetchone() == ("silver_failed",)


@pytest.mark.parametrize(
    "changes",
    [
        {"instance": "Not An Id"},
        {"collection": "../etc"},
        {"read": -1},
        {"accepted": -1},
        {"refused": "[]"},
        {"failed": "The server said: no"},
    ],
)
def test_a_read_holds_ids_counts_and_codes_only(conn: Conn, changes: dict[str, object]) -> None:
    as_app(conn, system=True)
    error = fails(conn, INSERT, _row(**changes))
    assert isinstance(error, errors.CheckViolation)


def test_cti_ingested_is_a_system_kind(conn: Conn) -> None:
    assert conn.execute("SELECT outbox_system_kind('cti.ingested')").fetchone() == (True,)


def _revision(database_url: str) -> tuple[str, str]:
    """This migration's revision and the one before it, by its table (the number may move
    at a merge)."""
    script = ScriptDirectory.from_config(alembic_config(database_url))
    for rev in script.walk_revisions():
        if getattr(rev.module, "TABLE", None) == "cti_reads":
            down = rev.down_revision
            assert isinstance(down, str)
            return rev.revision, down
    msg = "no migration creates cti_reads"
    raise AssertionError(msg)


def test_downgrade_removes_the_table_and_the_kind_and_upgrade_brings_them_back(
    database_url: str, head: str
) -> None:
    libpq = (
        make_url(database_url).set(drivername="postgresql").render_as_string(hide_password=False)
    )

    def present() -> tuple[object, ...] | None:
        with psycopg.connect(libpq) as conn:
            return conn.execute(
                "SELECT to_regclass('cti_reads') IS NOT NULL, outbox_system_kind('cti.ingested')"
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
