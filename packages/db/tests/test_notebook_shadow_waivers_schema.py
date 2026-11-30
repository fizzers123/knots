"""Migration 0061 (AN-048, ADR 0018 K7 amendment of 2026-11-20): the audited waiver of a
Bronze notebook version's read shadow.

A request is decided once, never by its requester; the endpoint pair differs; one open or
approved waiver per binding (version row, deployment, PROD version, endpoint pair); nothing
of the request changes; nothing is deleted, for the owner too; ``app_rw`` updates only the
decision; the downgrade refuses while a decision would be lost. Fictional ids only."""

import secrets
from collections.abc import Iterator

import psycopg
import pytest
from alembic.script import ScriptDirectory
from psycopg import errors, sql
from sqlalchemy.engine import make_url

from vibesoar_db.migrate import alembic_config, current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

TABLE = "notebook_shadow_waivers"
COMMIT = "5f0c6a7e1b2d3c4f5a6b7c8d9e0f1a2b3c4d5e6f"
HASH = "a" * 64
ANOTHER_ENDPOINT_PAIR = "e" * 64
PROD_HASH, CANDIDATE_HASH = "c" * 64, "d" * 64
PROD = "00000000-0000-4000-8000-0000000000e1"
CANDIDATE = "00000000-0000-4000-8000-0000000000e2"
REASON = "The intake reads the bank's own TAXII server; CHG-48412."
NOTE = "Reviewed the TEST scenarios at the new API root."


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


def _versions(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('admin1', 'A1', '{platform_admin}'), ('admin2', 'A2', '{platform_admin}'), "
        "('admin3', 'A3', '{platform_admin}') ON CONFLICT DO NOTHING"
    )
    conn.execute(
        "INSERT INTO connector_versions (id, connector_id, version, origin, content_sha256, "
        "compiled, compiled_sha256, script_hashes, schema_version, reads_changed, "
        "actions_changed, owner_approval_required, status, author_id, committed_at, "
        "synced_at) VALUES (%s, 'taxii-cti', 1, 'baseline', %s, '{}'::jsonb, %s, "
        "'[]'::jsonb, 1, false, false, false, 'in_prod', 'vibesoar', now(), now())",
        (PROD, HASH, HASH),
    )
    conn.execute(
        "INSERT INTO connector_versions (id, connector_id, version, commit_sha, content_sha256, "
        "status, author_id, contributor_ids, committed_at, synced_at) VALUES "
        "(%s, 'detection--bronze-taxii-cti', 2, %s, %s, 'draft', 'admin1', '{admin1}', "
        "now(), now())",
        (CANDIDATE, COMMIT, HASH),
    )


@pytest.fixture
def versions(conn: Conn) -> None:
    _versions(conn)


def _request(
    conn: Conn,
    *,
    candidate: str = CANDIDATE_HASH,
    requested_by: str = "admin3",
    api_root: bool = True,
    instance: bool = False,
    reason: str = REASON,
) -> object:
    row = conn.execute(
        f"INSERT INTO {TABLE} (version_id, prod_version_id, deployed_at, shadow_kind, "  # noqa: S608 built from test constants
        "prod_endpoint_sha256, candidate_endpoint_sha256, api_root_changed, instance_changed, "
        "requested_by, requested_at, reason) VALUES (%s, %s, '2026-11-20T10:00:00Z', 'read', "
        "%s, %s, %s, %s, %s, now(), %s) RETURNING id",
        (CANDIDATE, PROD, PROD_HASH, candidate, api_root, instance, requested_by, reason),
    ).fetchone()
    assert row is not None
    return row[0]


def test_app_rw_inserts_and_decides_only_and_nobody_deletes(conn: Conn) -> None:
    granted = conn.execute(
        "SELECT has_table_privilege('app_rw', %s, 'INSERT'), "
        "has_table_privilege('app_rw', %s, 'DELETE'), "
        "has_column_privilege('app_rw', %s, 'status', 'UPDATE'), "
        "has_column_privilege('app_rw', %s, 'reason', 'UPDATE'), "
        "has_column_privilege('app_rw', %s, 'candidate_endpoint_sha256', 'UPDATE')",
        (TABLE, TABLE, TABLE, TABLE, TABLE),
    ).fetchone()
    assert granted == (True, False, True, False, False)


def test_a_waiver_needs_a_changed_endpoint_and_a_reason(conn: Conn, versions: None) -> None:
    as_app(conn)
    same = fails(conn, *_insert_args(candidate=PROD_HASH))
    assert isinstance(same, errors.CheckViolation), "the endpoints differ"
    flags = fails(conn, *_insert_args(api_root=False, instance=False))
    assert isinstance(flags, errors.CheckViolation), "the API root or the instance changed"
    short = fails(conn, *_insert_args(reason="Too short."))
    assert isinstance(short, errors.CheckViolation), "a reason of 20 to 2000 characters"


def _insert_args(
    *,
    candidate: str = CANDIDATE_HASH,
    api_root: bool = True,
    instance: bool = False,
    reason: str = REASON,
) -> tuple[str, tuple[object, ...]]:
    return (
        f"INSERT INTO {TABLE} (version_id, prod_version_id, deployed_at, shadow_kind, "  # noqa: S608 built from test constants
        "prod_endpoint_sha256, candidate_endpoint_sha256, api_root_changed, instance_changed, "
        "requested_by, requested_at, reason) VALUES (%s, %s, '2026-11-20T10:00:00Z', 'read', "
        "%s, %s, %s, %s, "
        "'admin3', now(), %s)",
        (CANDIDATE, PROD, PROD_HASH, candidate, api_root, instance, reason),
    )


def test_one_open_waiver_decided_once_never_by_its_requester(conn: Conn, versions: None) -> None:
    as_app(conn)
    first = _request(conn)
    second = fails(conn, *_insert_args())
    assert isinstance(second, errors.UniqueViolation), "one open or approved per binding"
    own = fails(
        conn,
        f"UPDATE {TABLE} SET status = 'approved', decided_by = 'admin3', "  # noqa: S608 built from test constants
        "decided_at = now(), decision_note = %s WHERE id = %s",
        (NOTE, first),
    )
    assert isinstance(own, errors.CheckViolation), "never the requester (NFR-05)"
    no_note = fails(
        conn,
        f"UPDATE {TABLE} SET status = 'approved', decided_by = 'admin2', "  # noqa: S608 built from test constants
        "decided_at = now() WHERE id = %s",
        (first,),
    )
    assert isinstance(no_note, errors.CheckViolation), "a decision has its note"
    conn.execute(
        f"UPDATE {TABLE} SET status = 'approved', decided_by = 'admin2', "  # noqa: S608 built from test constants
        "decided_at = now(), decision_note = %s WHERE id = %s",
        (NOTE, first),
    )
    again = fails(conn, *_insert_args())
    assert isinstance(again, errors.UniqueViolation), "an approved one binds too"
    for statement in (
        f"UPDATE {TABLE} SET status = 'rejected' WHERE id = %s",  # noqa: S608 built from test constants
        f"UPDATE {TABLE} SET decision_note = 'Changed afterwards, never.' WHERE id = %s",  # noqa: S608 built from test constants
        f"DELETE FROM {TABLE} WHERE id = %s",  # noqa: S608 built from test constants
    ):
        error = fails(conn, statement, (first,))
        assert isinstance(error, errors.InsufficientPrivilege), statement
    _request(conn, candidate=ANOTHER_ENDPOINT_PAIR)


def test_the_request_never_changes_even_for_the_owner(conn: Conn, versions: None) -> None:
    first = _request(conn)
    for column, value in (
        ("reason", "Another reason that is long enough."),
        ("candidate_endpoint_sha256", "e" * 64),
        ("requested_by", "admin2"),
    ):
        error = fails(
            conn,
            f"UPDATE {TABLE} SET {column} = %s WHERE id = %s",  # noqa: S608 - constants
            (value, first),
        )
        assert isinstance(error, errors.InsufficientPrivilege), column
    deleted = fails(conn, f"DELETE FROM {TABLE} WHERE id = %s", (first,))  # noqa: S608 built from test constants
    assert isinstance(deleted, errors.InsufficientPrivilege)


def _dsn(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _below(url: str) -> str:
    """The revision under this migration, found by its file (a renumbering keeps it)."""
    for script in ScriptDirectory.from_config(alembic_config(url)).walk_revisions():
        if str(script.path).endswith("_notebook_shadow_waivers.py"):
            below = script.down_revision
            assert isinstance(below, str)
            return below
    msg = "migration of AN-048 not found"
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
    upgrade(scratch)
    assert current_revision(scratch) == head
    with psycopg.connect(_dsn(scratch)) as conn:
        assert _exists(conn)
        _versions(conn)
        _request(conn)
    with pytest.raises(Exception, match="would lose their decisions"):
        downgrade(below, scratch)
    assert current_revision(scratch) == head
