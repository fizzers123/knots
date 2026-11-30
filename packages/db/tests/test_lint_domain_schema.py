"""Migration 0065 (AN-074): the configuration domain ``lint``.

The three ``config_domain`` checks admit ``lint`` (and still refuse a domain nobody knows);
the downgrade removes it again, and refuses while a row of the domain exists.
"""

import secrets
from collections.abc import Iterator

import psycopg
import pytest
from alembic.script import ScriptDirectory
from psycopg import errors, sql
from sqlalchemy.engine import make_url

from vibesoar_db.migrate import alembic_config, current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

VERSION = "00000000-0000-4000-8000-000000000074"
COMMIT = "7" * 40
HASH = "4" * 64
TABLES = ("config_versions", "config_activations", "config_loads")


def _dsn(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _below(url: str) -> str:
    """The revision under this migration, found by its file (a renumbering at merge keeps
    the test right)."""
    for script in ScriptDirectory.from_config(alembic_config(url)).walk_revisions():
        if str(script.path).endswith("_lint_config_domain.py"):
            below = script.down_revision
            assert isinstance(below, str)
            return below
    msg = "migration of AN-074 not found"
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


def _checks(conn: Conn) -> dict[str, str]:
    rows = conn.execute(
        "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = ANY(%s)",
        ([f"ck_{t}_config_domain" for t in TABLES],),
    ).fetchall()
    return {str(name): str(definition) for name, definition in rows}


def _version(conn: Conn, domain: str) -> None:
    conn.execute(
        "INSERT INTO config_versions (id, domain, version, origin, commit_sha, content_sha256, "
        "compiled, compiled_sha256, schema_version, status, author_id, contributor_ids, "
        "committed_at, synced_at) VALUES (%s, %s, 1, 'commit', %s, %s, '{}'::jsonb, %s, 1, "
        "'in_prod', 'knots', '{}', now(), now())",
        (VERSION, domain, COMMIT, HASH, HASH),
    )


def test_lint_is_a_domain_and_the_downgrade_refuses_while_it_has_rows(scratch: str) -> None:
    upgrade(scratch)
    head = current_revision(scratch)
    with psycopg.connect(_dsn(scratch)) as conn:
        checks = _checks(conn)
        assert len(checks) == 3
        assert all("'lint'" in definition for definition in checks.values())
        with pytest.raises(errors.CheckViolation):
            _version(conn, "lint_rules")
    below = _below(scratch)
    downgrade(below, scratch)
    assert current_revision(scratch) == below
    with psycopg.connect(_dsn(scratch)) as conn:
        assert not any("'lint'" in d for d in _checks(conn).values())
        assert all("'insider'" in d for d in _checks(conn).values())
    upgrade(scratch)
    assert current_revision(scratch) == head
    with psycopg.connect(_dsn(scratch)) as conn:
        _version(conn, "lint")
    with pytest.raises(Exception, match="downgrade of 0065 refused"):
        downgrade(below, scratch)
    assert current_revision(scratch) == head
    with psycopg.connect(_dsn(scratch)) as conn:
        row = conn.execute("SELECT domain FROM config_versions WHERE id = %s", (VERSION,))
        assert row.fetchone() == ("lint",)
