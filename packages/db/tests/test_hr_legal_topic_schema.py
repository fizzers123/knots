"""Migration 0063 (AN-063, ADR 0020 U4): the team topic ``hr_legal``.

The upgrade admits ``hr_legal`` and keeps every other topic; the downgrade restores 0048's
check, and refuses while a team still has ``hr_legal`` (it never moves a team silently).
Fictional teams ``mig63-hr`` and ``mig63-legal``.
"""

import secrets
from collections.abc import Iterator

import psycopg
import pytest
from alembic.script import ScriptDirectory
from psycopg import errors, sql
from sqlalchemy.engine import make_url

from vibesoar_contracts.enums import Topic
from vibesoar_db.migrate import alembic_config, current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

INSERT = "INSERT INTO assignment_groups (id, name, capability, topic) VALUES (%s, %s, %s, %s)"


def _dsn(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _below(url: str) -> str:
    """The revision under this migration, found by its file (a renumbering at merge keeps
    the test right)."""
    for script in ScriptDirectory.from_config(alembic_config(url)).walk_revisions():
        if str(script.path).endswith("_hr_legal_topic.py"):
            below = script.down_revision
            assert isinstance(below, str)
            return below
    msg = "migration of AN-063 not found"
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


def test_every_topic_of_the_contract_is_admitted(conn: Conn) -> None:
    for topic in Topic:
        conn.execute("SAVEPOINT topic")
        conn.execute(INSERT, (f"mig63-{topic.value}", "Team", "ticketing", topic.value))
        conn.execute("ROLLBACK TO SAVEPOINT topic")
    with pytest.raises(errors.CheckViolation):
        conn.execute(INSERT, ("mig63-unknown", "Team", "ticketing", "hr"))


def test_upgrade_and_downgrade_and_the_refused_downgrade(scratch: str) -> None:
    upgrade(scratch)
    head = current_revision(scratch)
    below = _below(scratch)
    downgrade(below, scratch)
    assert current_revision(scratch) == below
    with psycopg.connect(_dsn(scratch)) as conn:
        with pytest.raises(errors.CheckViolation):
            conn.execute(INSERT, ("mig63-hr", "HR", "ticketing", "hr_legal"))
        conn.rollback()
        conn.execute(INSERT, ("mig63-dpo", "DPO", "ticketing", "data_protection"))
        conn.commit()
    upgrade(scratch)
    assert current_revision(scratch) == head
    with psycopg.connect(_dsn(scratch)) as conn:
        conn.execute(INSERT, ("mig63-hr", "HR", "ticketing", "hr_legal"))
        conn.execute(INSERT, ("mig63-legal", "Legal", "ticketing", "hr_legal"))
        conn.commit()
    with pytest.raises(Exception, match="a team still has the topic hr_legal"):
        downgrade(below, scratch)
    assert current_revision(scratch) == head
    with psycopg.connect(_dsn(scratch)) as conn:
        rows = conn.execute(
            "SELECT id, topic FROM assignment_groups WHERE id LIKE 'mig63-%' ORDER BY id"
        ).fetchall()
        assert rows == [
            ("mig63-dpo", "data_protection"),
            ("mig63-hr", "hr_legal"),
            ("mig63-legal", "hr_legal"),
        ]
        conn.execute(
            "UPDATE assignment_groups SET topic = 'detection_response' WHERE topic = 'hr_legal'"
        )
        conn.commit()
    downgrade(below, scratch)
    assert current_revision(scratch) == below
