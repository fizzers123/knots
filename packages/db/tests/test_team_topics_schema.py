"""Migration 0025 (RD-001, ADR 0020 U4): ``assignment_groups.topic``.

Existing rows are backfilled by capability (``vulnerability-management`` explicitly to
``exposure``), the column is ``NOT NULL`` with a CHECK on the four topics, an insert that
names no topic gets its capability's default, and the downgrade removes all of it.
"""

from collections.abc import Iterator

import psycopg
import pytest
from psycopg import errors
from sqlalchemy.engine import make_url

from vibesoar_contracts.enums import Topic
from vibesoar_db.migrate import current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

BEFORE = "0024"
EXISTING = {
    "mig25-detection": ("detection", "detection_response"),
    "mig25-orchestration": ("orchestration", "detection_response"),
    "mig25-ueba": ("ueba", "detection_response"),
    "mig25-sandbox": ("sandbox", "detection_response"),
    "mig25-firewall": ("firewall_policy", "network_firewall"),
    "mig25-identity": ("identity", "identity"),
    "mig25-ticketing": ("ticketing", "identity"),
    "vulnerability-management": ("ticketing", "exposure"),
}
"""Rows written before 0025, with the topic the backfill must give them."""


def _dsn(database_url: str) -> str:
    return make_url(database_url).set(drivername="postgresql").render_as_string(hide_password=False)


def _columns(conn: Conn) -> list[tuple[object, ...]]:
    return conn.execute(
        "SELECT column_name, is_nullable FROM information_schema.columns "
        "WHERE table_name = 'assignment_groups' AND column_name = 'topic'"
    ).fetchall()


def _objects(conn: Conn) -> tuple[object, ...]:
    row = conn.execute(
        "SELECT to_regproc('assignment_groups_default_topic') IS NOT NULL, "
        "EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'assignment_groups_default_topic'), "
        "EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_assignment_groups_topic')"
    ).fetchone()
    assert row is not None
    return row


@pytest.fixture
def at_0024(database_url: str, head: str) -> Iterator[str]:
    """The database at 0024 with the rows of ``EXISTING``; back to head afterwards. A row
    that another test of the session already wrote (the demo seed's
    ``vulnerability-management``) is kept as it is and not removed afterwards."""
    downgrade(BEFORE, database_url)
    added: list[str] = []
    with psycopg.connect(_dsn(database_url)) as conn:
        for group_id, (capability, _) in EXISTING.items():
            row = conn.execute(
                "INSERT INTO assignment_groups (id, name, capability) VALUES (%s, %s, %s) "
                "ON CONFLICT (id) DO NOTHING RETURNING id",
                (group_id, group_id, capability),
            ).fetchone()
            if row is not None:
                added.append(group_id)
    try:
        yield _dsn(database_url)
    finally:
        upgrade(database_url)
        assert current_revision(database_url) == head
        with psycopg.connect(_dsn(database_url)) as conn:
            conn.execute("DELETE FROM assignment_groups WHERE id = ANY(%s)", (added,))


def test_upgrade_backfills_by_capability_and_downgrade_removes_it(
    database_url: str, at_0024: str
) -> None:
    """The canary team of 0014 is backfilled too."""
    with psycopg.connect(at_0024) as conn:
        assert _columns(conn) == []
        assert _objects(conn) == (False, False, False)

    upgrade(database_url)
    with psycopg.connect(at_0024) as conn:
        rows = conn.execute(
            "SELECT id, topic FROM assignment_groups WHERE id = ANY(%s)", (list(EXISTING),)
        ).fetchall()
        assert dict(rows) == {group_id: topic for group_id, (_, topic) in EXISTING.items()}
        assert _columns(conn) == [("topic", "NO")]
        assert _objects(conn) == (True, True, True)
        canary = conn.execute(
            "SELECT topic FROM assignment_groups WHERE id = 'knots-canary'"
        ).fetchone()
        assert canary == ("detection_response",)

    downgrade(BEFORE, database_url)
    with psycopg.connect(at_0024) as conn:
        assert _columns(conn) == []
        assert _objects(conn) == (False, False, False)
        count = conn.execute(
            "SELECT count(*) FROM assignment_groups WHERE id = ANY(%s)", (list(EXISTING),)
        ).fetchone()
        assert count == (len(EXISTING),)


def test_check_allows_exactly_the_four_topics(conn: Conn) -> None:
    row = conn.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conname = 'ck_assignment_groups_topic'"
    ).fetchone()
    assert row is not None
    definition = str(row[0])
    assert all(f"'{t.value}'" in definition for t in Topic)
    with pytest.raises(errors.CheckViolation, match="ck_assignment_groups_topic"):
        conn.execute(
            "INSERT INTO assignment_groups (id, name, capability, topic) "
            "VALUES ('mig25-x', 'X', 'detection', 'cloud')"
        )


def test_an_insert_without_topic_gets_its_capability_default(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability) VALUES "
        "('mig25-a', 'A', 'sandbox'), ('mig25-b', 'B', 'firewall_policy'), "
        "('mig25-c', 'C', 'ticketing')"
    )
    rows = conn.execute(
        "SELECT id, topic FROM assignment_groups WHERE id LIKE 'mig25-%' ORDER BY id"
    ).fetchall()
    assert rows == [
        ("mig25-a", "detection_response"),
        ("mig25-b", "network_firewall"),
        ("mig25-c", "identity"),
    ]


def test_a_named_topic_is_kept(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability, topic) "
        "VALUES ('mig25-vm', 'VM', 'ticketing', 'exposure')"
    )
    row = conn.execute("SELECT topic FROM assignment_groups WHERE id = 'mig25-vm'").fetchone()
    assert row == ("exposure",)


def test_an_unknown_capability_is_still_a_check_violation(conn: Conn) -> None:
    with pytest.raises(errors.CheckViolation):
        conn.execute("INSERT INTO assignment_groups VALUES ('mig25-x', 'X', 'coffee')")


def test_topic_cannot_be_cleared(conn: Conn) -> None:
    conn.execute("INSERT INTO assignment_groups VALUES ('mig25-n', 'N', 'identity')")
    with pytest.raises(errors.NotNullViolation):
        conn.execute("UPDATE assignment_groups SET topic = NULL WHERE id = 'mig25-n'")
