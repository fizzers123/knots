"""Migration 0031 (NB-036): ``silver_outcomes``, what a Silver notebook rejected.

``app_rw`` inserts in system scope and reads back; it never updates or deletes; a row names
a broker row (``intake`` or ``request``, never ``shadow``) and is dated by its transaction;
a person's scope sees nothing.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Final

import psycopg
import pytest
from alembic.script import ScriptDirectory
from psycopg import sql

from vibesoar_db.migrate import alembic_config, current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

REVISION: Final = "0031"

ITEM = (
    "INSERT INTO bronze_events (received_at, id, source_id, connector_version, request_name, "
    "transport_id, event_kind, occurred_at, payload, payload_bytes, payload_sha256, "
    "classification, step) VALUES (now(), %s, 'servicenow-cmdb', 1, 'table_cmdb_ci', "
    "'service:aa-1107', 'service', now() - interval '1 minute', '{}', 2, %s, "
    "'confidential', %s)"
)
OUTCOME = (
    "INSERT INTO silver_outcomes (received_at, item_id, flow_id, flow_version, reason, fields) "
    "SELECT received_at, id, 'ticketing-silver-servicenow-cmdb', 1, %s, %s "
    "FROM bronze_events WHERE id = %s"
)
INTAKE = "11111111-1111-5111-8111-000000000030"
REQUEST = "22222222-2222-5222-8222-000000000030"
SHADOW = "33333333-3333-5333-8333-000000000030"


def as_role(conn: Conn, role: str) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))


def system_scope(conn: Conn) -> None:
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', 'cid', true), "
        "set_config('vibesoar.system_scope', 'on', true)"
    )


@contextmanager
def refused(match: str | None = None) -> Iterator[None]:
    with pytest.raises(psycopg.Error, match=match):
        yield


def attempt(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> None:
    with conn.transaction():
        conn.execute(statement, params)


@pytest.fixture
def items(conn: Conn) -> Conn:
    system_scope(conn)
    for item_id, step in ((INTAKE, "intake"), (REQUEST, "request"), (SHADOW, "shadow")):
        conn.execute(ITEM, (item_id, "e" * 64, step))
    as_role(conn, "app_rw")
    system_scope(conn)
    return conn


def test_app_rw_inserts_outcomes_of_sealed_items_and_reads_them_back(items: Conn) -> None:
    items.execute(OUTCOME, ("schema", ["busines_criticality"], INTAKE))
    items.execute(OUTCOME, ("duplicate", ["number"], REQUEST))
    items.execute(OUTCOME, ("schema", [], REQUEST))
    rows = items.execute(
        "SELECT reason, fields FROM silver_outcomes ORDER BY reason, cardinality(fields)"
    ).fetchall()
    assert rows == [("duplicate", ["number"]), ("schema", []), ("schema", ["busines_criticality"])]


def test_a_shadow_copy_or_an_unknown_item_takes_no_outcome(items: Conn) -> None:
    with refused("names a sealed item"):
        attempt(items, OUTCOME, ("schema", [], SHADOW))
    with refused("names a sealed item"):
        attempt(
            items,
            "INSERT INTO silver_outcomes (received_at, item_id, flow_id, flow_version, reason) "
            "VALUES (now(), %s, 'ticketing-silver-tenable', 1, 'schema')",
            ("44444444-4444-5444-8444-000000000030",),
        )


def test_outcomes_are_insert_only_and_dated_now(items: Conn) -> None:
    items.execute(OUTCOME, ("schema", [], INTAKE))
    for statement in (
        "UPDATE silver_outcomes SET reason = 'other'",
        "DELETE FROM silver_outcomes",
        "TRUNCATE silver_outcomes",
    ):
        with refused():
            attempt(items, statement)
    with refused("dated when it is written"):
        attempt(
            items,
            "INSERT INTO silver_outcomes (received_at, item_id, flow_id, flow_version, reason, "
            "decided_at) SELECT received_at, id, 'x-silver', 1, 'late', now() + interval '1 day' "
            "FROM bronze_events WHERE id = %s",
            (INTAKE,),
        )
    with refused():
        attempt(items, OUTCOME, ("Not A Code", [], INTAKE))
    with refused():
        attempt(items, OUTCOME, ("schema", ["f"] * 51, INTAKE))


def test_a_persons_scope_sees_and_writes_nothing(items: Conn) -> None:
    items.execute(OUTCOME, ("schema", [], INTAKE))
    found = items.execute("SELECT received_at FROM bronze_events WHERE id = %s", (REQUEST,))
    row = found.fetchone()
    assert row is not None
    items.execute("SELECT set_config('vibesoar.system_scope', '', true)")
    assert items.execute("SELECT count(*) FROM silver_outcomes").fetchone() == (0,)
    with refused():
        attempt(
            items,
            "INSERT INTO silver_outcomes (received_at, item_id, flow_id, flow_version, reason) "
            "VALUES (%s, %s, 'ticketing-silver-servicenow-cmdb', 1, 'schema')",
            (row[0], REQUEST),
        )


def test_the_migration_goes_down_and_up_again(database_url: str, head: str) -> None:
    """Down to the revision before it (never assuming it is the head) and up again."""
    script = ScriptDirectory.from_config(alembic_config(database_url))
    before = script.get_revision(REVISION).down_revision
    assert isinstance(before, str)
    downgrade(before, database_url)
    assert current_revision(database_url) == before
    upgrade(database_url)
    assert current_revision(database_url) == head
