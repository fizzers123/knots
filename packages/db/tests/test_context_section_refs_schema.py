"""Migration 0028 (NB-024): ``context_sections.bronze_refs`` and ``bronze_ref_states(ids)``.

The function answers ids and states only, for ids a context section cites: ``retained``
(evidence), ``sealed`` (a ``request`` row whose hour has a seal), ``recorded`` (not sealed
yet). Rows are written by the bootstrap user unless a test switches to ``app_rw``.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg import errors, sql

from vibesoar_db.migrate import current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

TICKET = "SEC-INC-0928"
SEALED_ID = "11111111-1111-5111-8111-000000000028"
RECORDED_ID = "22222222-2222-5222-8222-000000000028"
INTAKE_ID = "33333333-3333-5333-8333-000000000028"
UNCITED_ID = "44444444-4444-5444-8444-000000000028"
MISSING_ID = "55555555-5555-5555-8555-000000000028"
HASH = "c" * 64
ITEM = (
    "INSERT INTO bronze_events (received_at, id, source_id, connector_version, request_name, "
    "transport_id, event_kind, occurred_at, payload, payload_bytes, payload_sha256, "
    "classification, step) VALUES (%s, %s, 'defender-endpoint', 3, 'machines', 'm-1', "
    "'record', %s, '{\"id\":\"m-1\"}', 12, %s, 'confidential', %s)"
)
STATES = "SELECT id::text, state FROM bronze_ref_states(%s::uuid[])"


@contextmanager
def refused(error: type[Exception]) -> Iterator[None]:
    with pytest.raises(error):
        yield


def as_role(conn: Conn, role: str) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))


def attempt(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> None:
    with conn.transaction():
        conn.execute(statement, params)


def hour(moment: datetime) -> datetime:
    return moment.replace(minute=0, second=0, microsecond=0)


@pytest.fixture
def cited(conn: Conn) -> Conn:
    """A work item whose endpoint section cites three items; one item no section cites."""
    now = datetime.now(UTC)
    earlier = hour(now) - timedelta(hours=3)
    conn.execute("INSERT INTO assignment_groups VALUES ('soc-0928', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES (%s, 'incident', 'x', 'new', 'high', 'confidential', "
        "'{}', 'soc-0928')",
        (TICKET,),
    )
    conn.execute(
        "INSERT INTO context_sections (ticket_id, kind, status, bronze_refs) VALUES "
        "(%s, 'endpoint', 'ok', %s::uuid[])",
        (TICKET, [SEALED_ID, RECORDED_ID, INTAKE_ID, MISSING_ID]),
    )
    conn.execute("SELECT bronze_ensure_partitions(%s, 2)", ((earlier - timedelta(days=1)).date(),))
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', 'cid', true), "
        "set_config('vibesoar.system_scope', 'on', true)"
    )
    conn.execute(ITEM, (earlier + timedelta(minutes=5), SEALED_ID, earlier, HASH, "request"))
    conn.execute(ITEM, (now, RECORDED_ID, now, HASH, "request"))
    conn.execute(ITEM, (now, INTAKE_ID, now, HASH, "intake"))
    conn.execute(ITEM, (now, UNCITED_ID, now, HASH, "request"))
    conn.execute(
        "INSERT INTO bronze_seals (source_id, hour, row_count, root_sha256, audit_event_id) "
        "VALUES ('defender-endpoint', %s, 1, %s, gen_random_uuid())",
        (earlier, HASH),
    )
    conn.execute(
        "SELECT set_config('vibesoar.system_scope', '', true), "
        "set_config('vibesoar.max_classification', 'confidential', true)"
    )
    return conn


def test_a_section_starts_without_refs_and_keeps_at_most_64(conn: Conn) -> None:
    conn.execute("INSERT INTO assignment_groups VALUES ('soc-0928b', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES ('SEC-INC-0929', 'incident', 'x', 'new', 'high', "
        "'internal', '{}', 'soc-0928b')"
    )
    conn.execute(
        "INSERT INTO context_sections (ticket_id, kind, status) "
        "VALUES ('SEC-INC-0929', 'endpoint', 'ok')"
    )
    row = conn.execute("SELECT bronze_refs FROM context_sections").fetchone()
    assert row == ([],)
    with refused(errors.CheckViolation):
        attempt(
            conn,
            "UPDATE context_sections SET bronze_refs = array_fill(gen_random_uuid(), ARRAY[65])",
        )
    with refused(errors.CheckViolation):
        attempt(conn, "UPDATE context_sections SET bronze_refs = ARRAY[NULL]::uuid[]")


def test_the_states_of_cited_request_items_only(cited: Conn) -> None:
    as_role(cited, "app_rw")
    found = cited.execute(
        STATES, ([SEALED_ID, RECORDED_ID, INTAKE_ID, UNCITED_ID, MISSING_ID],)
    ).fetchall()
    assert sorted(found) == [(SEALED_ID, "sealed"), (RECORDED_ID, "recorded")]
    with refused(errors.InvalidParameterValue):
        attempt(cited, "SELECT * FROM bronze_ref_states(array_fill(gen_random_uuid(), ARRAY[65]))")
    assert cited.execute("SELECT id FROM bronze_events").fetchall() == [], "RLS still holds"
    row = cited.execute("SELECT current_setting('vibesoar.bronze_owner', true)").fetchone()
    assert row is not None
    assert row[0] in ("", None), "the owner setting never outlives the function"


def test_an_evidence_copy_is_retained(cited: Conn) -> None:
    cited.execute(
        "INSERT INTO bronze_evidence (received_at, id, source_id, connector_version, "
        "request_name, transport_id, event_kind, occurred_at, payload, payload_bytes, "
        "payload_sha256, classification, step, ticket_id) SELECT received_at, id, source_id, "
        "connector_version, request_name, transport_id, event_kind, occurred_at, payload, "
        "payload_bytes, payload_sha256, classification, step, %s FROM bronze_events "
        "WHERE id = %s",
        (TICKET, RECORDED_ID),
    )
    as_role(cited, "app_rw")
    assert cited.execute(STATES, ([RECORDED_ID],)).fetchall() == [(RECORDED_ID, "retained")]


def test_only_app_rw_executes_the_function(conn: Conn) -> None:
    row = conn.execute(
        "SELECT p.prosecdef, has_function_privilege('app_rw', p.oid, 'EXECUTE'), "
        "has_function_privilege('readonly', p.oid, 'EXECUTE') FROM pg_proc p "
        "WHERE p.proname = 'bronze_ref_states'"
    ).fetchone()
    assert row == (True, True, False)


def test_0028_goes_down_to_0027_and_up_again(database_url: str, head: str) -> None:
    downgrade("0027", database_url)
    assert current_revision(database_url) == "0027"
    upgrade(database_url)
    assert current_revision(database_url) == head
