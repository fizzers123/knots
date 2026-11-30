"""Migration 0021 (LY-001): the Bronze store, its seals and the layer backends (ADR 0019).

Bronze items are insert-only (only ``shipped_at`` moves, once) and never deleted by
``app_rw``; partitions belong to the owner alone and only ``bronze_purge()`` drops them,
after copying the rows of linked signals to ``bronze_evidence``. A person reads one linked
row at a time through the raw view, never an unlinked one. Seals, conformance reports and
backend activations are append-only even for the owner; an activation needs the matching
report. Rows are written by the bootstrap user unless a check switches to ``app_rw``.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta

import psycopg
import pytest
from psycopg import errors, sql

from vibesoar_contracts.layers import REPROCESS_TRANSITIONS, ReprocessStatus
from vibesoar_db.migrate import current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

HASH = "a" * 64
CONFIG = "c" * 64
LINKED_ID = "11111111-1111-5111-8111-111111111111"
UNLINKED_ID = "22222222-2222-5222-8222-222222222222"
CID_ID = "33333333-3333-5333-8333-333333333333"
REPORT_ID = "44444444-4444-4444-8444-444444444444"
COMMIT = "9fceb02d0ae598e95dc970b74767f19372d61af8"
LAYER_TABLES = (
    "bronze_events",
    "bronze_evidence",
    "bronze_seals",
    "bronze_counters",
    "layer_conformance_reports",
    "layer_backends",
    "layer_shipments",
    "reprocess_runs",
)
NEW_COLUMNS = (
    ("shadow_runs", "recorded"),
    ("shadow_runs", "window_from"),
    ("shadow_runs", "window_to"),
    ("signal_flow_origins", "reprocessed"),
    ("decisions", "input_refs"),
    ("context_sections", "connector_version"),
)


def as_role(conn: Conn, role: str) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))


@contextmanager
def refused(error: type[Exception], match: str | None = None) -> Iterator[None]:
    with pytest.raises(error, match=match):
        yield


def attempt(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> None:
    """Run ``statement`` in a savepoint, so a refusal leaves the test transaction usable."""
    with conn.transaction():
        conn.execute(statement, params)


def system_scope(conn: Conn) -> None:
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', 'cid', true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', 'on', true)"
    )


READABLE = "SEC-INC-0901,SEC-INC-0902"
"""The work items the person reads, as ``vibesoar_api.authz.apply_row_security`` sets them."""


def person_scope(conn: Conn, clearance: str = "confidential", raw: str = "") -> None:
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', %s, true), "
        "set_config('vibesoar.system_scope', '', true), "
        "set_config('vibesoar.bronze_raw', %s, true)",
        (clearance, READABLE, raw),
    )


def utc_today() -> datetime:
    now = datetime.now(UTC)
    return datetime(now.year, now.month, now.day, tzinfo=UTC)


def bronze(
    conn: Conn,
    item_id: str,
    *,
    received_at: datetime | None = None,
    classification: str = "confidential",
    testing: bool = False,
    source: str = "defender-xdr",
    outcome: str = "emitted",
) -> None:
    payload = '{"alertId":"da637f0c1e2b"}'
    conn.execute(
        "INSERT INTO bronze_events (received_at, id, source_id, connector_version, request_name, "
        "transport_id, event_kind, occurred_at, payload, payload_bytes, payload_sha256, "
        "classification, testing, outcome, reason, step) VALUES "
        "(coalesce(%s, now()), %s, %s, 2, 'alerts', 'da637f0c1e2b', 'alert', "
        "coalesce(%s, now()) - interval '1 minute', %s, %s, %s, %s, %s, %s, %s, 'builtin')",
        (
            received_at,
            item_id,
            source,
            received_at,
            payload,
            len(payload),
            HASH,
            classification,
            testing,
            outcome,
            "schema" if outcome == "rejected" else None,
        ),
    )


@pytest.fixture
def base(conn: Conn) -> Conn:
    """A group, a confidential and a cid ticket, a linked and an unlinked signal."""
    conn.execute("INSERT INTO assignment_groups VALUES ('soc-ly', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES "
        "('SEC-INC-0901', 'incident', 'x', 'new', 'high', 'confidential', '{}', 'soc-ly'), "
        "('SEC-INC-0902', 'incident', 'y', 'new', 'high', 'cid', '{}', 'soc-ly')"
    )
    conn.execute(
        "INSERT INTO signals (id, source_id, external_id, kind, severity, title, observed_at, "
        "received_at, ticket_id, disposition, classification) VALUES "
        "(%s, 'defender-xdr', 'l1', 'alert', 'high', 't', now(), now(), 'SEC-INC-0901', "
        "'correlated', 'confidential'), "
        "(%s, 'defender-xdr', 'u1', 'alert', 'low', 't', now(), now(), NULL, 'new', "
        "'confidential'), "
        "(%s, 'dlp-gateway', 'c1', 'alert', 'high', 't', now(), now(), 'SEC-INC-0902', "
        "'correlated', 'cid')",
        (LINKED_ID, UNLINKED_ID, CID_ID),
    )
    return conn


PARTITION_WINDOW_DAYS = 8
"""Migration 0021 makes the partitions of the day it runs and of the seven days ahead."""


def partition_name(day: date) -> str:
    return f"bronze_events_p{day:%Y%m%d}"


def window(first: date) -> set[str]:
    return {partition_name(first + timedelta(days=d)) for d in range(PARTITION_WINDOW_DAYS)}


def window_made_on(parts: set[str], earliest: date, latest: date) -> date | None:
    """The latest day from ``earliest`` to ``latest`` whose whole window is in ``parts``:
    the day the last run of migration 0021 made it, between the session's migration and
    the clock now."""
    for back in range((latest - earliest).days + 1):
        day = latest - timedelta(days=back)
        if window(day) <= parts:
            return day
    return None


def server_today(conn: Conn) -> date:
    row = conn.execute("SELECT (now() AT TIME ZONE 'UTC')::date").fetchone()
    assert row is not None
    today = row[0]
    assert isinstance(today, date)
    return today


MIGRATION_DAY = date(2026, 11, 25)


@pytest.mark.parametrize("clock_ahead", [0, 1, 7])
def test_the_window_is_found_by_the_migration_day_whatever_the_clock(clock_ahead: int) -> None:
    today = MIGRATION_DAY + timedelta(days=clock_ahead)
    assert window_made_on(window(MIGRATION_DAY), MIGRATION_DAY, today) == MIGRATION_DAY


def test_a_window_short_of_a_day_or_made_before_the_migration_is_refused() -> None:
    short = window(MIGRATION_DAY) - {partition_name(MIGRATION_DAY + timedelta(days=7))}
    assert window_made_on(short, MIGRATION_DAY, MIGRATION_DAY + timedelta(days=1)) is None
    earlier = window(MIGRATION_DAY - timedelta(days=1))
    assert window_made_on(earlier, MIGRATION_DAY, MIGRATION_DAY + timedelta(days=1)) is None


def test_a_later_rerun_of_the_migration_counts_from_its_own_day() -> None:
    rerun = MIGRATION_DAY + timedelta(days=1)
    assert window_made_on(window(rerun), MIGRATION_DAY, rerun) == rerun


@pytest.mark.parametrize("clock_ahead", [0, 1])
def test_bronze_is_partitioned_by_day_seven_days_ahead(
    conn: Conn, migrated_on: date, clock_ahead: int
) -> None:
    row = conn.execute(
        "SELECT pg_get_partkeydef('bronze_events'::regclass), "
        "(SELECT attcompression FROM pg_attribute WHERE attrelid = 'bronze_events'::regclass "
        "AND attname = 'payload')"
    ).fetchone()
    assert row == ("RANGE (received_at)", "l")
    parts = {
        str(r[0])
        for r in conn.execute(
            "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
            "WHERE i.inhparent = 'bronze_events'::regclass"
        )
    }
    today = server_today(conn) + timedelta(days=clock_ahead)
    assert window_made_on(parts, migrated_on, today) is not None, sorted(parts)
    pk = conn.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'pk_bronze_events'"
    ).fetchone()
    assert pk == ("PRIMARY KEY (received_at, id)",)


def test_partitions_belong_to_the_owner_alone_with_forced_rls(conn: Conn) -> None:
    rows = conn.execute(
        "SELECT c.relname, c.relforcerowsecurity, c.relacl::text, "
        "pg_get_userbyid(c.relowner)::text FROM pg_inherits i "
        "JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = 'bronze_events'::regclass"
    ).fetchall()
    assert rows
    for _name, forced, acl, owner in rows:
        assert forced is True
        assert owner == "vibesoar_owner"
        assert "app_rw" not in str(acl)
        assert "readonly" not in str(acl)
    as_role(conn, "app_rw")
    name = str(rows[0][0])
    with refused(errors.InsufficientPrivilege):
        attempt(conn, sql.SQL("SELECT * FROM {}").format(sql.Identifier(name)).as_string(conn))


def test_bronze_has_forced_rls_and_readonly_reads_nothing(conn: Conn) -> None:
    rows = conn.execute(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
        "WHERE relname IN ('bronze_events', 'bronze_evidence') ORDER BY 1"
    ).fetchall()
    assert rows == [("bronze_events", True, True), ("bronze_evidence", True, True)]
    for table in ("bronze_events", "bronze_evidence"):
        row = conn.execute(
            "SELECT has_table_privilege('readonly', %s, 'SELECT'), "
            "has_table_privilege('app_rw', %s, 'DELETE'), "
            "has_table_privilege('app_rw', %s, 'TRUNCATE')",
            (table, table, table),
        ).fetchone()
        assert row == (False, False, False)
    others = conn.execute(
        "SELECT relname FROM pg_class WHERE relname = ANY(%s) AND relrowsecurity",
        (list(LAYER_TABLES[2:]),),
    ).fetchall()
    assert others == []


def test_app_rw_sets_shipped_at_once_and_never_changes_or_deletes_an_item(base: Conn) -> None:
    as_role(base, "app_rw")
    system_scope(base)
    bronze(base, LINKED_ID)
    base.execute("UPDATE bronze_events SET shipped_at = now() WHERE id = %s", (LINKED_ID,))
    with refused(errors.InsufficientPrivilege, match="shipped_at is set once"):
        attempt(
            base,
            "UPDATE bronze_events SET shipped_at = now() + interval '1 hour' WHERE id = %s",
            (LINKED_ID,),
        )
    for column, value in (
        ("payload", "'{}'"),
        ("payload_sha256", f"'{'b' * 64}'"),
        ("classification", "'internal'"),
        ("outcome", "'ignored'"),
        ("received_at", "now() - interval '1 day'"),
    ):
        with refused(errors.InsufficientPrivilege):
            attempt(
                base,
                f"UPDATE bronze_events SET {column} = {value} WHERE id = %s",  # noqa: S608 built from test constants
                (LINKED_ID,),
            )
    with refused(errors.InsufficientPrivilege):
        attempt(base, "DELETE FROM bronze_events WHERE id = %s", (LINKED_ID,))
    with refused(errors.InsufficientPrivilege):
        attempt(base, "TRUNCATE bronze_events")


def test_the_owner_cannot_change_or_delete_an_item_either(base: Conn) -> None:
    bronze(base, LINKED_ID)
    as_role(base, "vibesoar_owner")
    base.execute("SELECT set_config('vibesoar.bronze_owner', 'on', true)")
    with refused(errors.InsufficientPrivilege, match="never changes"):
        attempt(base, "UPDATE bronze_events SET payload = '{}' WHERE id = %s", (LINKED_ID,))
    with refused(errors.InsufficientPrivilege, match="never deleted"):
        attempt(base, "DELETE FROM bronze_events WHERE id = %s", (LINKED_ID,))
    with refused(errors.InsufficientPrivilege, match="append-only"):
        attempt(base, "TRUNCATE bronze_events")


def test_app_rw_cannot_drop_or_detach_a_partition(conn: Conn) -> None:
    name = f"bronze_events_p{utc_today():%Y%m%d}"
    as_role(conn, "app_rw")
    for statement in (
        sql.SQL("DROP TABLE {}").format(sql.Identifier(name)),
        sql.SQL("ALTER TABLE bronze_events DETACH PARTITION {}").format(sql.Identifier(name)),
        sql.SQL("TRUNCATE {}").format(sql.Identifier(name)),
    ):
        with refused(errors.InsufficientPrivilege):
            attempt(conn, statement.as_string(conn))


def test_an_item_breaks_none_of_its_rules(base: Conn) -> None:
    system_scope(base)
    good = (
        "INSERT INTO bronze_events (received_at, id, source_id, transport_id, event_kind, "
        "occurred_at, payload, payload_bytes, payload_sha256, payload_dropped, classification, "
        "outcome, reason, step, flow_id, flow_version) VALUES (now(), %s, 'defender-xdr', 't', "
        "'alert', now(), %s, %s, %s, %s, 'confidential', %s, %s, %s, %s, %s)"
    )
    attempt(base, good, (UNLINKED_ID, "{}", 2, HASH, None, "emitted", None, "flow", "f-1", 1))
    attempt(
        base, good, (CID_ID, None, 900, HASH, "budget", "rejected", "schema", "builtin", None, None)
    )
    for params, match in (
        (("{}", 3, HASH, None, "emitted", None, "builtin", None, None), "payload_bytes_exact"),
        ((None, 2, HASH, None, "emitted", None, "builtin", None, None), "dropped_has_no_payload"),
        (("{}", 2, HASH, None, "rejected", None, "builtin", None, None), "reason_when_rejected"),
        (("{}", 2, HASH, None, "rejected", "oversize", "builtin", None, None), "no_transport"),
        (("{}", 2, HASH, None, "emitted", None, "flow", None, None), "flow_step_names_the_flow"),
        (("{}", 2, HASH, None, "emitted", None, "builtin", "f-1", 1), "flow_step_names_the_flow"),
        (("{}", 2, "x", None, "emitted", None, "builtin", None, None), "payload_sha256_hex"),
        (("{}", 2, HASH, None, "kept", None, "builtin", None, None), "bronze_outcome"),
    ):
        with refused(errors.CheckViolation, match=match):
            attempt(base, good, (LINKED_ID, *params))


def test_seals_reports_and_activations_are_append_only(base: Conn) -> None:
    hour = utc_today() - timedelta(hours=5)
    base.execute(
        "INSERT INTO bronze_seals (source_id, hour, row_count, root_sha256, audit_event_id) "
        "VALUES ('defender-xdr', %s, 3, %s, gen_random_uuid())",
        (hour, HASH),
    )
    _report(base)
    _activation(base)
    as_role(base, "app_rw")
    for table in ("bronze_seals", "layer_conformance_reports", "layer_backends"):
        for statement in (
            f"UPDATE {table} SET {_some_column(table)}",  # noqa: S608 built from test constants
            f"DELETE FROM {table}",  # noqa: S608 built from test constants
            f"TRUNCATE {table}",
        ):
            with refused(errors.InsufficientPrivilege):
                attempt(base, statement)
    base.execute(
        "INSERT INTO bronze_seals (source_id, hour, row_count, root_sha256, audit_event_id) "
        "VALUES ('sentinel', %s, 0, %s, gen_random_uuid())",
        (hour, HASH),
    )
    base.execute("RESET ROLE")
    as_role(base, "vibesoar_owner")
    for table in ("bronze_seals", "layer_conformance_reports", "layer_backends"):
        with refused(errors.InsufficientPrivilege, match="append-only"):
            attempt(base, f"UPDATE {table} SET {_some_column(table)}")  # noqa: S608 built from test constants
        with refused(errors.InsufficientPrivilege, match="append-only"):
            attempt(base, f"DELETE FROM {table}")  # noqa: S608 built from test constants


def _some_column(table: str) -> str:
    return {
        "bronze_seals": "row_count = 4",
        "layer_conformance_reports": "passed = true",
        "layer_backends": "reason = 'changed'",
    }[table]


def test_a_seal_covers_a_whole_hour_after_it_ended(conn: Conn) -> None:
    statement = (
        "INSERT INTO bronze_seals (source_id, hour, row_count, root_sha256, sealed_at, "
        "audit_event_id) VALUES ('defender-xdr', %s, 1, %s, %s, gen_random_uuid())"
    )
    hour = utc_today() - timedelta(hours=3)
    with refused(errors.CheckViolation, match="whole_hour"):
        attempt(conn, statement, (hour + timedelta(minutes=5), HASH, hour + timedelta(hours=2)))
    with refused(errors.CheckViolation, match="after_the_hour"):
        attempt(conn, statement, (hour, HASH, hour + timedelta(minutes=30)))


def test_counters_never_go_down(conn: Conn) -> None:
    hour = utc_today()
    as_role(conn, "app_rw")
    conn.execute(
        "INSERT INTO bronze_counters (source_id, hour, stored, bytes) "
        "VALUES ('defender-xdr', %s, 5, 500)",
        (hour,),
    )
    conn.execute("UPDATE bronze_counters SET stored = 7, bytes = 700, shipped = 2")
    with refused(errors.InsufficientPrivilege, match="never go down"):
        attempt(conn, "UPDATE bronze_counters SET stored = 6")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "DELETE FROM bronze_counters")


def _visible(conn: Conn) -> set[str]:
    return {str(r[0]) for r in conn.execute("SELECT id FROM bronze_events")}


def test_a_person_reads_one_linked_item_through_the_raw_view_only(base: Conn) -> None:
    system_scope(base)
    for item in (LINKED_ID, UNLINKED_ID):
        bronze(base, item)
    bronze(base, CID_ID, classification="cid", source="dlp-gateway")
    as_role(base, "app_rw")
    system_scope(base)
    assert _visible(base) == {LINKED_ID, UNLINKED_ID, CID_ID}
    person_scope(base)
    assert _visible(base) == set()
    person_scope(base, raw=LINKED_ID)
    assert _visible(base) == {LINKED_ID}
    person_scope(base, raw=UNLINKED_ID)
    assert _visible(base) == set(), "an unlinked item is never readable by a person"
    person_scope(base, raw=CID_ID)
    assert _visible(base) == set(), "a cid item needs cid clearance"
    person_scope(base, clearance="cid", raw=CID_ID)
    assert _visible(base) == {CID_ID}
    person_scope(base, raw=LINKED_ID)
    with refused(errors.InsufficientPrivilege):
        attempt(
            base,
            "INSERT INTO bronze_events (received_at, id, source_id, transport_id, event_kind, "
            "occurred_at, payload, payload_bytes, payload_sha256, classification, outcome, step) "
            "VALUES (now(), gen_random_uuid(), 'x-src', 't', 'k', now(), '{}', 2, %s, "
            "'internal', 'emitted', 'builtin')",
            (HASH,),
        )


def test_the_raw_setting_gives_the_owner_and_readonly_nothing(base: Conn) -> None:
    system_scope(base)
    bronze(base, LINKED_ID)
    as_role(base, "vibesoar_owner")
    person_scope(base, clearance="cid", raw=LINKED_ID)
    assert _visible(base) == set()
    base.execute("RESET ROLE")
    as_role(base, "readonly")
    with refused(errors.InsufficientPrivilege):
        attempt(base, "SELECT id FROM bronze_events")


def test_bronze_stats_counts_without_system_scope_and_without_canaries(base: Conn) -> None:
    bronze(base, LINKED_ID)
    bronze(base, UNLINKED_ID, outcome="rejected")
    bronze(base, CID_ID, testing=True)
    as_role(base, "app_rw")
    person_scope(base)
    rows = base.execute(
        "SELECT source_id, items, emitted, rejected, bytes FROM bronze_stats(%s, %s)",
        (utc_today() - timedelta(days=1), utc_today() + timedelta(days=2)),
    ).fetchall()
    assert rows == [("defender-xdr", 2, 1, 1, 52)]
    assert _visible(base) == set(), "the function's setting ends with it"
    with refused(errors.InvalidParameterValue):
        attempt(base, "SELECT * FROM bronze_stats(now(), now() + interval '93 days')")


def test_bronze_lineage_returns_metadata_of_linked_items_only(base: Conn) -> None:
    bronze(base, LINKED_ID)
    bronze(base, UNLINKED_ID)
    as_role(base, "app_rw")
    person_scope(base)
    rows = base.execute(
        "SELECT id::text, source_id, connector_version, outcome, payload_sha256, sealed, held_at "
        "FROM bronze_lineage(%s::uuid[])",
        ([LINKED_ID, UNLINKED_ID],),
    ).fetchall()
    assert rows == [(LINKED_ID, "defender-xdr", 2, "emitted", HASH, False, None)]
    columns = {
        str(r[0])
        for r in base.execute(
            "SELECT unnest(proargnames) FROM pg_proc WHERE proname = 'bronze_lineage'"
        )
    }
    assert columns.isdisjoint({"payload", "transport_id", "entity_ids"})
    with refused(errors.InvalidParameterValue):
        attempt(
            base,
            "SELECT * FROM bronze_lineage(array_fill(gen_random_uuid(), ARRAY[501]))",
        )


def test_bronze_purge_keeps_linked_rows_in_bronze_evidence(base: Conn) -> None:
    day = utc_today() - timedelta(days=20)
    name = f"bronze_events_p{day:%Y%m%d}"
    as_role(base, "app_rw")
    assert base.execute("SELECT bronze_ensure_partitions(%s, 1)", (day.date(),)).fetchone() == (1,)
    system_scope(base)
    noon = day + timedelta(hours=12)
    bronze(base, LINKED_ID, received_at=noon)
    bronze(base, UNLINKED_ID, received_at=noon)
    bronze(base, CID_ID, received_at=noon, classification="cid", source="dlp-gateway")
    person_scope(base)
    rows = base.execute(
        "SELECT source_id, day, purged, evidence FROM bronze_purge(%s) ORDER BY 1",
        (utc_today() - timedelta(days=14),),
    ).fetchall()
    assert rows == [("defender-xdr", day.date(), 2, 1), ("dlp-gateway", day.date(), 1, 1)]
    assert base.execute("SELECT to_regclass(%s)", (name,)).fetchone() == (None,)
    system_scope(base)
    kept = base.execute(
        "SELECT id::text, ticket_id, payload_sha256 FROM bronze_evidence ORDER BY ticket_id"
    ).fetchall()
    assert kept == [(LINKED_ID, "SEC-INC-0901", HASH), (CID_ID, "SEC-INC-0902", HASH)]
    assert _visible(base) == set()
    with refused(errors.InsufficientPrivilege):
        attempt(base, "UPDATE bronze_evidence SET held_at = now()")
    with refused(errors.InsufficientPrivilege):
        attempt(base, "DELETE FROM bronze_evidence")
    person_scope(base, raw=LINKED_ID)
    assert {str(r[0]) for r in base.execute("SELECT id FROM bronze_evidence")} == {LINKED_ID}
    person_scope(base, raw=CID_ID)
    assert {str(r[0]) for r in base.execute("SELECT id FROM bronze_evidence")} == set()


def test_bronze_purge_drops_canary_rows_after_two_days_and_keeps_the_bounds(base: Conn) -> None:
    day = utc_today() - timedelta(days=3)
    as_role(base, "app_rw")
    base.execute("SELECT bronze_ensure_partitions(%s, 1)", (day.date(),))
    system_scope(base)
    bronze(base, UNLINKED_ID, received_at=day + timedelta(hours=1), testing=True)
    bronze(base, LINKED_ID, received_at=day + timedelta(hours=2))
    rows = base.execute(
        "SELECT source_id, testing FROM bronze_purge(%s, %s)",
        (day - timedelta(days=1), utc_today() - timedelta(days=2)),
    ).fetchall()
    assert rows == [("defender-xdr", 1)]
    assert _visible(base) == {LINKED_ID}
    for before, testing_before in (
        (datetime.now(UTC), None),
        (datetime.now(UTC) - timedelta(days=2), datetime.now(UTC) - timedelta(days=1)),
    ):
        with refused(errors.InvalidParameterValue):
            attempt(base, "SELECT * FROM bronze_purge(%s, %s)", (before, testing_before))
    for start, days in ((utc_today().date() - timedelta(days=91), 1), (utc_today().date(), 9)):
        with refused(errors.InvalidParameterValue):
            attempt(base, "SELECT bronze_ensure_partitions(%s, %s)", (start, days))


def test_the_functions_are_for_app_rw_only(conn: Conn) -> None:
    rows = conn.execute(
        "SELECT p.proname, p.prosecdef, has_function_privilege('readonly', p.oid, 'EXECUTE'), "
        "has_function_privilege('app_rw', p.oid, 'EXECUTE') FROM pg_proc p WHERE p.proname "
        "IN ('bronze_stats', 'bronze_lineage', 'bronze_purge', 'bronze_ensure_partitions') "
        "ORDER BY 1"
    ).fetchall()
    assert [r[0] for r in rows] == [
        "bronze_ensure_partitions",
        "bronze_lineage",
        "bronze_purge",
        "bronze_stats",
    ]
    assert all(r[1:] == (True, False, True) for r in rows)


def _report(conn: Conn, **changes: object) -> None:
    values: dict[str, object] = {
        "id": REPORT_ID,
        "backend_id": "databricks",
        "adapter_version": "1.0.0",
        "configuration_sha256": CONFIG,
        "environment": "deployment",
        "cases": "[" + ",".join(['{"case": "x", "passed": true}'] * 10) + "]",
        "passed": True,
        "ran_at": datetime.now(UTC) - timedelta(hours=1),
        "report_sha256": HASH,
        "key_id": "knots-checkpoint-2026",
        "signature": "c2lnbmF0dXJl",
        "signature_verified": True,
        "uploaded_by": "admin1",
        **changes,
    }
    names = sql.SQL(", ").join(sql.Identifier(k) for k in values)
    marks = sql.SQL(", ").join(sql.Placeholder() for _ in values)
    conn.execute(
        sql.SQL("INSERT INTO layer_conformance_reports ({}) VALUES ({})").format(names, marks),
        list(values.values()),
    )


ACTIVATE = (
    "INSERT INTO layer_backends (backend_id, kind, adapter_version, instance_id, "
    "configuration_sha256, conformance_report_id, actor_id, requested_by, owner_approved_by, "
    "owner_approval_id, justification) VALUES (%s, 'activate', %s, 'databricks-lakehouse', "
    "%s, %s, %s, 'admin1', %s, gen_random_uuid(), "
    "'Lakehouse copy for the SOC; outsourcing assessment in bank change CHG-48293.')"
)


def _activation(conn: Conn) -> None:
    conn.execute(ACTIVATE, ("databricks", "1.0.0", CONFIG, REPORT_ID, "admin2", "lmeier"))


def test_an_activation_needs_its_report_and_four_eyes(conn: Conn) -> None:
    _report(conn)
    _report(
        conn,
        id="55555555-5555-4555-8555-555555555555",
        report_sha256="d" * 64,
        passed=False,
        cases="[" + ",".join(['{"case": "x", "passed": false}'] * 10) + "]",
    )
    as_role(conn, "app_rw")
    for params, error in (
        (("databricks", "1.0.1", CONFIG, REPORT_ID, "admin2", "lmeier"), errors.CheckViolation),
        (("databricks", "1.0.0", "e" * 64, REPORT_ID, "admin2", "lmeier"), errors.CheckViolation),
        (("other-lake", "1.0.0", CONFIG, REPORT_ID, "admin2", "lmeier"), errors.CheckViolation),
        (
            (
                "databricks",
                "1.0.0",
                CONFIG,
                "55555555-5555-4555-8555-555555555555",
                "admin2",
                "lmeier",
            ),
            errors.CheckViolation,
        ),
        (("databricks", "1.0.0", CONFIG, REPORT_ID, "admin1", "lmeier"), errors.CheckViolation),
        (("databricks", "1.0.0", CONFIG, REPORT_ID, "admin2", "admin2"), errors.CheckViolation),
        (("builtin", "1.0.0", CONFIG, REPORT_ID, "admin2", "lmeier"), errors.CheckViolation),
    ):
        with refused(error):
            attempt(conn, ACTIVATE, params)
    _activation(conn)
    conn.execute(
        "INSERT INTO layer_backends (backend_id, kind, actor_id, reason) "
        "VALUES ('databricks', 'deactivate', 'admin1', 'Reconciliation mismatch.')"
    )
    with refused(errors.CheckViolation, match="deactivation_has_reason"):
        attempt(
            conn,
            "INSERT INTO layer_backends (backend_id, kind, actor_id) "
            "VALUES ('databricks', 'deactivate', 'admin1')",
        )
    conn.execute("RESET ROLE")
    with refused(errors.CheckViolation, match="passed_when_all_passed"):
        failed_case = '[{"passed": false}' + ',{"passed": true}' * 9 + "]"
        with conn.transaction():
            _report(
                conn,
                id="66666666-6666-4666-8666-666666666666",
                report_sha256="f" * 64,
                cases=failed_case,
            )


def test_a_shipment_is_reconciled_once(conn: Conn) -> None:
    first, last = LINKED_ID, UNLINKED_ID
    as_role(conn, "app_rw")
    conn.execute(
        "INSERT INTO layer_shipments (backend_id, source_id, file_name, first_id, last_id, rows, "
        "sha256) VALUES ('databricks', 'defender-xdr', %s, %s, %s, 10, %s)",
        (f"{first}-{last}-{HASH}.ndjson.gz", first, last, HASH),
    )
    with refused(errors.UniqueViolation):
        attempt(
            conn,
            "INSERT INTO layer_shipments (backend_id, source_id, file_name, first_id, last_id, "
            "rows, sha256) VALUES ('databricks', 'defender-xdr', %s, %s, %s, 10, %s)",
            (f"{first}-{last}-{HASH}.ndjson.gz", first, last, HASH),
        )
    conn.execute("UPDATE layer_shipments SET reconciled_at = now(), reconciled_rows = 10")
    with refused(errors.InsufficientPrivilege, match="written once"):
        attempt(conn, "UPDATE layer_shipments SET reconciled_rows = 9")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "UPDATE layer_shipments SET rows = 9")


def _reprocess(conn: Conn) -> str:
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('admin1', 'Platform Admin', '{platform_admin}') ON CONFLICT DO NOTHING"
    )
    conn.execute(
        "INSERT INTO flows (id, name, stage, repository_path) "
        "VALUES ('xdr-ly', 'XDR', 'normalise', 'flows/xdr-ly/')"
    )
    conn.execute(
        "INSERT INTO flow_versions (flow_id, version, commit_sha, branch, notebook_sha256, "
        "test_sha256, author_id, committed_at, status) VALUES "
        "('xdr-ly', 1, %s, 'main', %s, %s, 'admin1', now(), 'draft')",
        (COMMIT, HASH, HASH),
    )
    row = conn.execute(
        "INSERT INTO reprocess_runs (flow_id, flow_version, window_from, window_to, reason_code, "
        "justification, requested_by, status) VALUES ('xdr-ly', 1, now() - interval '3 days', "
        "now() - interval '1 day', 'vendor_schema_change', "
        "'The vendor renamed the severity field; bank change CHG-48292.', 'admin1', "
        "'requested') RETURNING id::text"
    ).fetchone()
    assert row is not None
    return str(row[0])


def test_the_requester_never_decides_a_reprocess_and_the_status_moves_forward(
    conn: Conn,
) -> None:
    run = _reprocess(conn)
    as_role(conn, "app_rw")
    with refused(errors.CheckViolation, match="four_eyes"):
        attempt(
            conn,
            "UPDATE reprocess_runs SET status = 'approved', decided_by = 'admin1', "
            "decided_at = now() WHERE id = %s",
            (run,),
        )
    with refused(errors.CheckViolation, match="cannot become"):
        attempt(
            conn,
            "UPDATE reprocess_runs SET status = 'finished', decided_by = 'pfrei', "
            "decided_at = now(), started_at = now(), ended_at = now() WHERE id = %s",
            (run,),
        )
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "UPDATE reprocess_runs SET window_from = now() WHERE id = %s", (run,))
    conn.execute(
        "UPDATE reprocess_runs SET status = 'approved', decided_by = 'pfrei', decided_at = now() "
        "WHERE id = %s",
        (run,),
    )
    conn.execute(
        "UPDATE reprocess_runs SET status = 'running', started_at = now(), items_selected = 20 "
        "WHERE id = %s",
        (run,),
    )
    with refused(errors.CheckViolation, match="never go down"):
        attempt(conn, "UPDATE reprocess_runs SET items_selected = 10 WHERE id = %s", (run,))
    with refused(errors.CheckViolation, match="recorded once"):
        attempt(conn, "UPDATE reprocess_runs SET decided_by = 'other' WHERE id = %s", (run,))
    conn.execute(
        "UPDATE reprocess_runs SET status = 'finished', ended_at = now(), signals_stored = 19, "
        "duplicates = 1 WHERE id = %s",
        (run,),
    )
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "DELETE FROM reprocess_runs")


def test_the_reprocess_transitions_match_the_contract(conn: Conn) -> None:
    row = conn.execute(
        "SELECT prosrc FROM pg_proc WHERE proname = 'reprocess_runs_guard'"
    ).fetchone()
    assert row is not None
    source = str(row[0])
    for status, targets in REPROCESS_TRANSITIONS.items():
        for target in ReprocessStatus:
            pair = f"('{status.value}', '{target.value}')"
            assert (pair in source) is (target in targets), pair


def test_the_new_columns_hold_their_rules(base: Conn) -> None:
    run = base.execute(
        "SELECT conname FROM pg_constraint WHERE conname IN ('ck_shadow_runs_recorded_window', "
        "'ck_decisions_input_refs_ids', 'ck_context_sections_connector_version_positive') "
        "ORDER BY 1"
    ).fetchall()
    assert len(run) == 3
    defs = str(
        base.execute(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conname = 'ck_approvals_approval_subject_type'"
        ).fetchone()
    )
    assert "layer_backend" in defs
    with refused(errors.CheckViolation, match="input_refs"):
        attempt(
            base,
            "INSERT INTO decisions (point, subject, status, requested_at, input_refs) VALUES "
            "('ueba_user_risk', 'user:jmeier', 'pending', now(), '[1]'::jsonb)",
        )
    base.execute(
        "INSERT INTO decisions (point, subject, status, requested_at, input_refs) VALUES "
        "('ueba_user_risk', 'user:jmeier', 'pending', now(), '[\"user:jmeier\"]'::jsonb)"
    )
    with refused(errors.CheckViolation, match="connector_version_positive"):
        attempt(
            base,
            "INSERT INTO context_sections (ticket_id, kind, status, connector_version) "
            "VALUES ('SEC-INC-0901', 'endpoint', 'ok', 0)",
        )
    flags = base.execute(
        "SELECT column_default FROM information_schema.columns WHERE table_name IN "
        "('shadow_runs', 'signal_flow_origins') AND column_name IN ('recorded', 'reprocessed')"
    ).fetchall()
    assert flags == [("false",), ("false",)]


def _counts(dsn: str) -> tuple[object, object, object]:
    with psycopg.connect(dsn) as conn:
        tables = conn.execute(
            "SELECT count(*) FROM pg_class WHERE relname = ANY(%s) "
            "AND relnamespace = 'public'::regnamespace",
            (list(LAYER_TABLES),),
        ).fetchone()
        columns = conn.execute(
            "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' "
            "AND table_name || '.' || column_name = ANY(%s)",
            ([f"{table}.{column}" for table, column in NEW_COLUMNS],),
        ).fetchone()
        parts = conn.execute(
            "SELECT count(*) FROM pg_class WHERE relname ~ '^bronze_events_p[0-9]{8}$'"
        ).fetchone()
    assert tables is not None
    assert columns is not None
    assert parts is not None
    return tables[0], columns[0], parts[0]


def test_0021_downgrades_and_upgrades_again(database_url: str) -> None:
    dsn = database_url.replace("postgresql+psycopg://", "postgresql://")
    downgrade("0020", database_url)
    try:
        assert current_revision(database_url) == "0020"
        assert _counts(dsn) == (0, 0, 0)
        upgrade(database_url, "0021")
        assert current_revision(database_url) == "0021"
        tables, columns, parts = _counts(dsn)
        assert (tables, columns) == (len(LAYER_TABLES), len(NEW_COLUMNS))
        assert isinstance(parts, int)
        assert parts >= 8
    finally:
        upgrade(database_url)
