"""Migration 0027 (NB-002): Bronze sealed by the broker, the outcomes, kernels, records and
the capability switch (ADR 0021, ND3 to ND13).

``app_rw`` never updates or deletes ``bronze_outcomes``, ``capability_switches`` or
``gold_equivalence_runs``, never changes a content column of ``bronze_events`` and never
sets an outcome on a row the broker sealed. Rows are written by the bootstrap user unless
a test switches to ``app_rw``.
"""

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg import errors, sql
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from vibesoar_contracts.layers import BROKER_STEPS, BronzeStep
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_db.migrate import current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

HASH = "a" * 64
OTHER_HASH = "b" * 64
JUST_BELOW_0041 = "0040"
"""The downgrade target below 0041, whatever the head is."""
LINKED_ID = "11111111-1111-5111-8111-111111111111"
UNLINKED_ID = "22222222-2222-5222-8222-222222222222"
SHADOW_ID = "33333333-3333-5333-8333-333333333333"
REQUEST_ID = "44444444-4444-5444-8444-444444444444"
LEGACY_ID = "55555555-5555-5555-8555-555555555555"
CALL_ID = "66666666-6666-4666-8666-666666666666"
RUN_ID = "77777777-7777-4777-8777-777777777777"
JUSTIFICATION = "Detection Gold equals the legacy consumers on the demo world, CHG-48300."
NEW_TABLES = (
    "bronze_outcomes",
    "kernel_leases",
    "kernel_calls",
    "silver_records",
    "gold_records",
    "gold_equivalence_runs",
    "capability_switches",
)
FORCED = ("bronze_outcomes", "kernel_calls", "silver_records", "gold_records")
INSERT_ONLY = ("bronze_outcomes", "capability_switches", "gold_equivalence_runs")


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


def person_scope(
    conn: Conn, clearance: str = "confidential", raw: str = "", call: str = "", topics: str = ""
) -> None:
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', 'SEC-INC-0911', true), "
        "set_config('vibesoar.system_scope', '', true), "
        "set_config('vibesoar.bronze_raw', %s, true), "
        "set_config('vibesoar.kernel_call', %s, true), "
        "set_config('vibesoar.need_to_know', %s, true)",
        (clearance, raw, call, topics),
    )


def utc_today() -> datetime:
    now = datetime.now(UTC)
    return datetime(now.year, now.month, now.day, tzinfo=UTC)


ITEM = (
    "INSERT INTO bronze_events (received_at, id, source_id, connector_version, request_name, "
    "transport_id, event_kind, occurred_at, payload, payload_bytes, payload_sha256, "
    "payload_dropped, classification, testing, outcome, reason, step) VALUES "
    "(coalesce(%s, now()), %s, 'defender-endpoint', 3, %s, 'da637f0c1e2b', 'alert', "
    "now() - interval '1 minute', %s, %s, %s, %s, 'confidential', %s, %s, %s, %s)"
)
PAYLOAD = '{"alertId":"da637f0c1e2b"}'


def item(
    conn: Conn,
    item_id: str,
    *,
    step: str = "intake",
    outcome: str | None = None,
    reason: str | None = None,
    payload: str | None = PAYLOAD,
    dropped: str | None = None,
    request: str | None = "alerts",
    received_at: datetime | None = None,
    testing: bool = False,
) -> None:
    size = len(payload) if payload is not None else 900
    conn.execute(
        ITEM,
        (
            received_at,
            item_id,
            request,
            payload,
            size,
            HASH,
            dropped,
            testing,
            outcome,
            reason,
            step,
        ),
    )


def variant(conn: Conn, item_id: str, fields: Mapping[str, str | None]) -> None:
    """An ``intake`` row with ``fields`` changed (``step``, ``outcome``, ``reason``,
    ``payload``, ``dropped``, ``request``)."""
    row: dict[str, str | None] = {
        "step": "intake",
        "outcome": None,
        "reason": None,
        "payload": PAYLOAD,
        "dropped": None,
        "request": "alerts",
        **fields,
    }
    payload = row["payload"]
    conn.execute(
        ITEM,
        (
            None,
            item_id,
            row["request"],
            payload,
            len(payload) if payload is not None else 900,
            HASH,
            row["dropped"],
            False,
            row["outcome"],
            row["reason"],
            row["step"],
        ),
    )


OUTCOME = (
    "INSERT INTO bronze_outcomes (received_at, item_id, outcome, reason, step, flow_id, "
    "flow_version) SELECT received_at, id, %s, %s, %s, %s, %s FROM bronze_events WHERE id = %s"
)


def outcome(
    conn: Conn,
    item_id: str,
    value: str = "emitted",
    *,
    reason: str | None = None,
    step: str = "flow",
    flow: tuple[str, int] | None = ("defender-endpoint", 2),
) -> None:
    flow_id, flow_version = flow if flow is not None else (None, None)
    conn.execute(OUTCOME, (value, reason, step, flow_id, flow_version, item_id))


@pytest.fixture
def base(conn: Conn) -> Conn:
    """A work item with a linked signal, and an unlinked signal."""
    conn.execute("INSERT INTO assignment_groups VALUES ('soc-nb', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES "
        "('SEC-INC-0911', 'incident', 'x', 'new', 'high', 'confidential', '{}', 'soc-nb')"
    )
    conn.execute(
        "INSERT INTO signals (id, source_id, external_id, kind, severity, title, observed_at, "
        "received_at, ticket_id, disposition, classification) VALUES "
        "(%s, 'defender-endpoint', 'l1', 'alert', 'high', 't', now(), now(), 'SEC-INC-0911', "
        "'correlated', 'confidential'), "
        "(%s, 'defender-endpoint', 'u1', 'alert', 'low', 't', now(), now(), NULL, 'new', "
        "'confidential')",
        (LINKED_ID, UNLINKED_ID),
    )
    return conn


def test_the_new_tables_have_their_row_security_and_grants(conn: Conn) -> None:
    rows = {
        str(r[0]): (bool(r[1]), bool(r[2]))
        for r in conn.execute(
            "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
            "WHERE relname = ANY(%s)",
            (list(NEW_TABLES),),
        )
    }
    assert set(rows) == set(NEW_TABLES)
    for table in NEW_TABLES:
        assert rows[table] == ((True, True) if table in FORCED else (False, False)), table
    for table in INSERT_ONLY:
        row = conn.execute(
            "SELECT has_table_privilege('app_rw', %s, 'SELECT'), "
            "has_table_privilege('app_rw', %s, 'INSERT'), "
            "has_any_column_privilege('app_rw', %s, 'UPDATE'), "
            "has_table_privilege('app_rw', %s, 'DELETE'), "
            "has_table_privilege('app_rw', %s, 'TRUNCATE')",
            (table, table, table, table, table),
        ).fetchone()
        assert row == (True, True, False, False, False), table
    for table in FORCED:
        row = conn.execute(
            "SELECT has_table_privilege('readonly', %s, 'SELECT')", (table,)
        ).fetchone()
        assert row == (False,), table
    for table in ("silver_records", "gold_records"):
        row = conn.execute(
            "SELECT has_table_privilege('app_rw', %s, 'DELETE'), "
            "has_column_privilege('app_rw', %s, 'dataset', 'UPDATE'), "
            "has_column_privilege('app_rw', %s, 'record_key', 'UPDATE'), "
            "has_column_privilege('app_rw', %s, 'record', 'UPDATE')",
            (table, table, table, table),
        ).fetchone()
        assert row == (False, False, False, True), table


def test_the_broker_steps_match_the_contract(conn: Conn) -> None:
    for table in ("bronze_events", "bronze_evidence"):
        definition = conn.execute(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = %s",
            (f"ck_{table}_broker_row_has_no_outcome",),
        ).fetchone()
        assert definition is not None
        assert all(f"'{step.value}'" in str(definition[0]) for step in BROKER_STEPS)
        assert BronzeStep.FLOW.value not in str(definition[0])
    kinds = conn.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = "
        "'ck_flows_notebook_kind_of_a_flow'"
    ).fetchone()
    assert kinds is not None
    flow_kinds = {NotebookKind.SILVER, NotebookKind.GOLD, NotebookKind.DECIDE, NotebookKind.ENRICH}
    for kind in NotebookKind:
        assert (f"'{kind.value}'" in str(kinds[0])) is (kind in flow_kinds), kind


def test_a_broker_row_has_no_outcome_and_a_legacy_row_keeps_one(base: Conn) -> None:
    item(base, LINKED_ID)
    item(base, REQUEST_ID, step="request", request="advanced_hunting")
    item(base, SHADOW_ID, step="shadow")
    item(base, LEGACY_ID, step="builtin", outcome="emitted", request=None)
    for params, match in (
        ({"outcome": "emitted"}, "broker_row_has_no_outcome"),
        ({"step": "builtin"}, "broker_row_has_no_outcome"),
        ({"request": None}, "broker_row_names_its_request"),
        ({"reason": "schema"}, "reason_when_rejected"),
        ({"reason": "oversize"}, "no_transport_rejects"),
        ({"payload": None, "dropped": "budget", "reason": "too_deep"}, "no_transport_rejects"),
        ({"step": "builtin", "outcome": "rejected", "reason": "oversize"}, "no_transport"),
        ({"step": "builtin", "outcome": "emitted", "payload": None}, "dropped_has_no_payload"),
        ({"payload": PAYLOAD, "dropped": "budget"}, "dropped_has_no_payload"),
    ):
        with refused(errors.CheckViolation, match=match), base.transaction():
            variant(base, UNLINKED_ID, params)


def test_metadata_only_seals_carry_hash_size_and_reason_never_the_payload(base: Conn) -> None:
    item(base, LINKED_ID, payload=None)
    item(base, UNLINKED_ID, payload=None, reason="transport_schema")
    item(base, SHADOW_ID, payload=None, dropped="budget", step="shadow")
    rows = base.execute(
        "SELECT id::text, payload IS NULL, payload_bytes, payload_sha256, reason, outcome "
        "FROM bronze_events ORDER BY id"
    ).fetchall()
    assert rows == [
        (LINKED_ID, True, 900, HASH, None, None),
        (UNLINKED_ID, True, 900, HASH, "transport_schema", None),
        (SHADOW_ID, True, 900, HASH, None, None),
    ]


def test_app_rw_cannot_set_an_outcome_on_a_broker_row_or_change_its_content(base: Conn) -> None:
    as_role(base, "app_rw")
    system_scope(base)
    item(base, LINKED_ID)
    for column, value in (
        ("outcome", "'emitted'"),
        ("step", "'builtin'"),
        ("reason", "'schema'"),
        ("payload_sha256", f"'{OTHER_HASH}'"),
        ("request_name", "'other'"),
    ):
        with refused(errors.InsufficientPrivilege):
            attempt(
                base,
                f"UPDATE bronze_events SET {column} = {value} WHERE id = %s",  # noqa: S608 built from test constants
                (LINKED_ID,),
            )
    with refused(errors.InsufficientPrivilege):
        attempt(base, "DELETE FROM bronze_events WHERE id = %s", (LINKED_ID,))


def test_the_intake_writes_one_outcome_per_sealed_intake_item(base: Conn) -> None:
    item(base, REQUEST_ID, step="request")
    item(base, SHADOW_ID, step="shadow")
    item(base, LEGACY_ID, step="builtin", outcome="emitted", request=None)
    as_role(base, "app_rw")
    system_scope(base)
    item(base, LINKED_ID)
    item(base, UNLINKED_ID)
    outcome(base, LINKED_ID)
    outcome(base, UNLINKED_ID, "rejected", reason="schema", step="builtin", flow=None)
    rows = base.execute(
        "SELECT item_id::text, outcome, reason, step FROM bronze_outcomes ORDER BY item_id"
    ).fetchall()
    assert rows == [
        (LINKED_ID, "emitted", None, "flow"),
        (UNLINKED_ID, "rejected", "schema", "builtin"),
    ]
    with refused(errors.UniqueViolation):
        attempt(base, OUTCOME, ("ignored", None, "builtin", None, None, LINKED_ID))
    for item_id in (REQUEST_ID, SHADOW_ID, LEGACY_ID):
        with refused(errors.CheckViolation, match="sealed intake item"):
            attempt(base, OUTCOME, ("emitted", None, "builtin", None, None, item_id))
    with refused(errors.CheckViolation, match="sealed intake item"):
        attempt(
            base,
            "INSERT INTO bronze_outcomes (received_at, item_id, outcome, step) "
            "VALUES (now(), gen_random_uuid(), 'emitted', 'builtin')",
        )


def test_an_outcome_keeps_the_rules_of_an_outcome(base: Conn) -> None:
    item(base, LINKED_ID)
    for params, match in (
        (("emitted", None, "intake", None, None), "decided_by_a_decider"),
        (("emitted", None, "shadow", None, None), "decided_by_a_decider"),
        (("rejected", None, "builtin", None, None), "reason_when_rejected"),
        (("rejected", "oversize", "builtin", None, None), "no_transport_rejects"),
        (("emitted", None, "flow", None, None), "flow_step_names_the_flow"),
        (("emitted", None, "builtin", "defender-endpoint", 2), "flow_step_names_the_flow"),
        (("kept", None, "builtin", None, None), "bronze_outcome"),
    ):
        with refused(errors.CheckViolation, match=match):
            attempt(base, OUTCOME, (*params, LINKED_ID))
    with refused(errors.CheckViolation, match="dated when it is written"):
        attempt(
            base,
            "INSERT INTO bronze_outcomes (received_at, item_id, outcome, step, decided_at) "
            "SELECT received_at, id, 'emitted', 'builtin', now() + interval '1 hour' "
            "FROM bronze_events WHERE id = %s",
            (LINKED_ID,),
        )


def test_app_rw_and_the_owner_never_change_or_delete_an_outcome(base: Conn) -> None:
    item(base, LINKED_ID)
    outcome(base, LINKED_ID)
    as_role(base, "app_rw")
    system_scope(base)
    for statement in (
        "UPDATE bronze_outcomes SET outcome = 'ignored'",
        "DELETE FROM bronze_outcomes",
        "TRUNCATE bronze_outcomes",
    ):
        with refused(errors.InsufficientPrivilege):
            attempt(base, statement)
    base.execute("RESET ROLE")
    as_role(base, "vibesoar_owner")
    base.execute("SELECT set_config('vibesoar.bronze_owner', 'on', true)")
    with refused(errors.InsufficientPrivilege, match="append-only"):
        attempt(base, "UPDATE bronze_outcomes SET outcome = 'ignored'")
    with refused(errors.InsufficientPrivilege, match="append-only"):
        attempt(base, "TRUNCATE bronze_outcomes")
    base.execute("SELECT set_config('vibesoar.bronze_owner', '', true)")
    base.execute("DELETE FROM bronze_outcomes")
    base.execute("RESET ROLE")
    assert base.execute("SELECT count(*) FROM bronze_outcomes").fetchone() == (1,)
    with refused(errors.InsufficientPrivilege, match="never deleted"):
        attempt(base, "DELETE FROM bronze_outcomes")


def test_a_person_reads_the_outcome_of_the_item_they_may_open_only(base: Conn) -> None:
    item(base, LINKED_ID)
    item(base, UNLINKED_ID)
    outcome(base, LINKED_ID)
    outcome(base, UNLINKED_ID)
    as_role(base, "app_rw")

    def seen() -> set[str]:
        return {str(r[0]) for r in base.execute("SELECT item_id FROM bronze_outcomes")}

    system_scope(base)
    assert seen() == {LINKED_ID, UNLINKED_ID}
    person_scope(base)
    assert seen() == set()
    person_scope(base, raw=LINKED_ID)
    assert seen() == {LINKED_ID}
    person_scope(base, raw=UNLINKED_ID)
    assert seen() == set(), "the outcome of an unlinked item is never readable by a person"
    person_scope(base, raw=LINKED_ID, clearance="internal")
    assert seen() == set(), "the item's classification binds its outcome too"
    person_scope(base, raw=LINKED_ID)
    with refused(errors.InsufficientPrivilege):
        attempt(base, OUTCOME, ("emitted", None, "builtin", None, None, LINKED_ID))
    base.execute("RESET ROLE")
    as_role(base, "readonly")
    with refused(errors.InsufficientPrivilege):
        attempt(base, "SELECT item_id FROM bronze_outcomes")


def test_stats_and_lineage_read_the_outcome_of_a_broker_row(base: Conn) -> None:
    item(base, LINKED_ID)
    item(base, UNLINKED_ID)
    item(base, SHADOW_ID, step="shadow")
    item(base, LEGACY_ID, step="builtin", outcome="ignored", request=None)
    outcome(base, LINKED_ID)
    as_role(base, "app_rw")
    person_scope(base)
    stats = base.execute(
        "SELECT source_id, items, emitted, ignored, rejected FROM bronze_stats(%s, %s)",
        (utc_today() - timedelta(days=1), utc_today() + timedelta(days=2)),
    ).fetchall()
    assert stats == [("defender-endpoint", 3, 1, 1, 0)], "shadow rows count nowhere"
    awaiting = base.execute(
        "SELECT awaiting_outcome FROM bronze_stats(%s, %s)",
        (utc_today() - timedelta(days=1), utc_today() + timedelta(days=2)),
    ).fetchall()
    assert awaiting == [(1,)], "the unlinked intake item awaits its outcome"
    lineage = base.execute(
        "SELECT id::text, outcome, step, flow_id, flow_version, request_name "
        "FROM bronze_lineage(%s::uuid[])",
        ([LINKED_ID, UNLINKED_ID, SHADOW_ID],),
    ).fetchall()
    assert lineage == [(LINKED_ID, "emitted", "flow", "defender-endpoint", 2, "alerts")]
    assert base.execute("SELECT count(*) FROM bronze_outcomes").fetchone() == (0,)


def test_the_purge_takes_the_outcomes_of_its_days_and_keeps_those_of_evidence(
    base: Conn,
) -> None:
    day = utc_today() - timedelta(days=20)
    noon = day + timedelta(hours=12)
    as_role(base, "app_rw")
    base.execute("SELECT bronze_ensure_partitions(%s, 1)", (day.date(),))
    system_scope(base)
    item(base, LINKED_ID, received_at=noon)
    item(base, UNLINKED_ID, received_at=noon)
    base.execute("RESET ROLE")
    for item_id in (LINKED_ID, UNLINKED_ID):
        outcome(base, item_id, step="builtin", flow=None)
    as_role(base, "app_rw")
    person_scope(base)
    purged = base.execute(
        "SELECT source_id, purged, evidence FROM bronze_purge(%s)",
        (utc_today() - timedelta(days=14),),
    ).fetchall()
    assert purged == [("defender-endpoint", 2, 1)]
    system_scope(base)
    kept = base.execute(
        "SELECT e.id::text, e.step, e.outcome, o.outcome FROM bronze_evidence e "
        "JOIN bronze_outcomes o ON o.item_id = e.id"
    ).fetchall()
    assert kept == [(LINKED_ID, "intake", None, "emitted")]
    assert base.execute("SELECT count(*) FROM bronze_outcomes").fetchone() == (1,)
    lineage = base.execute(
        "SELECT id::text, outcome, step, held_at IS NOT NULL FROM bronze_lineage(%s::uuid[])",
        ([LINKED_ID],),
    ).fetchall()
    assert lineage == [(LINKED_ID, "emitted", "builtin", True)]
    lock = base.execute("SELECT proconfig FROM pg_proc WHERE proname = 'bronze_purge'").fetchone()
    assert lock is not None
    assert isinstance(lock[0], list)
    assert "lock_timeout=2s" in lock[0]


def test_the_purge_takes_canary_outcomes_with_their_items(base: Conn) -> None:
    day = utc_today() - timedelta(days=3)
    as_role(base, "app_rw")
    base.execute("SELECT bronze_ensure_partitions(%s, 1)", (day.date(),))
    system_scope(base)
    item(base, UNLINKED_ID, received_at=day + timedelta(hours=1), testing=True)
    base.execute("RESET ROLE")
    outcome(base, UNLINKED_ID, step="builtin", flow=None)
    as_role(base, "app_rw")
    rows = base.execute(
        "SELECT source_id, testing FROM bronze_purge(%s, %s)",
        (day - timedelta(days=1), utc_today() - timedelta(days=2)),
    ).fetchall()
    assert rows == [("defender-endpoint", 1)]
    system_scope(base)
    assert base.execute("SELECT count(*) FROM bronze_outcomes").fetchone() == (0,)


LEASE = (
    "INSERT INTO kernel_leases (kernel_id, holder, acquired_at, heartbeat_at) "
    "VALUES (%s, %s, now() - %s::interval, now() - %s::interval)"
)


def test_a_lease_moves_only_after_its_heartbeat_is_fifteen_seconds_old(conn: Conn) -> None:
    as_role(conn, "app_rw")
    conn.execute(LEASE, ("intake:defender-endpoint", "worker:knots-worker-1:7", "1 min", "3 s"))
    conn.execute(LEASE, ("gold:detection", "worker:knots-worker-1:7", "1 min", "20 s"))
    take_over = (
        "UPDATE kernel_leases SET holder = 'worker:knots-worker-2:9', acquired_at = now(), "
        "heartbeat_at = now() WHERE kernel_id = %s"
    )
    with refused(errors.LockNotAvailable, match="held"):
        attempt(conn, take_over, ("intake:defender-endpoint",))
    attempt(conn, take_over, ("gold:detection",))
    conn.execute(
        "UPDATE kernel_leases SET heartbeat_at = now() WHERE kernel_id = 'intake:defender-endpoint'"
    )
    for statement, match in (
        (
            "UPDATE kernel_leases SET heartbeat_at = now() - interval '1 hour' "
            "WHERE kernel_id = 'intake:defender-endpoint'",
            "forward",
        ),
    ):
        with refused(errors.CheckViolation, match=match):
            attempt(conn, statement)
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "UPDATE kernel_leases SET kernel_id = 'intake:sentinel'")
    with refused(errors.CheckViolation, match="kernel_id_format"):
        attempt(conn, LEASE, ("python:defender", "worker:1", "1 s", "0 s"))
    conn.execute("DELETE FROM kernel_leases WHERE kernel_id = 'gold:detection'")


CALL = (
    "INSERT INTO kernel_calls (id, kernel_id, operation, params, params_sha256, classification, "
    "submitted_by, submitted_at, deadline_at) VALUES (%s, 'requests:defender-endpoint', "
    "'query.device', '{\"entityId\": \"device:laptop-zh-0412\"}', %s, %s, 'api:knots-api-1:3', "
    "now() - %s::interval, now() + %s::interval)"
)
ANSWER = (
    "UPDATE kernel_calls SET status = %s, answered_by = %s, answered_at = now(), answer = %s, "
    "answer_refs = %s, error_code = %s WHERE id = %s"
)
HOLDER = "worker:knots-worker-1:7"


def _call(conn: Conn, call_id: str = CALL_ID, *, age: str = "0 s", wait: str = "30 s") -> None:
    conn.execute(CALL, (call_id, HASH, "confidential", age, wait))


def test_only_the_holder_answers_once_and_never_late(conn: Conn) -> None:
    as_role(conn, "app_rw")
    system_scope(conn)
    conn.execute(LEASE, ("requests:defender-endpoint", HOLDER, "1 min", "1 s"))
    _call(conn)
    late = "88888888-8888-4888-8888-888888888888"
    _call(conn, late, age="2 min", wait="-1 min")
    answer = ('{"records": []}', f'["{LINKED_ID}"]', None)
    with refused(errors.InsufficientPrivilege, match="holder"):
        attempt(conn, ANSWER, ("answered", "worker:knots-worker-2:9", *answer, CALL_ID))
    with refused(errors.CheckViolation, match="never answered late"):
        attempt(conn, ANSWER, ("answered", HOLDER, *answer, late))
    with refused(errors.CheckViolation, match="after its deadline"):
        attempt(conn, ANSWER, ("expired", None, None, "[]", None, CALL_ID))
    conn.execute(ANSWER, ("answered", HOLDER, *answer, CALL_ID))
    conn.execute(ANSWER, ("expired", None, None, "[]", None, late))
    for call_id in (CALL_ID, late):
        with refused(errors.CheckViolation, match="one status update"):
            attempt(conn, ANSWER, ("failed", HOLDER, None, "[]", "kernel_busy", call_id))
    for column in ("params", "operation", "deadline_at"):
        with refused(errors.InsufficientPrivilege):
            attempt(conn, f"UPDATE kernel_calls SET {column} = {column}")  # noqa: S608 built from test constants
    pending = "99999999-9999-4999-8999-999999999999"
    _call(conn, pending)
    with refused(errors.InsufficientPrivilege, match="never deleted"):
        attempt(conn, "DELETE FROM kernel_calls WHERE id = %s", (pending,))
    conn.execute("DELETE FROM kernel_calls WHERE id = ANY(%s::uuid[])", ([CALL_ID, late],))
    conn.execute("RESET ROLE")
    with refused(errors.InsufficientPrivilege, match="never changes"):
        attempt(conn, "UPDATE kernel_calls SET params = '{}' WHERE id = %s", (pending,))


def test_a_call_holds_the_rules_of_a_call(conn: Conn) -> None:
    system_scope(conn)
    for params, match in (
        ((CALL_ID, HASH, "confidential", "0 s", "11 min"), "deadline_bounded"),
        ((CALL_ID, HASH, "confidential", "0 s", "-1 s"), "deadline_bounded"),
        ((CALL_ID, "x", "confidential", "0 s", "30 s"), "params_sha256_hex"),
        ((CALL_ID, HASH, "secret", "0 s", "30 s"), "classification"),
    ):
        with refused(errors.CheckViolation, match=match):
            attempt(conn, CALL, params)
    _call(conn)
    conn.execute(LEASE, ("requests:defender-endpoint", HOLDER, "1 min", "1 s"))
    for status, answer, error, match in (
        ("failed", None, None, "error_when_failed"),
        ("failed", '{"records": []}', "kernel_busy", "answer_only_when_answered"),
        ("answered", None, "kernel_busy", "error_when_failed"),
    ):
        with refused(errors.CheckViolation, match=match):
            attempt(conn, ANSWER, (status, HOLDER, answer, "[]", error, CALL_ID))
    with refused(errors.CheckViolation, match="answer_refs_ids"):
        attempt(conn, ANSWER, ("answered", HOLDER, "{}", "[1]", None, CALL_ID))


def test_a_person_submits_within_clearance_and_reads_back_only_their_call(conn: Conn) -> None:
    as_role(conn, "app_rw")
    other = "88888888-8888-4888-8888-888888888888"
    person_scope(conn, call=CALL_ID)
    _call(conn)
    with refused(errors.InsufficientPrivilege):
        attempt(conn, CALL, (other, HASH, "cid", "0 s", "30 s"))
    system_scope(conn)
    _call(conn, other)
    person_scope(conn, call=CALL_ID)
    assert [str(r[0]) for r in conn.execute("SELECT id FROM kernel_calls")] == [CALL_ID]
    person_scope(conn)
    assert conn.execute("SELECT id FROM kernel_calls").fetchall() == []
    person_scope(conn, call=CALL_ID)
    conn.execute(ANSWER, ("expired", None, None, "[]", None, CALL_ID))
    row = conn.execute("SELECT status FROM kernel_calls WHERE id = %s", (CALL_ID,)).fetchone()
    assert row == ("pending",), "a person never sets a call's status"
    conn.execute("RESET ROLE")
    as_role(conn, "readonly")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "SELECT id FROM kernel_calls")


def test_calls_and_answers_notify_with_ids_only(database_url: str) -> None:
    dsn = make_url(database_url).set(drivername="postgresql").render_as_string(False)
    with (
        psycopg.connect(dsn, autocommit=True) as listener,
        psycopg.connect(dsn, autocommit=True) as writer,
    ):
        listener.execute("LISTEN knots_kernel_calls")
        listener.execute("LISTEN knots_kernel_answers")
        system_scope_sql = "SET vibesoar.system_scope = 'on'"
        writer.execute(system_scope_sql)
        writer.execute(
            CALL.replace("now() + %s::interval", "now() - %s::interval"),
            (CALL_ID, HASH, "internal", "2 min", "1 min"),
        )
        writer.execute(ANSWER, ("expired", None, None, "[]", None, CALL_ID))
        writer.execute("DELETE FROM kernel_calls WHERE id = %s", (CALL_ID,))
        got = [(n.channel, n.payload) for n in listener.notifies(timeout=2.0, stop_after=2)]
    assert got == [
        ("knots_kernel_calls", "requests:defender-endpoint"),
        ("knots_kernel_answers", CALL_ID),
    ]


RECORD = (
    "INSERT INTO gold_records (capability, dataset, record_key, record, record_sha256, "
    "classification, need_to_know, notebook_id, notebook_version, observed_at) VALUES "
    '(%s, %s, %s, \'{"userId": "user:example"}\', %s, %s, %s, %s, 3, now())'
)


def _record(
    conn: Conn,
    key: str,
    classification: str = "confidential",
    topic: str | None = None,
    capability: str = "ueba",
) -> None:
    conn.execute(
        RECORD,
        (capability, "user_activity", key, HASH, classification, topic, f"{capability}/gold"),
    )


def test_records_are_read_within_clearance_and_need_to_know(conn: Conn) -> None:
    as_role(conn, "app_rw")
    system_scope(conn)
    _record(conn, "user:a")
    _record(conn, "user:b", "cid")
    _record(conn, "user:c", topic="hr")
    conn.execute(
        "INSERT INTO silver_records (dataset, record_key, record, record_sha256, "
        "classification, notebook_id, notebook_version, observed_at) VALUES "
        "('sign_ins', 'user:a', '{}', %s, 'internal', 'identity/silver-entra-id', 1, now())",
        (HASH,),
    )

    def seen(table: str = "gold_records") -> set[str]:
        return {str(r[0]) for r in conn.execute(f"SELECT record_key FROM {table}")}  # noqa: S608 built from test constants

    assert seen() == {"user:a", "user:b", "user:c"}
    person_scope(conn)
    assert seen() == {"user:a"}
    assert seen("silver_records") == {"user:a"}
    person_scope(conn, clearance="cid")
    assert seen() == {"user:a", "user:b"}
    person_scope(conn, topics="hr,finance")
    assert seen() == {"user:a", "user:c"}
    person_scope(conn, clearance="internal", topics="hr")
    assert seen() == set()
    with refused(errors.InsufficientPrivilege):
        attempt(
            conn, RECORD, ("ueba", "user_activity", "user:d", HASH, "internal", None, "ueba/gold")
        )
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "DELETE FROM gold_records")
    conn.execute("RESET ROLE")
    as_role(conn, "readonly")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "SELECT record_key FROM silver_records")


def test_an_upsert_writes_the_next_version_and_never_lowers_the_classification(
    conn: Conn,
) -> None:
    as_role(conn, "app_rw")
    system_scope(conn)
    _record(conn, "user:a", topic="hr")
    upsert = (
        "UPDATE gold_records SET record = '{}', record_sha256 = %s, version = %s, "
        "classification = %s, need_to_know = %s, written_at = now() WHERE record_key = 'user:a'"
    )
    conn.execute(upsert, (OTHER_HASH, 2, "cid", "hr"))
    for params, match in (
        ((HASH, 2, "cid", "hr"), "next version"),
        ((HASH, 4, "cid", "hr"), "next version"),
        ((HASH, 3, "confidential", "hr"), "never lowered"),
        ((HASH, 3, "cid", None), "never lowered"),
        ((HASH, 3, "cid", "finance"), "never lowered"),
    ):
        with refused(errors.CheckViolation, match=match):
            attempt(conn, upsert, params)
    for column, value in (("dataset", "'other'"), ("record_key", "'user:b'")):
        with refused(errors.InsufficientPrivilege):
            attempt(conn, f"UPDATE gold_records SET {column} = {value}")  # noqa: S608 built from test constants
    for record, match in (
        (("orchestration", "x_y", "k", HASH, "internal", None, "orchestration/gold"), "has_gold"),
        (("ueba", "Bad", "k", HASH, "internal", None, "ueba/gold"), "dataset_format"),
        (("ueba", "x_y", "k", HASH, "internal", "HR", "ueba/gold"), "need_to_know_format"),
        (("ueba", "x_y", "k", HASH, "internal", None, "ueba/../gold"), "notebook_id_format"),
    ):
        with refused(errors.CheckViolation, match=match):
            attempt(conn, RECORD, record)
    with refused(errors.UniqueViolation):
        attempt(conn, RECORD, ("ueba", "user_activity", "user:a", HASH, "cid", "hr", "ueba/gold"))


RUN = (
    "INSERT INTO gold_equivalence_runs (id, capability, gold_version, requested_by, "
    "justification, started_at, ended_at, status, consumers, compared, differing, "
    "differing_consumers) VALUES (%s, %s, 2, %s, %s, now() - %s::interval - interval '5 min', "
    'now() - %s::interval, %s, \'["correlation", "routing"]\', %s, %s, %s)'
)
SWITCH = (
    "INSERT INTO capability_switches (capability, mode, gold_version, equivalence_run_id, "
    "justification, switched_by) VALUES (%s, %s, %s, %s, %s, %s)"
)


def _run(
    conn: Conn,
    run_id: str = RUN_ID,
    *,
    capability: str = "detection",
    by: str = "admin1",
    age: str = "1 hour",
    status: str = "passed",
    differing: tuple[int, str] = (0, "[]"),
) -> None:
    conn.execute(RUN, (run_id, capability, by, JUSTIFICATION, age, age, status, 40, *differing))


def test_a_switch_to_gold_needs_a_recent_passing_run_requested_by_another(conn: Conn) -> None:
    as_role(conn, "app_rw")
    stale = "88888888-8888-4888-8888-888888888888"
    failed = "99999999-9999-4999-8999-999999999999"
    _run(conn)
    _run(conn, stale, age="25 hours")
    _run(conn, failed, status="failed", differing=(3, '["routing"]'))
    for params in (
        ("detection", "gold", 2, RUN_ID, JUSTIFICATION, "admin1"),
        ("detection", "gold", 2, stale, JUSTIFICATION, "admin2"),
        ("detection", "gold", 2, failed, JUSTIFICATION, "admin2"),
        ("detection", "gold", 3, RUN_ID, JUSTIFICATION, "admin2"),
        ("identity", "gold", 2, RUN_ID, JUSTIFICATION, "admin2"),
    ):
        with refused(errors.CheckViolation, match="another person"):
            attempt(conn, SWITCH, params)
    for switch, match in (
        (("detection", "gold", None, None, JUSTIFICATION, "admin2"), "gold_names_its_evidence"),
        (("detection", "legacy", 2, RUN_ID, JUSTIFICATION, "admin2"), "gold_names_its_evidence"),
        (("orchestration", "legacy", None, None, JUSTIFICATION, "admin2"), "has_gold"),
        (("detection", "legacy", None, None, "too short", "admin2"), "justification_valid"),
    ):
        with refused(errors.CheckViolation, match=match):
            attempt(conn, SWITCH, switch)
    conn.execute(SWITCH, ("detection", "gold", 2, RUN_ID, JUSTIFICATION, "admin2"))
    conn.execute(SWITCH, ("detection", "legacy", None, None, JUSTIFICATION, "admin1"))
    rows = conn.execute(
        "SELECT mode, switched_by FROM capability_switches ORDER BY switched_by DESC"
    ).fetchall()
    assert rows == [("gold", "admin2"), ("legacy", "admin1")]


def test_an_equivalence_run_is_finished_when_recorded(conn: Conn) -> None:
    for capability, status, differing, match in (
        ("detection", "running", (0, "[]"), "finished"),
        ("detection", "passed", (1, '["routing"]'), "passed_found_no_difference"),
        ("detection", "failed", (1, '["ticketing"]'), "consumers_named"),
        ("orchestration", "passed", (0, "[]"), "has_gold"),
    ):
        with refused(errors.CheckViolation, match=match), conn.transaction():
            _run(conn, capability=capability, status=status, differing=differing)


def test_switches_and_runs_are_append_only_even_for_the_owner(conn: Conn) -> None:
    _run(conn)
    conn.execute(SWITCH, ("detection", "gold", 2, RUN_ID, JUSTIFICATION, "admin2"))
    for role in ("app_rw", "vibesoar_owner"):
        as_role(conn, role)
        for table in ("gold_equivalence_runs", "capability_switches"):
            for statement in (
                f"UPDATE {table} SET justification = justification",  # noqa: S608 built from test constants
                f"DELETE FROM {table}",  # noqa: S608 built from test constants
                f"TRUNCATE {table} CASCADE",
            ):
                with refused(errors.InsufficientPrivilege):
                    attempt(conn, statement)
        conn.execute("RESET ROLE")


FLOW = (
    "INSERT INTO flows (id, name, stage, source_id, decision_point, repository_path, "
    "capability_id, notebook_kind, notebook_stem, moved_from_path) VALUES "
    "(%s, 'n', %s, %s, %s, %s, %s, %s, %s, %s)"
)


def test_a_moved_flow_names_its_notebook(conn: Conn) -> None:
    good = (
        "defender-xdr",
        "normalise",
        "defender-xdr",
        None,
        "capabilities/detection/silver-defender-xdr.ipynb",
        "detection",
        "silver",
        "silver-defender-xdr",
        "flows/defender-xdr/",
    )
    conn.execute(FLOW, good)
    conn.execute(
        FLOW,
        (
            "ueba-user-risk",
            "score",
            None,
            "ueba_user_risk",
            "capabilities/ueba/decide-ueba-user-risk.ipynb",
            "ueba",
            "decide",
            "decide-ueba-user-risk",
            "flows/ueba-user-risk/flow.ipynb",
        ),
    )
    conn.execute(
        FLOW, ("sentinel", "normalise", "sentinel", None, "flows/sentinel/", None, None, None, None)
    )
    for change, match in (
        ({4: "capabilities/detection/silver-other.ipynb"}, "repository_path"),
        ({5: None}, "notebook_together"),
        ({6: "bronze_intake", 7: "bronze-defender-xdr"}, "notebook_kind_of_a_flow"),
        ({7: "gold-defender-xdr"}, "notebook_stem_matches_kind"),
        ({6: "decide"}, "decide_is_a_decision_flow"),
        ({6: "enrich"}, "notebook_stem_matches_kind"),
        ({8: "flows/../secrets/"}, "moved_from_path"),
        ({8: "tickets/x/"}, "moved_from_path"),
    ):
        params = list(good)
        params[0] = "other-flow"
        for index, value in change.items():
            params[index] = value
        if change.get(4) is None and 7 in change:
            params[4] = f"capabilities/detection/{params[7]}.ipynb"
        with refused(errors.CheckViolation, match=match):
            attempt(conn, FLOW, tuple(params))
    _the_tier_folder_is_a_repository_path(conn)
    copy = list(good)
    copy[0] = "defender-xdr-2"
    copy[4] = "flows/defender-xdr-2/"
    with refused(errors.UniqueViolation, match="one_per_notebook"):
        attempt(conn, FLOW, tuple(copy))
    for column in ("requests_sha256", "manifest_sha256"):
        definition = conn.execute(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = %s",
            (f"ck_flow_versions_{column}_hex",),
        ).fetchone()
        assert definition is not None
        assert "[0-9a-f]{64}" in str(definition[0])


def _the_tier_folder_is_a_repository_path(conn: Conn) -> None:
    """FT-012 (migration 0041): the row may name the file in its kind's folder, and no
    other folder."""
    conn.execute(
        "UPDATE flows SET repository_path = %s WHERE id = 'defender-xdr'",
        ("capabilities/detection/silver/silver-defender-xdr.ipynb",),
    )
    conn.execute(
        "UPDATE flows SET repository_path = %s WHERE id = 'ueba-user-risk'",
        ("capabilities/ueba/decide/decide-ueba-user-risk.ipynb",),
    )
    for path in (
        "capabilities/detection/gold/silver-defender-xdr.ipynb",
        "capabilities/detection/bronze/silver-defender-xdr.ipynb",
        "capabilities/ueba/silver/silver-defender-xdr.ipynb",
    ):
        with refused(errors.CheckViolation, match="repository_path"):
            attempt(
                conn, "UPDATE flows SET repository_path = %s WHERE id = 'defender-xdr'", (path,)
            )


def _dsn(database_url: str) -> str:
    return make_url(database_url).set(drivername="postgresql").render_as_string(False)


def test_0027_goes_down_to_0026_and_up_again(database_url: str, head: str) -> None:
    downgrade("0026", database_url)
    try:
        with psycopg.connect(_dsn(database_url)) as conn:
            gone = conn.execute(
                "SELECT count(*) FROM pg_class WHERE relname = ANY(%s)", (list(NEW_TABLES),)
            ).fetchone()
            assert gone == (0,)
            nullable = conn.execute(
                "SELECT is_nullable FROM information_schema.columns "
                "WHERE table_name = 'bronze_events' AND column_name = 'outcome'"
            ).fetchone()
            assert nullable == ("NO",)
    finally:
        upgrade(database_url)
    assert current_revision(database_url) == head


def test_0041_goes_down_with_the_flat_path_and_up_again(database_url: str, head: str) -> None:
    """FT-012: the downgrade gives a moved notebook flow its flat path back (the same file
    before the move), then restores 0027's check."""
    dsn = _dsn(database_url)
    row = (
        "tier-move",
        "normalise",
        "tier-move-source",
        None,
        "capabilities/detection/silver/silver-tier-move-source.ipynb",
        "detection",
        "silver",
        "silver-tier-move-source",
        None,
    )
    with psycopg.connect(dsn, autocommit=True) as conn:
        as_role(conn, "vibesoar_owner")
        conn.execute(FLOW, row)
    try:
        downgrade(JUST_BELOW_0041, database_url)
        with psycopg.connect(dsn) as conn:
            found = conn.execute(
                "SELECT repository_path FROM flows WHERE id = 'tier-move'"
            ).fetchone()
            assert found == ("capabilities/detection/silver-tier-move-source.ipynb",)
        upgrade(database_url)
        assert current_revision(database_url) == head
    finally:
        upgrade(database_url)
        with psycopg.connect(dsn, autocommit=True) as conn:
            as_role(conn, "vibesoar_owner")
            conn.execute("DELETE FROM flows WHERE id = 'tier-move'")


def test_the_downgrade_refuses_while_bronze_holds_broker_rows(database_url: str, head: str) -> None:
    dsn = _dsn(database_url)
    with psycopg.connect(dsn, autocommit=True) as conn:
        item(conn, SHADOW_ID, step="shadow", testing=True)
    try:
        with pytest.raises(DBAPIError, match="sealed by the broker") as refusal:
            downgrade("0026", database_url)
        assert isinstance(refusal.value.orig, errors.ObjectInUse)
        assert current_revision(database_url) == head
    finally:
        with psycopg.connect(dsn) as conn:
            as_role(conn, "vibesoar_owner")
            conn.execute("SELECT set_config('vibesoar.bronze_owner', 'on', true)")
            conn.execute("DELETE FROM bronze_events WHERE id = %s", (SHADOW_ID,))
