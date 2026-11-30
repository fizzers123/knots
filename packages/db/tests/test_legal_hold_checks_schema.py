"""Migration 0053 (AN-024, ADR 0029 IR7): a hold takes its evidence, ``bronze_purge`` keeps
what a hold holds, and the delete guards refuse a held row for every login.

Fictional: the incident ``SEC-INC-0931`` with a linked signal, a context section answered
from a Bronze row, a comment with an attachment and an action run; ``SEC-INC-0932`` is the
same without a hold. Rows are written by the bootstrap user (the owner's side) unless a
check switches to ``app_rw``.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg import errors, sql

from vibesoar_db.migrate import current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

HELD, FREE = "SEC-INC-0931", "SEC-INC-0932"
SIGNAL_HELD = "0f0f0f0f-0931-4000-8000-000000000001"
SIGNAL_FREE = "0f0f0f0f-0932-4000-8000-000000000001"
REF_HELD = "0f0f0f0f-0931-4000-8000-000000000002"
"""A Bronze row the held ticket's context section was answered from (not a signal)."""
REF_FREE = "0f0f0f0f-0932-4000-8000-000000000002"
CANARY_HELD = "0f0f0f0f-0931-4000-8000-000000000003"
CANARY_FREE = "0f0f0f0f-0932-4000-8000-000000000003"
UNLINKED = "0f0f0f0f-0930-4000-8000-000000000009"
HASH = "a" * 64
REASON = "Litigation expected over the client list copied to USB."
GUARDED = (
    "tickets",
    "comment_attachments",
    "signals",
    "bronze_evidence",
    "action_runs",
    "context_sections",
    "activity_entries",
)


@contextmanager
def refused(error: type[Exception], match: str | None = None) -> Iterator[None]:
    with pytest.raises(error, match=match):
        yield


def attempt(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> None:
    with conn.transaction():
        conn.execute(statement, params)


def as_app(conn: Conn) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', 'cid', true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', 'on', true)"
    )


def as_owner(conn: Conn) -> None:
    conn.execute("RESET ROLE")


def utc_today() -> datetime:
    now = datetime.now(UTC)
    return datetime(now.year, now.month, now.day, tzinfo=UTC)


def bronze(conn: Conn, item_id: str, received_at: datetime, *, testing: bool = False) -> None:
    payload = '{"alertId":"da637f0c1e2b"}'
    conn.execute(
        "INSERT INTO bronze_events (received_at, id, source_id, connector_version, request_name, "
        "transport_id, event_kind, occurred_at, payload, payload_bytes, payload_sha256, "
        "classification, testing, outcome, step) VALUES "
        "(%s, %s, 'defender-xdr', 2, 'alerts', 'da637f0c1e2b', 'alert', "
        "%s - interval '1 minute', %s, %s, %s, 'confidential', %s, 'emitted', 'builtin')",
        (received_at, item_id, received_at, payload, len(payload), HASH, testing),
    )


def _ticket_world(conn: Conn, ticket: str, signal: str, ref: str) -> str:
    """A ticket with a linked signal, a context section, a comment with a file and a run;
    the attachment id."""
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES (%s, 'incident', 'x', 'in_progress', 'high', "
        "'confidential', '{}', 'soc-lh')",
        (ticket,),
    )
    conn.execute(
        "INSERT INTO signals (id, source_id, external_id, kind, severity, title, observed_at, "
        "received_at, ticket_id, disposition, classification) VALUES "
        "(%s, 'defender-xdr', %s, 'alert', 'high', 't', now(), now(), %s, 'correlated', "
        "'confidential')",
        (signal, signal[:13], ticket),
    )
    conn.execute(
        "INSERT INTO context_sections (ticket_id, kind, status, data, bronze_refs) "
        "VALUES (%s, 'endpoint', 'ok', '{\"device\":\"LAPTOP-ZH-0412\"}', %s)",
        (ticket, [ref]),
    )
    entry = conn.execute(
        "INSERT INTO activity_entries (ticket_id, kind, text_md, classification) "
        "VALUES (%s, 'comment', 'see screenshot', 'confidential') RETURNING id",
        (ticket,),
    ).fetchone()
    assert entry is not None
    png = bytes.fromhex("89504e470d0a1a0a")
    row = conn.execute(
        "INSERT INTO comment_attachments (ticket_id, entry_id, file_name, media_type, kind, "
        "size_bytes, sha256, width, height, scan_status, content, created_by) VALUES "
        "(%s, %s, 'screen.png', 'image/png', 'image', %s, encode(sha256(%s), 'hex'), 1, 1, "
        "'not_needed', %s, 'legal1') RETURNING id::text",
        (ticket, entry[0], len(png), png, png),
    ).fetchone()
    assert row is not None
    return str(row[0])


@pytest.fixture
def world(conn: Conn) -> Conn:
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('legal1', 'L', '{legal_counsel}'), ('legal2', 'M', '{legal_counsel}')"
    )
    conn.execute("INSERT INTO assignment_groups VALUES ('soc-lh', 'SOC', 'detection')")
    _ticket_world(conn, HELD, SIGNAL_HELD, REF_HELD)
    _ticket_world(conn, FREE, SIGNAL_FREE, REF_FREE)
    return conn


def _hold(conn: Conn, ticket: str = HELD) -> str:
    row = conn.execute(
        "INSERT INTO legal_holds (legal_reference, reason, ordered_by) "
        "VALUES ('LH-2026-019', %s, 'legal1') RETURNING id",
        (REASON,),
    ).fetchone()
    assert row is not None
    hold = str(row[0])
    conn.execute(
        "INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id) VALUES "
        "(%s, 'ticket', %s, %s), (%s, 'signal', %s, %s)",
        (hold, ticket, ticket, hold, SIGNAL_HELD if ticket == HELD else SIGNAL_FREE, ticket),
    )
    return hold


def _take(conn: Conn, hold: str) -> dict[str, int]:
    as_app(conn)
    rows = conn.execute("SELECT object_kind, held FROM legal_hold_take(%s)", (hold,)).fetchall()
    as_owner(conn)
    return {str(kind): int(str(count)) for kind, count in rows}


def _release(conn: Conn, hold: str) -> None:
    conn.execute("UPDATE legal_holds SET status = 'release_requested' WHERE id = %s", (hold,))
    conn.execute(
        "INSERT INTO legal_hold_releases (hold_id, requested_by, reason, decision, decided_by, "
        "decided_at) VALUES (%s, 'legal1', %s, NULL, NULL, NULL)",
        (hold, REASON),
    )
    conn.execute(
        "UPDATE legal_hold_releases SET decision = 'approve', decided_by = 'legal2', "
        "decided_at = now() WHERE hold_id = %s",
        (hold,),
    )
    conn.execute(
        "UPDATE legal_holds SET status = 'released', released_at = now() WHERE id = %s", (hold,)
    )


def _day(conn: Conn, days_ago: int) -> datetime:
    day = utc_today() - timedelta(days=days_ago)
    as_app(conn)
    conn.execute("SELECT bronze_ensure_partitions(%s, 1)", (day.date(),))
    as_owner(conn)
    return day


def _evidence(conn: Conn) -> dict[str, str]:
    as_app(conn)
    rows = conn.execute("SELECT id::text, ticket_id FROM bronze_evidence").fetchall()
    as_owner(conn)
    return {str(i): str(t) for i, t in rows}


def _store(conn: Conn) -> set[str]:
    as_app(conn)
    rows = conn.execute("SELECT id::text FROM bronze_events").fetchall()
    as_owner(conn)
    return {str(r[0]) for r in rows}


def _purge(conn: Conn, before: datetime, testing_before: datetime | None = None) -> None:
    as_app(conn)
    conn.execute("SELECT * FROM bronze_purge(%s, %s)", (before, testing_before)).fetchall()
    as_owner(conn)


def test_take_refuses_an_unknown_or_a_released_hold(world: Conn) -> None:
    as_app(world)
    with refused(errors.NoDataFound, "unknown legal hold"):
        attempt(world, "SELECT * FROM legal_hold_take('LH-999999')")
    as_owner(world)
    hold = _hold(world)
    _release(world, hold)
    as_app(world)
    with refused(errors.ObjectNotInPrerequisiteState, "released"):
        attempt(world, "SELECT * FROM legal_hold_take(%s)", (hold,))


def test_take_holds_the_bronze_rows_copies_them_and_snapshots_the_sections(world: Conn) -> None:
    """Taking again changes nothing (an idempotent retry of the order's transaction)."""
    day = _day(world, 3)
    as_app(world)
    for item in (SIGNAL_HELD, REF_HELD, SIGNAL_FREE, REF_FREE):
        bronze(world, item, day + timedelta(hours=10))
    as_owner(world)
    hold = _hold(world)
    counts = _take(world, hold)
    assert counts == {"bronze_row": 2, "enrichment_snapshot": 1, "signal": 1, "ticket": 1}
    assert _evidence(world) == {SIGNAL_HELD: HELD, REF_HELD: HELD}
    snapshot = world.execute(
        "SELECT ticket_id, kind, status, data_sha256 = encode(sha256(convert_to(data::text, "
        "'UTF8')), 'hex'), bronze_refs::text[] FROM legal_hold_snapshots WHERE hold_id = %s",
        (hold,),
    ).fetchall()
    assert snapshot == [(HELD, "endpoint", "ok", True, [REF_HELD])]
    objects = world.execute(
        "SELECT object_id FROM legal_hold_objects WHERE hold_id = %s AND object_kind = "
        "'enrichment_snapshot'",
        (hold,),
    ).fetchall()
    assert objects == [(f"{HELD}:endpoint",)]
    assert _take(world, hold) == counts


def test_snapshots_are_append_only_and_unreadable_for_the_runtime(world: Conn) -> None:
    _take(world, _hold(world))
    for role in ("app_rw", "readonly"):
        world.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
        with refused(errors.InsufficientPrivilege):
            attempt(world, "SELECT * FROM legal_hold_snapshots")
        as_owner(world)
    for statement in (
        "UPDATE legal_hold_snapshots SET status = 'x'",
        "DELETE FROM legal_hold_snapshots",
    ):
        with refused(errors.InsufficientPrivilege, "append-only"):
            attempt(world, statement)


def test_held_object_ids_of_uuid_kinds_are_uuids(world: Conn) -> None:
    hold = _hold(world)
    with refused(errors.CheckViolation):
        attempt(
            world,
            "INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id) "
            "VALUES (%s, 'bronze_row', 'not-a-uuid', %s)",
            (hold, HELD),
        )


def test_a_held_tickets_bronze_rows_survive_a_purge_whose_cutoff_covers_them(world: Conn) -> None:
    """Rows recorded but not yet copied (an order racing the purge) are copied by the purge.
    Held: the signal's row and the context section's row. Unheld: the linked signal's row is
    kept as before (0027), the context section's row and the unlinked row are purged."""
    day = _day(world, 20)
    as_app(world)
    for item in (SIGNAL_HELD, REF_HELD, SIGNAL_FREE, REF_FREE, UNLINKED):
        bronze(world, item, day + timedelta(hours=12))
    as_owner(world)
    hold = _hold(world)
    world.execute(
        "INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id) "
        "VALUES (%s, 'bronze_row', %s, %s), (%s, 'bronze_row', %s, %s)",
        (hold, SIGNAL_HELD, HELD, hold, REF_HELD, HELD),
    )
    assert _evidence(world) == {}
    _purge(world, utc_today() - timedelta(days=14))
    assert _store(world) == set()
    assert _evidence(world) == {SIGNAL_HELD: HELD, REF_HELD: HELD, SIGNAL_FREE: FREE}


def test_after_the_release_the_purge_runs_as_before(world: Conn) -> None:
    day = _day(world, 20)
    as_app(world)
    bronze(world, REF_HELD, day + timedelta(hours=12))
    as_owner(world)
    hold = _hold(world)
    world.execute(
        "INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id) "
        "VALUES (%s, 'bronze_row', %s, %s)",
        (hold, REF_HELD, HELD),
    )
    _release(world, hold)
    _purge(world, utc_today() - timedelta(days=14))
    assert _evidence(world) == {}


def test_the_canary_delete_skips_held_rows_and_is_otherwise_unchanged(world: Conn) -> None:
    """When the day itself goes, the held canary row is kept as evidence; the other is not."""
    day = _day(world, 3)
    as_app(world)
    bronze(world, CANARY_HELD, day + timedelta(hours=1), testing=True)
    bronze(world, CANARY_FREE, day + timedelta(hours=1), testing=True)
    bronze(world, SIGNAL_FREE, day + timedelta(hours=2))
    as_owner(world)
    hold = _hold(world)
    world.execute(
        "INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id) "
        "VALUES (%s, 'bronze_row', %s, %s)",
        (hold, CANARY_HELD, HELD),
    )
    as_app(world)
    rows = world.execute(
        "SELECT source_id, testing FROM bronze_purge(%s, %s)",
        (day - timedelta(days=1), utc_today() - timedelta(days=2)),
    ).fetchall()
    as_owner(world)
    assert rows == [("defender-xdr", 1)]
    assert _store(world) == {CANARY_HELD, SIGNAL_FREE}
    _purge(world, day + timedelta(days=1))
    assert _evidence(world) == {CANARY_HELD: HELD, SIGNAL_FREE: FREE}


def test_the_purge_keeps_its_lock_timeout_and_its_bounds(world: Conn) -> None:
    config = world.execute(
        "SELECT 'lock_timeout=2s' = ANY(proconfig) FROM pg_proc WHERE proname = 'bronze_purge'"
    ).fetchone()
    assert config == (True,)
    as_app(world)
    with refused(errors.InvalidParameterValue):
        attempt(world, "SELECT * FROM bronze_purge(%s)", (datetime.now(UTC),))


def test_a_held_attachment_cannot_be_removed_by_a_cascade_of_the_owner(world: Conn) -> None:
    """The same paths on an unheld ticket work as before."""
    _hold(world)
    for ticket, statement in (
        (HELD, "DELETE FROM activity_entries WHERE ticket_id = %s"),
        (HELD, "DELETE FROM comment_attachments WHERE ticket_id = %s"),
    ):
        with refused(errors.InsufficientPrivilege, "legal_hold"):
            attempt(world, statement, (ticket,))
    attempt(world, "DELETE FROM activity_entries WHERE ticket_id = %s", (FREE,))
    left = world.execute("SELECT ticket_id FROM comment_attachments ORDER BY ticket_id").fetchall()
    assert left == [(HELD,)]


@pytest.mark.parametrize(
    ("statement", "params"),
    [
        ("DELETE FROM tickets WHERE id = %s", (HELD,)),
        ("DELETE FROM signals WHERE id = %s", (SIGNAL_HELD,)),
        ("DELETE FROM context_sections WHERE ticket_id = %s", (HELD,)),
        ("DELETE FROM activity_entries WHERE ticket_id = %s", (HELD,)),
    ],
)
def test_every_guarded_table_refuses_a_held_row(
    world: Conn, statement: str, params: tuple[object, ...]
) -> None:
    _hold(world)
    with refused(errors.InsufficientPrivilege, "legal_hold"):
        attempt(world, statement, params)


def test_held_evidence_is_refused_too(world: Conn) -> None:
    day = _day(world, 3)
    as_app(world)
    bronze(world, SIGNAL_HELD, day + timedelta(hours=10))
    as_owner(world)
    hold = _hold(world)
    _take(world, hold)
    with refused(errors.InsufficientPrivilege, "legal_hold"):
        attempt(world, "DELETE FROM bronze_evidence WHERE id = %s", (SIGNAL_HELD,))


def test_the_guards_use_the_object_index(world: Conn) -> None:
    world.execute("SET LOCAL enable_seqscan = off")
    plan = world.execute(
        "EXPLAIN SELECT 1 FROM legal_hold_objects o JOIN legal_holds h ON h.id = o.hold_id "
        "WHERE o.object_kind = 'signal' AND o.object_id = %s AND h.status <> 'released'",
        (SIGNAL_HELD,),
    ).fetchall()
    assert "ix_legal_hold_objects_object" in " ".join(str(r[0]) for r in plan)
    triggers = world.execute(
        "SELECT event_object_table FROM information_schema.triggers "
        "WHERE trigger_name LIKE '%%_legal_hold' AND event_manipulation = 'DELETE'"
    ).fetchall()
    assert {str(t[0]) for t in triggers} == set(GUARDED)


def test_after_the_release_the_rows_can_go_again(world: Conn) -> None:
    hold = _hold(world)
    _release(world, hold)
    attempt(world, "DELETE FROM activity_entries WHERE ticket_id = %s", (HELD,))
    attempt(world, "DELETE FROM signals WHERE id = %s", (SIGNAL_HELD,))


def _purge_source(dsn: str) -> str:
    with psycopg.connect(dsn) as conn:
        row = conn.execute("SELECT prosrc FROM pg_proc WHERE proname = 'bronze_purge'").fetchone()
    assert row is not None
    return str(row[0])


def _present(dsn: str) -> tuple[object, ...]:
    with psycopg.connect(dsn) as conn:
        row = conn.execute(
            "SELECT to_regclass('legal_hold_snapshots') IS NOT NULL, "
            "to_regprocedure('legal_hold_take(text)') IS NOT NULL, "
            "(SELECT count(*) FROM pg_trigger WHERE tgname LIKE '%_legal_hold'), "
            "(SELECT count(*) FROM pg_constraint WHERE conname = 'ck_legal_hold_objects_uuid_ids')"
        ).fetchone()
    assert row is not None
    return tuple(row)


def test_0053_downgrades_to_0027s_purge_and_upgrades_again(database_url: str) -> None:
    dsn = database_url.replace("postgresql+psycopg://", "postgresql://")
    head = current_revision(database_url)
    assert "legal_hold_objects" in _purge_source(dsn)
    downgrade("0052", database_url)
    try:
        assert current_revision(database_url) == "0052"
        assert _present(dsn) == (False, False, 0, 0)
        source = _purge_source(dsn)
        assert "legal_hold" not in source
        assert "JOIN signals s ON s.id = b.id AND s.ticket_id IS NOT NULL" in source
        with psycopg.connect(dsn) as conn:
            config = conn.execute(
                "SELECT 'lock_timeout=2s' = ANY(proconfig) FROM pg_proc "
                "WHERE proname = 'bronze_purge'"
            ).fetchone()
        assert config == (True,)
        upgrade(database_url, "0053")
        assert _present(dsn) == (True, True, len(GUARDED), 1)
    finally:
        upgrade(database_url)
    assert current_revision(database_url) == head
