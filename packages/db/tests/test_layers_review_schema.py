"""Migration 0024 (LY-040 security review of Bronze): evidence is written by the purge
alone, a seal is dated when it is written and only for an hour that has ended, and the
owner functions that lock ``bronze_events`` give up after 2 seconds instead of queueing
the intake behind a long reader."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg import errors, sql

type Conn = psycopg.Connection[tuple[object, ...]]

HASH = "a" * 64
EMPTY_ROOT = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SEAL = (
    "INSERT INTO bronze_seals (source_id, hour, row_count, root_sha256, sealed_at, "
    "audit_event_id) VALUES (%s, %s, 0, %s, coalesce(%s, now()), gen_random_uuid())"
)


def as_role(conn: Conn, role: str) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))


def system_scope(conn: Conn) -> None:
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', 'cid', true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', 'on', true)"
    )


def attempt(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> None:
    with conn.transaction():
        conn.execute(statement, params)


@contextmanager
def refused(error: type[Exception], match: str | None = None) -> Iterator[None]:
    with pytest.raises(error, match=match):
        yield


def this_hour() -> datetime:
    return datetime.now(UTC).replace(minute=0, second=0, microsecond=0)


def test_app_rw_cannot_insert_bronze_evidence(conn: Conn) -> None:
    row = conn.execute(
        "SELECT has_table_privilege('app_rw', 'bronze_evidence', 'INSERT'), "
        "has_table_privilege('app_rw', 'bronze_evidence', 'SELECT')"
    ).fetchone()
    assert row == (False, True)
    policy = conn.execute(
        "SELECT cmd FROM pg_policies WHERE tablename = 'bronze_evidence' "
        "AND policyname = 'bronze_evidence_system'"
    ).fetchone()
    assert policy == ("SELECT",)

    conn.execute("INSERT INTO assignment_groups VALUES ('soc-rv', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES "
        "('SEC-INC-7701', 'incident', 'x', 'new', 'high', 'confidential', '{}', 'soc-rv')"
    )
    as_role(conn, "app_rw")
    system_scope(conn)
    payload = '{"forged":true}'
    with refused(errors.InsufficientPrivilege):
        attempt(
            conn,
            "INSERT INTO bronze_evidence (received_at, id, source_id, transport_id, event_kind, "
            "occurred_at, payload, payload_bytes, payload_sha256, classification, outcome, step, "
            "ticket_id) VALUES (now() - interval '1 hour', gen_random_uuid(), 'defender-xdr', "
            "'t', 'alert', now() - interval '1 hour', %s, %s, %s, 'confidential', 'emitted', "
            "'builtin', 'SEC-INC-7701')",
            (payload, len(payload), HASH),
        )


def test_a_seal_of_an_open_or_future_hour_is_refused(conn: Conn) -> None:
    hour = this_hour()
    current_hour_dated_at_its_end = (hour, hour + timedelta(hours=1))
    future_hour = (hour + timedelta(hours=1), hour + timedelta(hours=2))
    as_role(conn, "app_rw")
    for sealed, sealed_at in (
        current_hour_dated_at_its_end,
        future_hour,
        (hour + timedelta(hours=1), None),
        (hour, None),
    ):
        with refused(errors.CheckViolation):
            attempt(conn, SEAL, ("defender-xdr", sealed, EMPTY_ROOT, sealed_at))
    assert conn.execute("SELECT count(*) FROM bronze_seals").fetchone() == (0,)


def test_a_seal_is_dated_when_it_is_written(conn: Conn) -> None:
    """The seal task's insert (no sealed_at, the column default) passes, for everyone."""
    ended = this_hour() - timedelta(hours=3)
    dated_ahead = datetime.now(UTC) + timedelta(hours=2)
    backdated_to_the_end_of_the_hour = ended + timedelta(hours=1)
    as_role(conn, "app_rw")
    for sealed_at in (dated_ahead, backdated_to_the_end_of_the_hour):
        with refused(errors.CheckViolation, match="dated when"):
            attempt(conn, SEAL, ("defender-xdr", ended, EMPTY_ROOT, sealed_at))
    conn.execute(SEAL, ("defender-xdr", ended, EMPTY_ROOT, None))
    assert conn.execute(
        "SELECT sealed_at = now() FROM bronze_seals WHERE source_id = 'defender-xdr'"
    ).fetchone() == (True,)
    conn.execute("RESET ROLE")
    as_role(conn, "vibesoar_owner")
    with refused(errors.CheckViolation, match="after it ended"):
        attempt(conn, SEAL, ("sentinel", this_hour(), EMPTY_ROOT, this_hour() + timedelta(hours=1)))


@pytest.mark.parametrize(
    "function",
    ["bronze_purge(timestamptz, timestamptz)", "bronze_ensure_partitions(date, integer)"],
)
def test_the_functions_that_lock_bronze_events_give_up_after_2_seconds(
    conn: Conn, function: str
) -> None:
    row = conn.execute(
        "SELECT proconfig FROM pg_proc WHERE oid = to_regprocedure(%s)", (function,)
    ).fetchone()
    assert row is not None
    config = row[0]
    assert isinstance(config, list)
    assert "lock_timeout=2s" in config
    assert "search_path=public, pg_temp" in config
