"""Migration 0012 (KN-013 review): ``signal_stats()`` is VOLATILE, cursors per source."""

import psycopg
from psycopg import errors

type Conn = psycopg.Connection[tuple[object, ...]]


def test_signal_stats_is_volatile_and_still_granted(conn: Conn) -> None:
    row = conn.execute(
        "SELECT provolatile, prosecdef FROM pg_proc WHERE proname = 'signal_stats'"
    ).fetchone()
    assert row == ("v", True)
    granted = conn.execute(
        "SELECT has_function_privilege('app_rw', "
        "'signal_stats(timestamptz, timestamptz, text, text)', 'EXECUTE')"
    ).fetchone()
    assert granted == (True,)


def test_app_rw_keeps_a_cursor_per_source(conn: Conn) -> None:
    conn.execute("SET LOCAL ROLE app_rw")
    conn.execute(
        "INSERT INTO signal_source_cursors (source_id, cursor_at, boundary_ids) "
        "VALUES ('fortianalyzer', '2026-10-30T08:00Z', '[\"a\"]')"
    )
    conn.execute(
        "UPDATE signal_source_cursors SET cursor_at = '2026-10-30T09:00Z' "
        "WHERE source_id = 'fortianalyzer'"
    )
    assert conn.execute("SELECT count(*) FROM signal_source_cursors").fetchone() == (1,)
    conn.execute("SAVEPOINT s")
    try:
        conn.execute(
            "INSERT INTO signal_source_cursors (source_id, cursor_at, boundary_ids) "
            "VALUES ('x', now(), '{}')"
        )
    except errors.CheckViolation:
        conn.execute("ROLLBACK TO SAVEPOINT s")
    else:
        msg = "an object is not an id list"
        raise AssertionError(msg)
