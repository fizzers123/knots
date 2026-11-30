"""Migration 0029 (NB-024): ``bronze_stats`` on notebooks. Items are the intake and legacy
rows; ``request`` and ``shadow`` rows count nowhere; a transport reject is ``rejected``; an
intake row without an outcome counts in ``awaiting_outcome``, so the outcomes and the
awaiting items add up to the items (``BronzeStatsDay``)."""

from datetime import UTC, datetime, timedelta

import psycopg

from vibesoar_db.migrate import current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

ITEM = (
    "INSERT INTO bronze_events (received_at, id, source_id, connector_version, request_name, "
    "transport_id, event_kind, occurred_at, payload, payload_bytes, payload_sha256, "
    "classification, step, reason) VALUES (now(), %s, 'fortianalyzer', 3, %s, 't-1', "
    "'alert', now() - interval '1 minute', %s, %s, %s, 'confidential', %s, %s)"
)
OUTCOME = (
    "INSERT INTO bronze_outcomes (received_at, item_id, outcome, reason, step, flow_id, "
    "flow_version) SELECT received_at, id, 'emitted', NULL, 'builtin', NULL, NULL "
    "FROM bronze_events WHERE id = %s"
)
DECIDED = "11111111-1111-5111-8111-000000000029"
AWAITING = "22222222-2222-5222-8222-000000000029"
REQUESTED = "33333333-3333-5333-8333-000000000029"
REJECT = "44444444-4444-5444-8444-000000000029"
SHADOW = "55555555-5555-5555-8555-000000000029"
PAYLOAD = '{"id":"t-1"}'


def item(conn: Conn, item_id: str, step: str, request: str, reason: str | None = None) -> None:
    payload = None if reason is not None else PAYLOAD
    conn.execute(ITEM, (item_id, request, payload, len(PAYLOAD), "d" * 64, step, reason))


def stats(conn: Conn) -> list[tuple[object, ...]]:
    today = datetime.now(UTC)
    return conn.execute(
        "SELECT items, emitted, ignored, rejected, duplicate, awaiting_outcome "
        "FROM bronze_stats(%s, %s) WHERE source_id = 'fortianalyzer'",
        (today - timedelta(days=1), today + timedelta(days=1)),
    ).fetchall()


def test_items_awaiting_their_outcome_are_counted_and_the_counts_add_up(conn: Conn) -> None:
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', 'cid', true), "
        "set_config('vibesoar.system_scope', 'on', true)"
    )
    item(conn, DECIDED, "intake", "alerts")
    item(conn, AWAITING, "intake", "alerts")
    item(conn, REQUESTED, "request", "query")
    item(conn, SHADOW, "shadow", "alerts")
    item(conn, REJECT, "intake", "alerts", reason="too_deep")
    conn.execute(OUTCOME, (DECIDED,))
    found = stats(conn)
    assert found == [(3, 1, 0, 1, 0, 1)], "request and shadow rows count nowhere"
    [row] = found
    counts = [int(str(n)) for n in row]
    assert counts[0] == sum(counts[1:]), "the outcomes and the awaiting items add up"
    conn.execute(OUTCOME, (AWAITING,))
    assert stats(conn) == [(3, 2, 0, 1, 0, 0)], "an awaiting item moves to its outcome"


def test_0029_goes_down_to_0028_and_up_again(database_url: str, head: str) -> None:
    downgrade("0028", database_url)
    assert current_revision(database_url) == "0028"
    upgrade(database_url)
    assert current_revision(database_url) == head
