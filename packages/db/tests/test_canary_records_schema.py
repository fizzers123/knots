"""Migration 0034 (NB-037): ``canary_records``, the Silver and Gold records of canary runs.

``app_rw`` inserts and reads back in system scope only; it never updates or deletes; a row
names its canary run and its layer's owner (a source for Silver, a capability for Gold);
``canary_records_purge()`` deletes only what is older than 2 days.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Final

import psycopg
import pytest
from psycopg import sql

type Conn = psycopg.Connection[tuple[object, ...]]

RUN: Final = "44444444-4444-4444-8444-000000000034"
RULE = (
    "INSERT INTO automation_rules (id, name, trigger, playbook_id, requires_approval) "
    "VALUES ('isolate-critical-edr', 'Isolate', '{}'::jsonb, 'isolate', false)"
)
RUN_ROW = (
    "INSERT INTO canary_runs (id, automation_id, trigger, status, started_at, steps, "
    "registered_signal_ids, canary_entity_ids) VALUES (%s, 'isolate-critical-edr', "
    "'schedule', 'running', now(), %s, '{}', '{}')"
)
RECORD = (
    "INSERT INTO canary_records (canary_run_id, layer, source_id, capability, dataset, "
    "record_key, record, record_sha256, classification, notebook_id, notebook_version, "
    "observed_at{extra}) VALUES (%s, %s, %s, %s, 'endpoint_alerts', %s, '{{}}', %s, "
    "'confidential', 'detection/silver-defender-endpoint', 1, now(){values})"
)
SHA: Final = "a" * 64
STEPS: Final = '[{"name": "event_injected", "status": "pending"}]'
TWELVE: Final = "[" + ", ".join(['{"name": "closed", "status": "pending"}'] * 12) + "]"


def as_role(conn: Conn, role: str) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))


def system_scope(conn: Conn) -> None:
    conn.execute("SELECT set_config('vibesoar.system_scope', 'on', true)")


@contextmanager
def refused(match: str | None = None) -> Iterator[None]:
    with pytest.raises(psycopg.Error, match=match):
        yield


def attempt(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> None:
    with conn.transaction():
        conn.execute(statement, params)


def insert(
    conn: Conn,
    key: str,
    *,
    layer: str = "silver",
    source: str | None = "defender-endpoint",
    capability: str | None = None,
    written: str | None = None,
) -> None:
    extra, values = ("", "") if written is None else (", written_at", f", {written}")
    conn.execute(
        RECORD.format(extra=extra, values=values), (RUN, layer, source, capability, key, SHA)
    )


@pytest.fixture
def run(conn: Conn) -> Conn:
    conn.execute(RULE)
    conn.execute(RUN_ROW, (RUN, STEPS))
    return conn


def test_app_rw_inserts_and_reads_in_system_scope_only(run: Conn) -> None:
    as_role(run, "app_rw")
    with refused():
        attempt(
            run,
            RECORD.format(extra="", values=""),
            (RUN, "silver", "defender-endpoint", None, "k0", SHA),
        )
    system_scope(run)
    insert(run, "k1")
    insert(run, "k2", layer="gold", source=None, capability="detection")
    found = run.execute("SELECT count(*) FROM canary_records").fetchone()
    assert found == (2,)


def test_app_rw_never_updates_or_deletes(run: Conn) -> None:
    as_role(run, "app_rw")
    system_scope(run)
    insert(run, "k1")
    with refused("permission denied"):
        attempt(run, "UPDATE canary_records SET record_key = 'k9'")
    with refused("permission denied"):
        attempt(run, "DELETE FROM canary_records")
    assert run.execute("SELECT record_key FROM canary_records").fetchall() == [("k1",)]


def test_a_person_sees_nothing(run: Conn) -> None:
    as_role(run, "app_rw")
    with run.transaction():
        system_scope(run)
        insert(run, "k1")
        run.execute("SELECT set_config('vibesoar.system_scope', 'off', true)")
        run.execute("SELECT set_config('vibesoar.max_classification', 'cid', true)")
        assert run.execute("SELECT count(*) FROM canary_records").fetchone() == (0,)


@pytest.mark.parametrize(
    ("layer", "source", "capability"),
    [
        ("silver", None, None),
        ("silver", "defender-endpoint", "detection"),
        ("gold", None, None),
        ("gold", None, "orchestration"),
        ("bronze", "defender-endpoint", None),
    ],
)
def test_a_row_names_its_layers_owner(
    run: Conn, layer: str, source: str | None, capability: str | None
) -> None:
    as_role(run, "app_rw")
    system_scope(run)
    with refused("check"):
        attempt(
            run,
            RECORD.format(extra="", values=""),
            (RUN, layer, source, capability, "k1", SHA),
        )


def test_a_record_is_kept_once_per_run_layer_dataset_and_key(run: Conn) -> None:
    as_role(run, "app_rw")
    system_scope(run)
    insert(run, "k1")
    with refused("unique"):
        attempt(
            run,
            RECORD.format(extra="", values=""),
            (RUN, "silver", "defender-endpoint", None, "k1", SHA),
        )


def test_the_purge_deletes_only_rows_older_than_two_days(run: Conn) -> None:
    as_role(run, "app_rw")
    system_scope(run)
    insert(run, "old", written="now() - interval '2 days 1 minute'")
    insert(run, "young", written="now() - interval '1 day 23 hours'")
    assert run.execute("SELECT canary_records_purge()").fetchone() == (1,)
    assert run.execute("SELECT record_key FROM canary_records").fetchall() == [("young",)]


def test_a_run_holds_the_twelve_steps_of_the_path(conn: Conn) -> None:
    conn.execute(RULE)
    conn.execute(RUN_ROW, (RUN, TWELVE))
    another = RUN_ROW.replace("VALUES (%s,", "VALUES (gen_random_uuid(),")
    thirteen = TWELVE[:-1] + ', {"name": "closed", "status": "pending"}]'
    with refused("steps_array"):
        attempt(conn, another, (thirteen,))
