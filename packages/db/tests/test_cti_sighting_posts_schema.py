"""Migration 0052 (AN-034): ``cti_sighting_posts`` holds the status id of a sighting run's
accepted POST. Only KNOTS's own writers (system scope) read and insert it; nobody updates
or deletes a row; a status id is one path segment."""

import psycopg
import pytest
from psycopg import errors, sql

type Conn = psycopg.Connection[tuple[object, ...]]

RUN = "00000000-0000-4000-8000-0000000003a1"
POST = "INSERT INTO cti_sighting_posts (run_id, status_id) VALUES (%s, %s)"


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


@pytest.fixture
def run(conn: Conn) -> str:
    conn.execute("INSERT INTO users (id, display_name) VALUES ('an034-a', 'A'), ('an034-b', 'B')")
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability) VALUES ('an034', 'SOC', 'detection')"
    )
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id) VALUES ('SEC-INC-0931', 'incident', 'x', 'new', 'high', "
        "'confidential', 'an034')"
    )
    conn.execute(
        "INSERT INTO action_runs (id, action_id, ticket_id, status, requested_by, "
        "idempotency_key) VALUES (%s, 'cti.publish_objects', 'SEC-INC-0931', 'running', "
        "'an034-a', 'cti-sighting:00000000-0000-5000-8000-0000000003a1')",
        (RUN,),
    )
    return RUN


def as_app(conn: Conn, *, system: bool) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    conn.execute("SELECT set_config('vibesoar.system_scope', %s, true)", ("on" if system else "",))


def test_the_system_scope_records_one_status_per_run(conn: Conn, run: str) -> None:
    as_app(conn, system=True)
    conn.execute(POST, (run, "2d6c1f4a-8b3e-4a7d-9c52-6e1f0b8a3d47"))

    rows = conn.execute("SELECT status_id FROM cti_sighting_posts").fetchall()
    assert rows == [("2d6c1f4a-8b3e-4a7d-9c52-6e1f0b8a3d47",)]
    assert isinstance(fails(conn, POST, (run, "other")), errors.UniqueViolation)
    assert isinstance(
        fails(conn, "UPDATE cti_sighting_posts SET status_id = 'x'"),
        errors.InsufficientPrivilege,
    )
    assert isinstance(fails(conn, "DELETE FROM cti_sighting_posts"), errors.InsufficientPrivilege)


def test_a_person_s_session_neither_reads_nor_writes_it(conn: Conn, run: str) -> None:
    conn.execute(POST, (run, "s-1"))
    as_app(conn, system=False)

    assert conn.execute("SELECT count(*) FROM cti_sighting_posts").fetchone() == (0,)
    assert isinstance(fails(conn, POST, (run, "s-2")), errors.InsufficientPrivilege)


def test_a_status_id_is_one_path_segment(conn: Conn, run: str) -> None:
    assert isinstance(fails(conn, POST, (run, "../x")), errors.CheckViolation)
