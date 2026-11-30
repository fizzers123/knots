"""Migration 0023 (LY-032): the append-only hunts of a work item, visible when it is."""

import psycopg
import pytest
from psycopg import errors, sql

type Conn = psycopg.Connection[tuple[object, ...]]

INSERT = (
    "INSERT INTO lakehouse_hunts (ticket_id, connector_id, connector_version, template_id, "
    "entity_id, since, until, rows, truncated, requested_by) VALUES "
    "(%s, 'databricks-lakehouse', 1, 'sign_ins_of_user', 'user:jmeier', %s, %s, %s, false, "
    "'rkeller')"
)
SINCE = "2026-05-10T00:00:00Z"
UNTIL = "2026-11-06T00:00:00Z"
ROWS = (
    '[{"entityIds": ["user:jmeier", "ip:198.51.100.10"], "at": "2026-05-11T07:12:00Z", "count": 2}]'
)


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def as_app(conn: Conn, clearance: str) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', '', true)",
        (clearance,),
    )


@pytest.fixture
def base(conn: Conn) -> Conn:
    """A team, an internal and a cid incident, a threat hunt and a firewall request."""
    conn.execute("INSERT INTO users (id, display_name, roles) VALUES ('rkeller', 'R', '{}')")
    conn.execute("INSERT INTO assignment_groups VALUES ('soc', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES "
        "('SEC-INC-0001', 'incident', 'x', 'new', 'medium', 'internal', '{}', 'soc'), "
        "('SEC-INC-0002', 'incident', 'x', 'new', 'high', 'cid', '{}', 'soc'), "
        "('SEC-HUN-0003', 'threat_hunt', 'x', 'open', 'low', 'internal', '{}', 'soc'), "
        "('FW-REQ-0004', 'firewall_request', 'x', 'open', 'low', 'internal', '{}', 'soc')"
    )
    return conn


def test_app_rw_inserts_and_reads_but_never_changes_a_hunt(base: Conn) -> None:
    as_app(base, "internal")
    base.execute(INSERT, ("SEC-INC-0001", SINCE, UNTIL, ROWS))
    base.execute(INSERT, ("SEC-HUN-0003", SINCE, UNTIL, "[]"))
    assert base.execute("SELECT count(*) FROM lakehouse_hunts").fetchone() == (2,)
    for statement in (
        "UPDATE lakehouse_hunts SET truncated = true",
        "UPDATE lakehouse_hunts SET rows = '[]'::jsonb",
        "DELETE FROM lakehouse_hunts",
        "TRUNCATE lakehouse_hunts",
    ):
        assert isinstance(fails(base, statement), errors.InsufficientPrivilege), statement


def test_a_hunt_is_visible_and_insertable_only_with_its_work_item(base: Conn) -> None:
    base.execute(INSERT, ("SEC-INC-0002", SINCE, UNTIL, ROWS))
    as_app(base, "confidential")
    assert base.execute("SELECT count(*) FROM lakehouse_hunts").fetchone() == (0,)
    error = fails(base, INSERT, ("SEC-INC-0002", SINCE, UNTIL, ROWS))
    assert isinstance(error, errors.InsufficientPrivilege)
    as_app(base, "cid")
    assert base.execute("SELECT count(*) FROM lakehouse_hunts").fetchone() == (1,)


@pytest.mark.parametrize(
    ("ticket", "since", "until", "rows"),
    [
        ("FW-REQ-0004", SINCE, UNTIL, "[]"),
        ("SEC-INC-0001", UNTIL, SINCE, "[]"),
        ("SEC-INC-0001", "2025-11-01T00:00:00Z", UNTIL, "[]"),
        ("SEC-INC-0001", SINCE, UNTIL, '{"rows": 1}'),
        ("SEC-INC-0001", SINCE, UNTIL, "[" + ",".join(["{}"] * 201) + "]"),
    ],
)
def test_the_checks_refuse_what_the_contract_refuses(
    base: Conn, ticket: str, since: str, until: str, rows: str
) -> None:
    error = fails(base, INSERT, (ticket, since, until, rows))
    assert isinstance(error, errors.CheckViolation)


V1 = "00000000-0000-4000-8000-0000000000d1"
HASH = "c" * 64


def _version(conn: Conn, status: str) -> None:
    conn.execute(
        "INSERT INTO connector_versions (id, connector_id, version, origin, content_sha256, "
        "compiled, compiled_sha256, script_hashes, schema_version, reads_changed, "
        "actions_changed, owner_approval_required, status, author_id, committed_at, "
        "synced_at) VALUES (%s, 'databricks-lakehouse', 1, 'baseline', %s, '{}'::jsonb, %s, "
        "'[]'::jsonb, 1, false, false, false, %s, 'vibesoar', now(), now())",
        (V1, HASH, HASH, status),
    )


def test_a_first_promotion_names_no_previous_version(conn: Conn) -> None:
    _version(conn, "in_prod")
    conn.execute(
        "INSERT INTO connector_activations (connector_id, version_id, from_version_id, kind, "
        "activated_by) VALUES ('databricks-lakehouse', %s, NULL, 'promote', 'admin2')",
        (V1,),
    )
    for kind in ("rollback", "upgrade"):
        error = fails(
            conn,
            "INSERT INTO connector_activations (connector_id, version_id, from_version_id, "
            "kind, activated_by) VALUES ('databricks-lakehouse', %s, NULL, %s, 'admin2')",
            (V1, kind),
        )
        assert isinstance(error, errors.CheckViolation), kind
