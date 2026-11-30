"""Migration 0048 (AN-010, ADR 0028 PD1): the ``data_breach`` type, its own
``discovered_at``, and the audited corrections of it.

The enum checks (type, topic, approval subjects) and the closed states are compared with
the contracts by ``test_knots_schema.py``; here: what is new in behaviour.
"""

import psycopg
import pytest
from psycopg import errors, sql

type Conn = psycopg.Connection[tuple[object, ...]]

TABLE = "ticket_discovered_corrections"
REASON = "The processor's first mail arrived earlier than noted."
CORRECT = (
    "INSERT INTO ticket_discovered_corrections "
    "(ticket_id, previous_at, corrected_at, reason, corrected_by) "
    "VALUES (%s, %s, %s, %s, 'dpo1')"
)
MOVE = "UPDATE tickets SET discovered_at = %s WHERE id = %s"
T1, T0, T_MINUS = "2026-10-29T10:00:00Z", "2026-10-29T08:00:00Z", "2026-10-29T07:00:00Z"


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def as_app(conn: Conn) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', 'confidential', true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', '', true)"
    )


@pytest.fixture
def breach(conn: Conn) -> str:
    conn.execute("INSERT INTO users (id, display_name, roles) VALUES ('dpo1', 'D', '{approver}')")
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability, topic) "
        "VALUES ('dpo-ch', 'DPO Switzerland', 'ticketing', 'data_protection'), "
        "('soc', 'SOC', 'detection', 'detection_response')"
    )
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id, discovered_at) VALUES "
        "('SEC-PDB-0901', 'data_breach', 'x', 'assessing', 'high', 'confidential', 'dpo-ch', %s), "
        "('SEC-INC-0901', 'incident', 'x', 'new', 'high', 'confidential', 'soc', %s)",
        (T1, T1),
    )
    return "SEC-PDB-0901"


def test_the_table_is_append_only_with_forced_rls_for_app_rw(conn: Conn) -> None:
    row = conn.execute(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = %s", (TABLE,)
    ).fetchone()
    assert row == (True, True)
    policies = conn.execute(
        "SELECT policyname, cmd, roles::text FROM pg_policies WHERE tablename = %s "
        "ORDER BY policyname",
        (TABLE,),
    ).fetchall()
    assert policies == [
        (f"{TABLE}_insert", "INSERT", "{app_rw}"),
        (f"{TABLE}_read", "SELECT", "{app_rw}"),
    ]
    privileges = conn.execute(
        "SELECT p, has_table_privilege('app_rw', %s, p), has_table_privilege('readonly', %s, p) "
        "FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) p",
        (TABLE, TABLE),
    ).fetchall()
    assert privileges == [
        ("SELECT", True, False),
        ("INSERT", True, False),
        ("UPDATE", False, False),
        ("DELETE", False, False),
        ("TRUNCATE", False, False),
    ]


def test_a_breach_always_carries_its_discovered_at(conn: Conn, breach: str) -> None:
    del breach
    error = fails(
        conn,
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id) VALUES "
        "('SEC-PDB-0902', 'data_breach', 'x', 'new', 'high', 'confidential', 'dpo-ch')",
    )
    assert isinstance(error, errors.CheckViolation)
    assert error.diag.constraint_name == "ck_tickets_breach_discovered"


def test_discovered_at_never_moves_without_its_correction(conn: Conn, breach: str) -> None:
    as_app(conn)
    error = fails(conn, MOVE, (T0, breach))
    assert isinstance(error, errors.InsufficientPrivilege)
    conn.execute(CORRECT, (breach, T1, T_MINUS, REASON))
    move_to_another_correction = fails(conn, MOVE, (T0, breach))
    assert isinstance(move_to_another_correction, errors.InsufficientPrivilege)
    conn.execute(CORRECT, (breach, T1, T0, REASON))
    conn.execute(MOVE, (T0, breach))
    row = conn.execute(
        "SELECT discovered_at = %s::timestamptz FROM tickets WHERE id = %s", (T0, breach)
    ).fetchone()
    assert row == (True,)


def test_the_owner_moves_it_only_with_a_correction_too(conn: Conn, breach: str) -> None:
    error = fails(conn, MOVE, (T0, breach))
    assert isinstance(error, errors.InsufficientPrivilege)


def test_an_incident_keeps_its_discovered_at_as_before(conn: Conn, breach: str) -> None:
    del breach
    as_app(conn)
    conn.execute(MOVE, (T0, "SEC-INC-0901"))
    error = fails(conn, CORRECT, ("SEC-INC-0901", T1, T0, REASON))
    assert isinstance(error, errors.InsufficientPrivilege)


def test_a_correction_needs_a_reason_and_a_change(conn: Conn, breach: str) -> None:
    as_app(conn)
    short = fails(conn, CORRECT, (breach, T1, T0, "too short"))
    assert isinstance(short, errors.CheckViolation)
    same = fails(conn, CORRECT, (breach, T1, T1, REASON))
    assert isinstance(same, errors.CheckViolation)


def test_corrections_are_never_changed_or_deleted(conn: Conn, breach: str) -> None:
    as_app(conn)
    conn.execute(CORRECT, (breach, T1, T0, REASON))
    for statement in (
        "UPDATE ticket_discovered_corrections SET reason = reason",
        "DELETE FROM ticket_discovered_corrections",
    ):
        error = fails(conn, statement)
        assert isinstance(error, errors.InsufficientPrivilege), statement


def test_an_append_only_trigger_holds_beyond_the_grants(conn: Conn) -> None:
    rows = conn.execute(
        "SELECT tgname FROM pg_trigger WHERE tgrelid = 'ticket_discovered_corrections'::regclass "
        "AND NOT tgisinternal"
    ).fetchall()
    assert rows == [("ticket_discovered_corrections_append_only",)]


CONFIG_TABLES = ("config_versions", "config_activations", "config_loads")


def _domain_check(conn: Conn, table: str) -> str:
    row = conn.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = %s",
        (f"ck_{table}_config_domain",),
    ).fetchone()
    assert row is not None, table
    definition = str(row[0])
    assert definition.startswith("CHECK ("), definition
    assert definition.endswith(")"), definition
    return definition.removeprefix("CHECK ")


@pytest.mark.parametrize("table", CONFIG_TABLES)
def test_the_config_domain_checks_accept_privacy_and_still_refuse_an_unknown_domain(
    conn: Conn, table: str
) -> None:
    """AN-012's ``privacy`` (ADR 0028 PD6) is allowed before its contract value exists;
    the check is evaluated as the database defines it, for each domain."""
    constraint_text_from_the_database = sql.SQL(_domain_check(conn, table))
    for domain, allowed in (("privacy", True), ("rbac", True), ("payroll", False)):
        row = conn.execute(
            sql.SQL("SELECT {} FROM (VALUES (%s::varchar)) AS v(domain)").format(
                constraint_text_from_the_database
            ),
            (domain,),
        ).fetchone()
        assert row == (allowed,), (table, domain)
