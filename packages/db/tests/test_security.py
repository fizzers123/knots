"""NFR-05, NFR-06, NFR-07 at the database level."""

import psycopg
import pytest
from psycopg import errors

type Conn = psycopg.Connection[tuple[object, ...]]

GENESIS = "0" * 64
HASH = "a" * 64


@pytest.fixture
def audit_row(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO audit_log (seq, actor_id, action, resource, outcome, prev_hash, hash) "
        "VALUES (1, 'rkeller', 'ticket.view', 'ticket:SEC-INC-48213', 'success', %s, %s)",
        (GENESIS, HASH),
    )


def as_role(conn: Conn, role: str) -> None:
    conn.execute(psycopg.sql.SQL("SET LOCAL ROLE {}").format(psycopg.sql.Identifier(role)))


def test_audit_append_can_insert_and_read(conn: Conn) -> None:
    as_role(conn, "audit_append")
    conn.execute(
        "INSERT INTO audit_log (seq, action, resource, outcome, prev_hash, hash) "
        "VALUES (1, 'x', 'y', 'success', %s, %s)",
        (GENESIS, HASH),
    )
    assert conn.execute("SELECT count(*) FROM audit_log").fetchone() == (1,)


@pytest.mark.usefixtures("audit_row")
@pytest.mark.parametrize(
    "statement",
    ["UPDATE audit_log SET outcome = 'denied'", "DELETE FROM audit_log", "TRUNCATE audit_log"],
)
def test_audit_append_cannot_change_the_log(conn: Conn, statement: str) -> None:
    as_role(conn, "audit_append")
    with pytest.raises(errors.InsufficientPrivilege):
        conn.execute(statement)


@pytest.mark.usefixtures("audit_row")
@pytest.mark.parametrize(
    "statement",
    ["UPDATE audit_log SET outcome = 'denied'", "DELETE FROM audit_log", "TRUNCATE audit_log"],
)
def test_even_the_owner_cannot_change_the_log(conn: Conn, statement: str) -> None:
    with pytest.raises(errors.InsufficientPrivilege, match="append-only"):
        conn.execute(statement)


def test_audit_append_cannot_touch_business_tables(conn: Conn) -> None:
    as_role(conn, "audit_append")
    with pytest.raises(errors.InsufficientPrivilege):
        conn.execute("SELECT * FROM tickets")


def test_app_rw_cannot_write_the_audit_log(conn: Conn) -> None:
    as_role(conn, "app_rw")
    with pytest.raises(errors.InsufficientPrivilege):
        conn.execute(
            "INSERT INTO audit_log (seq, action, resource, outcome, prev_hash, hash) "
            "VALUES (1, 'x', 'y', 'success', %s, %s)",
            (GENESIS, HASH),
        )


def test_app_rw_can_write_business_tables(conn: Conn) -> None:
    """Since 0040 an event needs a ticket the session sees (FT-080): an internal one."""
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability) "
        "VALUES ('soc-l1-security', 'SOC L1', 'detection')"
    )
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id) VALUES ('SEC-INC-60010', 'incident', 'Internal', 'new', 'low', "
        "'internal', 'soc-l1-security')"
    )
    as_role(conn, "app_rw")
    conn.execute(
        "INSERT INTO outbox (event_type, aggregate_type, aggregate_id) "
        "VALUES ('ticket.created', 'ticket', 'SEC-INC-60010')"
    )
    conn.execute("SELECT nextval('ticket_number_seq')")


def test_readonly_cannot_write_or_read_secret_refs(conn: Conn) -> None:
    as_role(conn, "readonly")
    conn.execute("SELECT count(*) FROM tickets")
    with pytest.raises(errors.InsufficientPrivilege):
        conn.execute("SELECT * FROM secrets_ref")


def test_readonly_cannot_insert(conn: Conn) -> None:
    as_role(conn, "readonly")
    with pytest.raises(errors.InsufficientPrivilege):
        conn.execute("INSERT INTO assignment_groups VALUES ('x', 'X', 'detection')")


def _seed_people(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO users (id, display_name) VALUES ('rhuber', 'R. Huber'), "
        "('msteiner', 'M. Steiner')"
    )


def test_approver_must_differ_from_requester(conn: Conn) -> None:
    _seed_people(conn)
    with pytest.raises(errors.CheckViolation, match="four_eyes"):
        conn.execute(
            "INSERT INTO approvals (subject_type, subject_id, requested_by, approver_id, "
            "decision, decided_at) VALUES ('ticket', 'FW-REQ-31402', 'rhuber', 'rhuber', "
            "'approve', now())"
        )


def test_a_decision_needs_approver_and_time(conn: Conn) -> None:
    _seed_people(conn)
    with pytest.raises(errors.CheckViolation, match="decided_together"):
        conn.execute(
            "INSERT INTO approvals (subject_type, subject_id, requested_by, decision) "
            "VALUES ('ticket', 'FW-REQ-31402', 'rhuber', 'approve')"
        )


def test_unknown_enum_values_are_rejected(conn: Conn) -> None:
    with pytest.raises(errors.CheckViolation):
        conn.execute("INSERT INTO assignment_groups VALUES ('x', 'X', 'coffee')")


def test_unknown_roles_are_rejected(conn: Conn) -> None:
    with pytest.raises(errors.CheckViolation, match="roles_known"):
        conn.execute("INSERT INTO users (id, display_name, roles) VALUES ('x', 'X', '{root}')")


def test_rls_policies_are_enabled(conn: Conn) -> None:
    """``tickets_topology_counts`` (0018) is for the owner only, while topology_counts()
    runs (GP-011)."""
    policies = conn.execute(
        "SELECT tablename, policyname FROM pg_policies WHERE tablename IN "
        "('tickets', 'activity_entries') ORDER BY tablename, policyname"
    ).fetchall()
    assert policies == [
        ("activity_entries", "activity_entries_by_classification"),
        ("activity_entries", "activity_entries_by_grant"),
        ("tickets", "tickets_by_classification"),
        ("tickets", "tickets_by_grant"),
        ("tickets", "tickets_topology_counts"),
    ]
    enabled = conn.execute(
        "SELECT relname, relrowsecurity FROM pg_class "
        "WHERE relname IN ('tickets', 'activity_entries') ORDER BY relname"
    ).fetchall()
    assert enabled == [("activity_entries", True), ("tickets", True)]


def test_classification_rank_orders_levels(conn: Conn) -> None:
    row = conn.execute(
        "SELECT classification_rank('internal'), classification_rank('confidential'), "
        "classification_rank('cid')"
    ).fetchone()
    assert row == (1, 2, 3)


def _ticket_fixture(conn: Conn) -> None:
    conn.execute("INSERT INTO assignment_groups VALUES ('soc', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES "
        "('SEC-INC-0001', 'incident', 'a', 'new', 'low', 'internal', '{}', 'soc'), "
        "('SEC-INC-0002', 'incident', 'b', 'new', 'low', 'cid', '{descriptionMd}', 'soc')"
    )


def test_rls_hides_cid_rows_from_app_rw_without_grant(conn: Conn) -> None:
    _ticket_fixture(conn)
    as_role(conn, "app_rw")
    conn.execute("SET LOCAL vibesoar.max_classification = 'internal'")
    assert conn.execute("SELECT id FROM tickets ORDER BY id").fetchall() == [("SEC-INC-0001",)]
    conn.execute("SET LOCAL vibesoar.ticket_grants = 'SEC-INC-0002'")
    assert conn.execute("SELECT count(*) FROM tickets").fetchone() == (2,)


def test_classification_downgrade_needs_approval(conn: Conn) -> None:
    _ticket_fixture(conn)
    conn.execute("UPDATE tickets SET classification = 'cid' WHERE id = 'SEC-INC-0001'")
    with pytest.raises(errors.InsufficientPrivilege, match="reclassification"):
        conn.execute(
            "UPDATE tickets SET classification = 'internal', cid_fields = '{}' "
            "WHERE id = 'SEC-INC-0002'"
        )


def test_approved_downgrade_is_allowed(conn: Conn) -> None:
    _ticket_fixture(conn)
    conn.execute("SET LOCAL vibesoar.reclassify_approved = 'on'")
    conn.execute(
        "UPDATE tickets SET classification = 'internal', cid_fields = '{}' "
        "WHERE id = 'SEC-INC-0002'"
    )


def test_activity_versions_are_append_only(conn: Conn) -> None:
    _ticket_fixture(conn)
    conn.execute("INSERT INTO users (id, display_name) VALUES ('rkeller', 'R. Keller')")
    entry = conn.execute(
        "INSERT INTO activity_entries (ticket_id, kind, actor_id, text_md) "
        "VALUES ('SEC-INC-0001', 'comment', 'rkeller', 'v2') RETURNING id"
    ).fetchone()
    assert entry is not None
    conn.execute(
        "INSERT INTO activity_entry_versions (entry_id, ticket_id, version, text_md, "
        "classification, edited_by) VALUES (%s, 'SEC-INC-0001', 1, 'v1', 'internal', 'rkeller')",
        (entry[0],),
    )
    with pytest.raises(errors.InsufficientPrivilege, match="append-only"):
        conn.execute("UPDATE activity_entry_versions SET text_md = 'rewritten'")


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM outbox",
        "UPDATE outbox SET audit_processed_at = now()",
        "UPDATE outbox SET payload = '{}'",
    ],
)
def test_app_rw_cannot_drop_or_pre_mark_outbox_events(conn: Conn, statement: str) -> None:
    as_role(conn, "app_rw")
    with pytest.raises(errors.InsufficientPrivilege):
        conn.execute(statement)


def test_app_rw_may_mark_activity_processed(conn: Conn) -> None:
    as_role(conn, "app_rw")
    conn.execute("UPDATE outbox SET activity_processed_at = now()")
