"""Migration 0054 (AN-013, ADR 0028 PD1 to PD4): the records of a personal-data breach.

Forced row level security following the ticket on every table, ``app_rw`` reads and adds,
never changes (a notice's sending once only), ``readonly`` sees nothing.
"""

import json

import psycopg
import pytest
from psycopg import errors, sql

type Conn = psycopg.Connection[tuple[object, ...]]

TABLES = ("breaches", "breach_assessment_revisions", "breach_drafts", "breach_notices")
SHA = "a" * 64
T0 = "2026-10-29T08:00:00Z"


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def as_app(conn: Conn, clearance: str = "confidential") -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', '', true)",
        (clearance,),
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
        "('SEC-PDB-0902', 'data_breach', 'x', 'assessing', 'high', 'cid', 'dpo-ch', %s), "
        "('SEC-INC-0901', 'incident', 'x', 'new', 'high', 'confidential', 'soc', %s)",
        (T0, T0, T0),
    )
    return "SEC-PDB-0901"


def add_records(conn: Conn, ticket: str) -> None:
    """As ``app_rw`` cleared for ``cid`` (the owner has no policy on these tables)."""
    as_app(conn, "cid")
    conn.execute(
        "INSERT INTO breaches (ticket_id, controller_id, discovered_rationale) "
        "VALUES (%s, 'example-privatbank-ag', 'Seen by the analyst.')",
        (ticket,),
    )
    conn.execute(
        "INSERT INTO breach_assessment_revisions "
        "(ticket_id, revision, content, sha256, assessed_by, assessed_at) "
        "VALUES (%s, 1, %s, %s, 'dpo1', %s)",
        (ticket, json.dumps({"rationaleMd": "x"}), SHA, T0),
    )
    conn.execute(
        "INSERT INTO breach_drafts (ticket_id, regime_id, rule_id, text_md, sha256, "
        "cid_removed, assessment_revision, author_id) "
        "VALUES (%s, 'fadp-art24', 'report', 'A draft.', %s, false, 1, 'dpo1')",
        (ticket, SHA),
    )
    conn.execute(
        "INSERT INTO breach_notices (ticket_id, template_id, sections, sha256, "
        "assessment_revision, author_id) VALUES (%s, 'letter', %s, %s, 1, 'dpo1')",
        (ticket, json.dumps([{"section": "contact", "textMd": "x"}]), SHA),
    )


def test_every_table_has_forced_rls_and_the_grants_of_0048(conn: Conn) -> None:
    for table in TABLES:
        row = conn.execute(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = %s",
            (table,),
        ).fetchone()
        assert row == (True, True), table
        privileges = conn.execute(
            "SELECT p, has_table_privilege('app_rw', %s, p), "
            "has_table_privilege('readonly', %s, p) "
            "FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) p",
            (table, table),
        ).fetchall()
        assert privileges == [
            ("SELECT", True, False),
            ("INSERT", True, False),
            ("UPDATE", False, False),
            ("DELETE", False, False),
            ("TRUNCATE", False, False),
        ], table
    sent = conn.execute(
        "SELECT column_name FROM information_schema.column_privileges "
        "WHERE table_name = 'breach_notices' AND grantee = 'app_rw' "
        "AND privilege_type = 'UPDATE' ORDER BY column_name"
    ).fetchall()
    assert [c for (c,) in sent] == [
        "sent_at",
        "sent_channel",
        "sent_confirmed_by",
        "sent_mailing_reference",
        "sent_recipient_count",
        "sent_recorded_at",
    ]


def test_rows_follow_their_ticket(conn: Conn, breach: str) -> None:
    add_records(conn, breach)
    add_records(conn, "SEC-PDB-0902")
    conn.execute("RESET ROLE")
    as_app(conn, "confidential")
    for table in TABLES:
        (count,) = conn.execute(f"SELECT count(*) FROM {table}").fetchone() or (0,)  # noqa: S608 - test constants, no input
        assert count == 1, table
    hidden = fails(
        conn,
        "INSERT INTO breach_drafts (ticket_id, regime_id, rule_id, text_md, sha256, "
        "cid_removed, assessment_revision, author_id) "
        "VALUES ('SEC-PDB-0902', 'fadp-art24', 'report', 'x', %s, false, 1, 'dpo1')",
        (SHA,),
    )
    assert isinstance(hidden, errors.InsufficientPrivilege)


def test_records_belong_to_breaches_only(conn: Conn, breach: str) -> None:
    del breach
    as_app(conn)
    error = fails(
        conn,
        "INSERT INTO breaches (ticket_id, controller_id, discovered_rationale) "
        "VALUES ('SEC-INC-0901', 'example-privatbank-ag', 'x')",
    )
    assert isinstance(error, errors.InsufficientPrivilege)


@pytest.mark.parametrize("table", TABLES[:3])
def test_breach_revisions_and_drafts_never_change(conn: Conn, breach: str, table: str) -> None:
    add_records(conn, breach)
    for template in ("UPDATE {} SET created_at = now()", "DELETE FROM {}"):
        statement = sql.SQL(template).format(sql.Identifier(table)).as_string(conn)
        error = fails(conn, statement)
        assert isinstance(error, errors.InsufficientPrivilege), (table, statement)


def test_a_notice_records_its_sending_once_and_nothing_else(conn: Conn, breach: str) -> None:
    add_records(conn, breach)
    record = (
        "UPDATE breach_notices SET sent_channel = 'letter', sent_recipient_count = 350, "
        "sent_at = %s, sent_mailing_reference = 'MAIL-1', sent_confirmed_by = 'dpo1', "
        "sent_recorded_at = %s"
    )
    error = fails(conn, "UPDATE breach_notices SET sha256 = %s", ("b" * 64,))
    assert isinstance(error, errors.InsufficientPrivilege)
    conn.execute(record, (T0, T0))
    again = fails(conn, record, (T0, T0))
    assert isinstance(again, errors.InsufficientPrivilege)
    removed = fails(conn, "DELETE FROM breach_notices")
    assert isinstance(removed, errors.InsufficientPrivilege)


def test_a_sending_is_recorded_whole(conn: Conn, breach: str) -> None:
    add_records(conn, breach)
    error = fails(conn, "UPDATE breach_notices SET sent_at = %s", (T0,))
    assert isinstance(error, errors.CheckViolation)


def test_a_revision_number_is_unique_per_breach(conn: Conn, breach: str) -> None:
    add_records(conn, breach)
    error = fails(
        conn,
        "INSERT INTO breach_assessment_revisions "
        "(ticket_id, revision, content, sha256, assessed_by, assessed_at) "
        "VALUES (%s, 1, '{}', %s, 'dpo1', %s)",
        (breach, SHA, T0),
    )
    assert isinstance(error, errors.UniqueViolation)
