"""Migration 0056 (AN-022, ADR 0029 IR1, IR2, IR6, IRG6): the records of an insider case,
its collection requests and extensions, and ``insider_case_forget_evidence``.

Forced row level security on all three tables (a row follows its case's ticket), no grant
to ``readonly``, no delete for anyone; the trigger never changes, an outcome is recorded
once, a deletion erases only the texts of a closed case; a request is decided once, never
by its requester. Fictional: the case ``SEC-ITP-0961``."""

import psycopg
import pytest
from psycopg import errors, sql

type Conn = psycopg.Connection[tuple[object, ...]]

CASE, INCIDENT = "SEC-ITP-0961", "SEC-INC-0961"
REASON = "The DLP alert names a client list copied during the notice period."
SHA = "e" * 64
TABLES = ("insider_cases", "insider_collections", "insider_extensions")


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def as_app(conn: Conn, clearance: str = "cid") -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', '', true)",
        (clearance,),
    )


@pytest.fixture
def case(conn: Conn) -> str:
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('irt1', 'I', '{analyst_l2}'), ('legal1', 'L', '{legal_counsel}')"
    )
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability) VALUES ('irt', 'IR', 'ueba')"
    )
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id) VALUES (%s, 'insider_case', 'Insider risk case', 'investigating', "
        "'medium', 'cid', 'irt'), (%s, 'incident', 'x', 'new', 'high', 'confidential', 'irt')",
        (CASE, INCIDENT),
    )
    as_app(conn)
    conn.execute(
        "INSERT INTO insider_cases (ticket_id, trigger_kind, trigger_reference, trigger_summary, "
        "trigger_ticket_id, legal_entity_id, opened_by, opened_at, review_at, config_sha256) "
        "VALUES (%s, 'dlp_incident', %s, %s, %s, 'example-privatbank-ag', 'irt1', now(), "
        "now() + interval '30 days', %s)",
        (CASE, INCIDENT, REASON, INCIDENT, SHA),
    )
    return CASE


def test_every_table_has_forced_row_level_security_and_no_readonly_grant(conn: Conn) -> None:
    for table in TABLES:
        row = conn.execute(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = %s",
            (table,),
        ).fetchone()
        assert row == (True, True), table
        granted = conn.execute(
            "SELECT has_table_privilege('readonly', %s, 'SELECT'), "
            "has_table_privilege('app_rw', %s, 'DELETE')",
            (table, table),
        ).fetchone()
        assert granted == (False, False), table


def test_a_record_follows_its_case_under_row_level_security(conn: Conn, case: str) -> None:
    as_app(conn, "confidential")
    assert conn.execute("SELECT count(*) FROM insider_cases").fetchone() == (0,)
    as_app(conn, "cid")
    assert conn.execute("SELECT count(*) FROM insider_cases").fetchone() == (1,)


def test_the_trigger_never_changes_and_nothing_is_deleted(conn: Conn, case: str) -> None:
    for statement in (
        "UPDATE insider_cases SET trigger_reference = 'SEC-INC-0001'",
        "UPDATE insider_cases SET trigger_kind = 'hr_referral'",
        "UPDATE insider_cases SET opened_by = 'legal1'",
        "UPDATE insider_cases SET review_at = review_at - interval '1 day'",
        "DELETE FROM insider_cases",
    ):
        error = fails(conn, statement)
        assert isinstance(error, errors.InsufficientPrivilege), statement
    conn.execute("UPDATE insider_cases SET review_at = review_at + interval '30 days'")


def test_an_outcome_is_recorded_once_and_a_deletion_erases_only_texts(
    conn: Conn, case: str
) -> None:
    early = fails(conn, "UPDATE insider_cases SET deleted_at = now()")
    assert isinstance(early, errors.InsufficientPrivilege | errors.CheckViolation)
    conn.execute(
        "UPDATE insider_cases SET outcome_kind = 'no_finding', outcome_rationale = %s, "
        "outcome_recorded_by = 'irt1', outcome_recorded_at = now()",
        (REASON,),
    )
    again = fails(conn, "UPDATE insider_cases SET outcome_kind = 'referred_hr'")
    assert isinstance(again, errors.InsufficientPrivilege)
    keeps_text = fails(conn, "UPDATE insider_cases SET deleted_at = now()")
    assert isinstance(keeps_text, errors.InsufficientPrivilege | errors.CheckViolation)
    conn.execute(
        "UPDATE insider_cases SET trigger_reference = NULL, trigger_summary = NULL, "
        "outcome_rationale = NULL, deleted_at = now()"
    )
    row = conn.execute("SELECT trigger_kind, outcome_kind FROM insider_cases").fetchone()
    assert row == ("dlp_incident", "no_finding")
    after = fails(conn, "UPDATE insider_cases SET review_at = review_at + interval '1 day'")
    assert isinstance(after, errors.InsufficientPrivilege)


def test_a_request_is_decided_once_never_by_its_requester(conn: Conn, case: str) -> None:
    row = conn.execute(
        "INSERT INTO insider_extensions (case_id, reason, requested_by, requested_at, days) "
        "VALUES (%s, %s, 'irt1', now(), 30) RETURNING id",
        (CASE, REASON),
    ).fetchone()
    assert row is not None
    extension = row[0]
    own = fails(
        conn,
        "UPDATE insider_extensions SET status = 'approved', decided_by = 'irt1', "
        "decided_at = now(), review_at = now() WHERE id = %s",
        (extension,),
    )
    assert isinstance(own, errors.CheckViolation)
    conn.execute(
        "UPDATE insider_extensions SET status = 'approved', decided_by = 'legal1', "
        "decided_at = now(), review_at = now() + interval '60 days' WHERE id = %s",
        (extension,),
    )
    twice = fails(
        conn, "UPDATE insider_extensions SET status = 'rejected' WHERE id = %s", (extension,)
    )
    assert isinstance(twice, errors.InsufficientPrivilege | errors.CheckViolation)
    erased = fails(conn, "UPDATE insider_extensions SET reason = NULL WHERE id = %s", (extension,))
    assert isinstance(erased, errors.InsufficientPrivilege)
    future = fails(
        conn,
        "INSERT INTO insider_collections (case_id, reason, requested_by, requested_at, sources, "
        "window_start, window_end) VALUES (%s, %s, 'irt1', now(), '{mail}', now() - "
        "interval '5 days', now() + interval '1 day')",
        (CASE, REASON),
    )
    assert isinstance(future, errors.CheckViolation), "never a window into the future (IRG3)"


def test_the_evidence_copies_go_only_once_the_outcome_is_recorded(conn: Conn, case: str) -> None:
    open_case = fails(conn, "SELECT insider_case_forget_evidence(%s)", (CASE,))
    assert isinstance(open_case, errors.InsufficientPrivilege)
    conn.execute(
        "UPDATE insider_cases SET outcome_kind = 'no_finding', outcome_rationale = %s, "
        "outcome_recorded_by = 'irt1', outcome_recorded_at = now()",
        (REASON,),
    )
    assert conn.execute("SELECT insider_case_forget_evidence(%s)", (CASE,)).fetchone() == (0,)
