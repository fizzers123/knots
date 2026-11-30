"""Migration 0011 (KN-003): new ticket columns and triggers, row level security on the new
ticket-scoped tables and on signals, counts-only statistics, and the four-eyes CHECKs."""

import re

import psycopg
import pytest
from psycopg import errors, sql
from sqlalchemy import Enum

from vibesoar_contracts.enums import TicketType
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db.models import Base

type Conn = psycopg.Connection[tuple[object, ...]]

GROUP = "soc"
SHA = "a" * 40
HASH = "b" * 64
PENDING_DB_VALUES: dict[tuple[str, str], str] = {}
"""Values a migration already allows that the contract does not have yet, by enum CHECK
name and value, with the issue that adds the contract value. The owning issue removes its
entry; the test below fails if a pending value is in the model's enum or missing from the
CHECK. (Migration 0048 of AN-010 allowed ``privacy``, ADR 0028 PD6; AN-012 added
``ConfigDomainId.PRIVACY`` with its ``PrivacySpec`` and removed it. Migration 0050 of
AN-020 allowed ``insider``, ADR 0029 IR8; AN-021 added ``ConfigDomainId.INSIDER`` with its
``InsiderSpec`` and removed it.)"""


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    """Run ``statement`` in a savepoint and return the error it raised."""
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def as_role(conn: Conn, role: str) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))


def person_scope(conn: Conn, clearance: str = "internal", grants: str = "") -> None:
    """A person's scope as ``vibesoar_api.authz.apply_row_security`` sets it."""
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', %s, true), "
        "set_config('vibesoar.system_scope', '', true)",
        (clearance, grants),
    )


@pytest.fixture
def base(conn: Conn) -> Conn:
    """Two users, a group, an internal and a cid ticket (as the superuser)."""
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('jmeier', 'Jana Meier', '{employee}'), ('rkeller', 'R. Keller', '{analyst_l2}'), "
        "('admin1', 'Platform Admin', '{platform_admin}'), "
        "('admin2', 'Second Admin', '{platform_admin}'), ('pfrei', 'P. Frei', '{soc_lead}')"
    )
    conn.execute("INSERT INTO assignment_groups VALUES ('soc', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id, requester_id) VALUES "
        "('SEC-RPT-0001', 'security_report', 'Phishing?', 'new', 'medium', 'internal', '{}', "
        "'soc', 'jmeier'), "
        "('SEC-INC-0002', 'incident', 'x', 'new', 'high', 'cid', '{descriptionMd}', 'soc', "
        "NULL)"
    )
    return conn


def test_migrated_enum_checks_match_the_models(conn: Conn) -> None:
    """Alembic does not compare CHECK constraints, so a new enum value without a migration
    would only fail at runtime. Every enum CHECK holds exactly the model's values."""
    defs = {
        (table, name): definition
        for table, name, definition in conn.execute(
            "SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) "
            "FROM pg_constraint WHERE contype = 'c' AND connamespace = 'public'::regnamespace"
        )
    }
    checked = 0
    for table in Base.metadata.sorted_tables:
        for column in table.columns:
            if isinstance(column.type, Enum):
                definition = str(defs[(table.name, f"ck_{table.name}_{column.type.name}")])
                pending = {v for (name, v) in PENDING_DB_VALUES if name == column.type.name}
                assert not pending & set(column.type.enums), (table.name, column.name)
                expected = set(column.type.enums) | pending
                assert set(re.findall(r"'([^']*)'", definition)) == expected, (
                    table.name,
                    column.name,
                )
                checked += 1
    assert checked > 30
    roles = str(defs[("users", "ck_users_roles_known")])
    assert {"employee", "soc_lead"} <= set(re.findall(r"'([^']*)'", roles))


def test_closed_states_match_the_workflows(conn: Conn) -> None:
    for ticket_type in TicketType:
        workflow = workflow_for(ticket_type)
        for state in workflow.states:
            row = conn.execute(
                "SELECT ticket_closed_state(%s, %s)", (ticket_type.value, state)
            ).fetchone()
            assert row == (state in workflow.closed_states,), (ticket_type, state)
    assert conn.execute("SELECT ticket_closed_state('unknown', 'closed')").fetchone() == (False,)


def test_priority_rank_orders_critical_first(conn: Conn) -> None:
    row = conn.execute(
        "SELECT priority_rank('critical'), priority_rank('high'), priority_rank('medium'), "
        "priority_rank('low')"
    ).fetchone()
    assert row == (4, 3, 2, 1)


def _ticket(conn: Conn, ticket_id: str) -> tuple[object, ...]:
    row = conn.execute(
        "SELECT state, updated_at, closed_at FROM tickets WHERE id = %s", (ticket_id,)
    ).fetchone()
    assert row is not None
    return row


def test_updated_at_follows_changes_unless_the_writer_sets_it(base: Conn) -> None:
    assert _ticket(base, "SEC-RPT-0001")[1] is None
    base.execute("UPDATE tickets SET title = 'Phishing' WHERE id = 'SEC-RPT-0001'")
    first = _ticket(base, "SEC-RPT-0001")[1]
    assert first is not None
    base.execute(
        "UPDATE tickets SET title = 'P', updated_at = '2026-10-30T09:00:00Z' "
        "WHERE id = 'SEC-RPT-0001'"
    )
    row = base.execute(
        "SELECT updated_at = '2026-10-30T09:00:00Z'::timestamptz FROM tickets "
        "WHERE id = 'SEC-RPT-0001'"
    ).fetchone()
    assert row == (True,)


def test_closed_at_is_set_on_closing_and_cleared_on_reopening(base: Conn) -> None:
    """closed_at outside a closed state is cleared, whatever the writer says."""
    base.execute("UPDATE tickets SET state = 'triage' WHERE id = 'SEC-RPT-0001'")
    assert _ticket(base, "SEC-RPT-0001")[2] is None
    base.execute(
        "UPDATE tickets SET state = 'closed', report_outcome = 'no_threat', "
        "outcome_text = 'Nothing malicious.' WHERE id = 'SEC-RPT-0001'"
    )
    state, updated_at, closed_at = _ticket(base, "SEC-RPT-0001")
    assert (state, closed_at) == ("closed", updated_at)
    base.execute("UPDATE tickets SET state = 'in_progress' WHERE id = 'SEC-INC-0002'")
    base.execute("UPDATE tickets SET state = 'resolved' WHERE id = 'SEC-INC-0002'")
    assert _ticket(base, "SEC-INC-0002")[2] is not None
    base.execute("UPDATE tickets SET state = 'in_progress' WHERE id = 'SEC-INC-0002'")
    assert _ticket(base, "SEC-INC-0002")[2] is None
    base.execute("UPDATE tickets SET closed_at = now() WHERE id = 'SEC-INC-0002'")
    assert _ticket(base, "SEC-INC-0002")[2] is None


def test_inserted_closed_ticket_gets_its_last_update_as_closed_at(base: Conn) -> None:
    base.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id, created_at, updated_at) VALUES ('SEC-FND-0003', 'finding', 'f', "
        "'verified', 'low', 'internal', 'soc', '2026-01-01Z', '2026-02-01Z')"
    )
    row = base.execute(
        "SELECT closed_at = '2026-02-01Z'::timestamptz FROM tickets WHERE id = 'SEC-FND-0003'"
    ).fetchone()
    assert row == (True,)


def test_report_outcome_is_for_security_reports_only(base: Conn) -> None:
    with pytest.raises(errors.CheckViolation, match="report_outcome_type"):
        base.execute("UPDATE tickets SET report_outcome = 'duplicate' WHERE id = 'SEC-INC-0002'")


SCOPED = ("ticket_watchers", "ticket_services", "finding_details", "exception_details")


def test_new_tables_have_forced_rls(conn: Conn) -> None:
    rows = conn.execute(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = ANY(%s)",
        (
            [
                *SCOPED,
                "advisory_applicability",
                "automation_runs",
                "signals",
            ],
        ),
    ).fetchall()
    assert len(rows) == 7
    assert all(enabled and forced for _, enabled, forced in rows)


def _ticket_scoped_rows(conn: Conn, ticket_id: str) -> None:
    conn.execute(
        "INSERT INTO users (id, display_name) VALUES ('owner1', 'O. One') ON CONFLICT DO NOTHING"
    )
    conn.execute(
        "INSERT INTO services (id, name, criticality, data_classification, owner_id, "
        "business_unit) VALUES ('AA-1001', 'Payments', 'tier0', 'confidential', 'owner1', 'Ops') "
        "ON CONFLICT DO NOTHING"
    )
    conn.execute(
        "INSERT INTO ticket_watchers (ticket_id, user_id) VALUES (%s, 'rkeller')", (ticket_id,)
    )
    conn.execute(
        "INSERT INTO ticket_services (ticket_id, service_id) VALUES (%s, 'AA-1001')", (ticket_id,)
    )


def test_ticket_scoped_rows_follow_their_ticket(base: Conn) -> None:
    _ticket_scoped_rows(base, "SEC-RPT-0001")
    _ticket_scoped_rows(base, "SEC-INC-0002")
    base.execute(
        "INSERT INTO finding_details (ticket_id, source, reference, remediation_owner_id, due_at) "
        "VALUES ('SEC-INC-0002', 'internal_audit', 'IA-2026-14', 'rkeller', now())"
    )
    as_role(base, "app_rw")
    person_scope(base, "internal")
    for table in ("ticket_watchers", "ticket_services"):
        ids = base.execute(sql.SQL("SELECT ticket_id FROM {}").format(sql.Identifier(table)))
        assert [r[0] for r in ids] == ["SEC-RPT-0001"], table
    assert base.execute("SELECT count(*) FROM finding_details").fetchone() == (0,)
    person_scope(base, "internal", grants="SEC-INC-0002")
    assert base.execute("SELECT count(*) FROM ticket_watchers").fetchone() == (2,)
    assert base.execute("SELECT count(*) FROM finding_details").fetchone() == (1,)


def test_app_rw_cannot_attach_rows_to_a_hidden_ticket(base: Conn) -> None:
    as_role(base, "app_rw")
    person_scope(base, "internal")
    with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):
        base.execute(
            "INSERT INTO ticket_watchers (ticket_id, user_id) VALUES ('SEC-INC-0002', 'jmeier')"
        )


@pytest.mark.parametrize("role", ["readonly", "vibesoar_owner"])
def test_readonly_and_owner_see_no_ticket_scoped_rows(base: Conn, role: str) -> None:
    _ticket_scoped_rows(base, "SEC-RPT-0001")
    as_role(base, role)
    person_scope(base, "cid")
    base.execute("SELECT set_config('vibesoar.system_scope', 'on', true)")
    assert base.execute("SELECT count(*) FROM ticket_watchers").fetchone() == (0,)
    assert base.execute("SELECT count(*) FROM signals").fetchone() == (0,)


def _signals(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO signals (source_id, external_id, kind, severity, title, observed_at, "
        "received_at, ticket_id, disposition, classification) VALUES "
        "('defender-xdr', 'a1', 'alert', 'high', 'linked', '2026-10-30T08:00Z', "
        "'2026-10-30T08:01Z', 'SEC-RPT-0001', 'correlated', 'internal'), "
        "('defender-xdr', 'a2', 'alert', 'low', 'unlinked', '2026-10-30T08:00Z', "
        "'2026-10-30T08:03Z', NULL, 'new', 'internal'), "
        "('defender-xdr', 'a3', 'alert', 'low', 'suppressed', '2026-10-30T09:10Z', "
        "'2026-10-30T09:11Z', NULL, 'suppressed', 'internal'), "
        "('sentinel', 'b1', 'alert', 'high', 'cid case', '2026-10-30T08:00Z', "
        "'2026-10-30T08:00Z', 'SEC-INC-0002', 'correlated', 'cid')"
    )
    conn.execute(
        "INSERT INTO signal_intake_counters (source_id, bucket_start, rejected, duplicates) "
        "VALUES ('defender-xdr', '2026-10-30T08:00Z', 2, 1)"
    )


def _titles(conn: Conn) -> list[object]:
    return [r[0] for r in conn.execute("SELECT title FROM signals ORDER BY title")]


def test_signals_follow_their_ticket_and_unlinked_need_the_scope(base: Conn) -> None:
    """A grant on the cid ticket does not lift the signal's own classification."""
    _signals(base)
    as_role(base, "app_rw")
    person_scope(base, "internal")
    assert _titles(base) == ["linked"]
    base.execute("SELECT set_config('vibesoar.unlinked_signals', 'on', true)")
    assert _titles(base) == ["linked", "suppressed", "unlinked"]
    person_scope(base, "internal", grants="SEC-INC-0002")
    assert "cid case" not in _titles(base)
    base.execute("SELECT set_config('vibesoar.system_scope', 'on', true)")
    assert len(_titles(base)) == 4


def test_unique_source_and_external_id(base: Conn) -> None:
    _signals(base)
    with pytest.raises(errors.UniqueViolation):
        base.execute(
            "INSERT INTO signals (source_id, external_id, kind, severity, title, observed_at, "
            "disposition) VALUES ('defender-xdr', 'a1', 'alert', 'high', 'again', now(), 'new')"
        )


def test_signal_stats_give_counts_without_rows(base: Conn) -> None:
    """platform_admin's path: no visible signal, yet the counts of all of them (ADR 0013).
    The function leaves nothing behind, and the setting gives app_rw nothing."""
    _signals(base)
    as_role(base, "app_rw")
    person_scope(base, "internal")
    assert base.execute("SELECT count(*) FROM signals WHERE ticket_id IS NULL").fetchone() == (0,)
    rows = base.execute(
        "SELECT source_id, bucket_start = '2026-10-30T08:00Z'::timestamptz, received, new, "
        "correlated, suppressed, rejected, duplicates FROM signal_stats("
        "'2026-10-30T00:00Z', '2026-10-31T00:00Z', 'hour') ORDER BY 1, 2 DESC"
    ).fetchall()
    assert rows == [
        ("defender-xdr", True, 2, 1, 1, 0, 2, 1),
        ("defender-xdr", False, 1, 0, 0, 1, 0, 0),
        ("sentinel", True, 1, 0, 1, 0, 0, 0),
    ]
    day = base.execute(
        "SELECT received, lag_median_seconds FROM signal_stats("
        "'2026-10-30T00:00Z', '2026-10-31T00:00Z', 'day', 'defender-xdr')"
    ).fetchall()
    assert day == [(3, 60.0)]
    assert base.execute("SELECT current_setting('vibesoar.signal_stats', true)").fetchone() == ("",)
    base.execute("SELECT set_config('vibesoar.signal_stats', 'on', true)")
    assert base.execute("SELECT count(*) FROM signals WHERE ticket_id IS NULL").fetchone() == (0,)


@pytest.mark.parametrize(
    ("start", "end", "bucket"),
    [
        ("2026-10-01Z", "2026-11-10Z", "hour"),
        ("2026-10-02Z", "2026-10-01Z", "day"),
        ("2026-10-01Z", "2026-10-02Z", "minute"),
    ],
)
def test_signal_stats_reject_bad_ranges(base: Conn, start: str, end: str, bucket: str) -> None:
    as_role(base, "app_rw")
    with pytest.raises(errors.InvalidParameterValue):
        base.execute("SELECT * FROM signal_stats(%s, %s, %s)", (start, end, bucket))


def test_readonly_cannot_call_signal_stats(base: Conn) -> None:
    as_role(base, "readonly")
    with pytest.raises(errors.InsufficientPrivilege):
        base.execute("SELECT * FROM signal_stats(now() - interval '1 day', now(), 'hour')")


def _flow(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO flows (id, name, stage, repository_path) "
        "VALUES ('defender-normalise', 'Defender', 'normalise', 'flows/defender-normalise/')"
    )


def _version(conn: Conn, **columns: object) -> None:
    values: dict[str, object] = {
        "flow_id": "defender-normalise",
        "version": 1,
        "commit_sha": SHA,
        "branch": "main",
        "notebook_sha256": HASH,
        "test_sha256": HASH,
        "author_id": "admin1",
        "committed_at": "2026-10-30T08:00Z",
        "status": "draft",
        **columns,
    }
    names = sql.SQL(", ").join(sql.Identifier(k) for k in values)
    marks = sql.SQL(", ").join(sql.Placeholder() for _ in values)
    conn.execute(
        sql.SQL("INSERT INTO flow_versions ({}) VALUES ({})").format(names, marks),
        list(values.values()),
    )


REPORT = {
    "test_passed": True,
    "tests_run": 3,
    "tests_failed": 0,
    "test_ran_at": "2026-10-30T08:05Z",
}
DEPLOYED = {"deployed_by": "admin1", "deployed_at": "2026-10-30T08:10Z"}


def test_a_flow_version_runs_in_prod_only_promoted_by_another_admin(base: Conn) -> None:
    _flow(base)
    with pytest.raises(errors.CheckViolation, match="promoter_not_author"):
        _version(
            base,
            **REPORT,
            **DEPLOYED,
            coverage_percent=100,
            status="in_prod",
            environment="PROD",
            promoted_by="admin1",
            promoted_at="2026-10-30T09:00Z",
        )


def test_promotion_needs_a_passing_full_coverage_report(base: Conn) -> None:
    _flow(base)
    _version(base, **REPORT, coverage_percent="99.5")
    with pytest.raises(errors.CheckViolation, match="sufficient_test"):
        base.execute(
            "UPDATE flow_versions SET status = 'in_prod', environment = 'PROD', "
            "deployed_by = 'admin1', deployed_at = now(), promoted_by = 'admin2', "
            "promoted_at = now()"
        )


def _test_run(
    conn: Conn, version: int = 1, *, status: str = "succeeded", rejected: int = 0
) -> None:
    conn.execute(
        "INSERT INTO flow_runs (flow_id, version, environment, started_at, ended_at, status, "
        "input_count, output_count, rejected_count) VALUES ('defender-normalise', %s, 'TEST', "
        "'2026-10-30T08:20Z', '2026-10-30T08:21Z', %s, 10, 10, %s)",
        (version, status, rejected),
    )


def _promote(conn: Conn, version: int = 1, promoter: str = "admin2") -> None:
    conn.execute(
        "UPDATE flow_versions SET status = 'in_prod', environment = 'PROD', promoted_by = %s, "
        "promoted_at = '2026-10-30T09:00Z' WHERE version = %s",
        (promoter, version),
    )


IN_TEST = {
    **REPORT,
    **DEPLOYED,
    "coverage_percent": 100,
    "status": "in_test",
    "environment": "TEST",
}


def test_a_promoted_version_by_a_second_admin_is_accepted(base: Conn) -> None:
    _flow(base)
    _version(base, **IN_TEST)
    _test_run(base)
    _promote(base)
    _version(base, **IN_TEST, version=2, commit_sha="c" * 40)
    _test_run(base, 2)
    with pytest.raises(errors.UniqueViolation):
        _promote(base, 2)


def test_prod_needs_a_clean_test_run(base: Conn) -> None:
    """KN-014 review M3."""
    _flow(base)
    _version(base, **IN_TEST)
    with pytest.raises(errors.CheckViolation, match="no clean TEST run"), base.transaction():
        _promote(base)
    _test_run(base, rejected=1)
    with pytest.raises(errors.CheckViolation, match="no clean TEST run"), base.transaction():
        _promote(base)


def test_no_contributor_and_not_the_deployer_promotes(base: Conn) -> None:
    """KN-014 review H1."""
    _flow(base)
    _version(base, **IN_TEST, contributor_ids=["admin1", "admin2"])
    _test_run(base)
    with pytest.raises(errors.CheckViolation, match="promoter_not_contributor"), base.transaction():
        _promote(base, promoter="admin2")
    base.execute("UPDATE flow_versions SET deployed_by = 'pfrei'")
    with pytest.raises(errors.CheckViolation, match="promoter_not_deployer"), base.transaction():
        _promote(base, promoter="pfrei")


def test_app_rw_cannot_rewrite_a_version_or_delete_it(base: Conn) -> None:
    _flow(base)
    _version(base)
    as_role(base, "app_rw")
    base.execute("UPDATE flow_versions SET test_summary = 'ok'")
    for statement in (
        "UPDATE flow_versions SET notebook_sha256 = repeat('c', 64)",
        "UPDATE flow_versions SET author_id = 'admin2'",
        "DELETE FROM flow_versions",
    ):
        assert isinstance(fails(base, statement), errors.InsufficientPrivilege), statement


def _rule(conn: Conn, **columns: str | bool | None) -> None:
    values: dict[str, object] = {
        "id": "isolate-on-ransomware",
        "name": "Isolate",
        "trigger": '{"kind": "signal_received", "signalKind": "alert"}',
        "playbook_id": "isolate-device",
        "requires_approval": True,
        "max_risk_class": "high",
        **columns,
    }
    names = sql.SQL(", ").join(sql.Identifier(k) for k in values)
    marks = sql.SQL(", ").join(sql.Placeholder() for _ in values)
    conn.execute(
        sql.SQL("INSERT INTO automation_rules ({}) VALUES ({})").format(names, marks),
        list(values.values()),
    )


def test_a_risky_automation_is_enabled_by_a_second_person(base: Conn) -> None:
    with pytest.raises(errors.CheckViolation, match="enable_four_eyes"):
        _rule(
            base,
            enabled=True,
            enable_requested_by="pfrei",
            enable_requested_at="2026-10-30T08:00Z",
            enabled_by="pfrei",
            enabled_at="2026-10-30T08:01Z",
        )


def test_a_risky_automation_requires_approval(base: Conn) -> None:
    with pytest.raises(errors.CheckViolation, match="risky_requires_approval"):
        _rule(base, requires_approval=False, max_risk_class="medium")


def test_handover_is_not_acknowledged_by_its_author(base: Conn) -> None:
    base.execute(
        "INSERT INTO shift_handovers (team_id, shift_start, shift_end, author_id, notes_md) "
        "VALUES ('soc', '2026-10-30T06:00Z', '2026-10-30T14:00Z', 'pfrei', 'Quiet.')"
    )
    with pytest.raises(errors.CheckViolation, match="ack_not_author"):
        base.execute(
            "UPDATE shift_handovers SET acknowledged_by = 'pfrei', acknowledged_at = now()"
        )


def test_app_rw_may_only_acknowledge_a_handover(base: Conn) -> None:
    base.execute(
        "INSERT INTO shift_handovers (team_id, shift_start, shift_end, author_id, notes_md) "
        "VALUES ('soc', '2026-10-30T06:00Z', '2026-10-30T14:00Z', 'pfrei', 'Quiet.')"
    )
    as_role(base, "app_rw")
    base.execute("UPDATE shift_handovers SET acknowledged_by = 'rkeller', acknowledged_at = now()")
    with pytest.raises(errors.InsufficientPrivilege):
        base.execute("UPDATE shift_handovers SET notes_md = 'rewritten'")


def test_an_assigned_step_is_decided_only_by_its_assignee(base: Conn) -> None:
    self_assigned = fails(
        base,
        "INSERT INTO approvals (subject_type, subject_id, requested_by, assigned_to) "
        "VALUES ('ticket', 'ACC-REQ-0001', 'jmeier', 'jmeier')",
    )
    assert isinstance(self_assigned, errors.CheckViolation)
    assert "assigned_four_eyes" in str(self_assigned)
    someone_else = fails(
        base,
        "INSERT INTO approvals (subject_type, subject_id, requested_by, assigned_to, "
        "approver_id, decision, decided_at) VALUES ('ticket', 'ACC-REQ-0001', 'jmeier', "
        "'rkeller', 'pfrei', 'approve', now())",
    )
    assert "decided_by_assignee" in str(someone_else)
    base.execute(
        "INSERT INTO approvals (subject_type, subject_id, requested_by, assigned_to, "
        "approver_id, decision, decided_at) VALUES ('ticket', 'ACC-REQ-0001', 'jmeier', "
        "'rkeller', 'rkeller', 'approve', now())"
    )


def test_exception_expires_within_twelve_months(base: Conn) -> None:
    base.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id) VALUES ('SEC-EXC-0004', 'security_exception', 'Legacy', "
        "'requested', 'low', 'internal', 'soc')"
    )
    insert = (
        "INSERT INTO exception_details (ticket_id, risk_owner_id, risk_statement, "
        "compensating_controls, requested_at, expires_at, reminder_at, covered_ticket_ids) "
        "VALUES ('SEC-EXC-0004', 'rkeller', 'Unpatched.', '[{\"description\": \"Isolated\"}]', "
        "'2026-01-31Z', %s, %s::timestamptz - interval '720 hours', %s)"
    )
    too_long = fails(base, insert, ("2027-02-01Z", "2027-02-01Z", "[]"))
    assert "at_most_12_months" in str(too_long)
    covers_itself = fails(base, insert, ("2027-01-31Z", "2027-01-31Z", '["SEC-EXC-0004"]'))
    assert "covered_ticket_ids_valid" in str(covers_itself)
    base.execute(insert, ("2027-01-31Z", "2027-01-31Z", '["SEC-VUL-0005"]'))


def test_employee_and_soc_lead_are_known_roles(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES ('x', 'X', '{employee,soc_lead}')"
    )
