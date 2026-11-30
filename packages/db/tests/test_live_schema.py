"""Migration 0014 (LV-001): tags and system tags, test data in PROD, content test runs,
degraded flow versions and the start of live ticket numbers."""

from collections.abc import Iterator

import psycopg
import pytest
from psycopg import errors, sql

type Conn = psycopg.Connection[tuple[object, ...]]

SHA = "a" * 40
HASH = "b" * 64


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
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


def scope(conn: Conn, clearance: str = "internal", *, system: bool = False) -> None:
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', %s, true)",
        (clearance, "on" if system else ""),
    )


def rows(conn: Conn, statement: str) -> list[tuple[object, ...]]:
    return conn.execute(statement).fetchall()


@pytest.fixture
def base(conn: Conn) -> Conn:
    """Users, a team, an internal and a cid ticket, and a team tag (as the superuser)."""
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('rkeller', 'R. Keller', '{analyst_l2}'), ('pfrei', 'P. Frei', '{soc_lead}'), "
        "('admin1', 'Platform Admin', '{platform_admin}'), "
        "('admin2', 'Second Admin', '{platform_admin}')"
    )
    conn.execute("INSERT INTO assignment_groups VALUES ('soc', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES "
        "('SEC-INC-0001', 'incident', 'Phishing', 'new', 'medium', 'internal', '{}', 'soc'), "
        "('SEC-INC-0002', 'incident', 'x', 'new', 'high', 'cid', '{descriptionMd}', 'soc')"
    )
    conn.execute(
        "INSERT INTO tags (id, label, kind, created_by) VALUES "
        "('third-party', 'Third party', 'team', 'pfrei'), "
        "('old-campaign', 'Old campaign', 'team', 'pfrei')"
    )
    conn.execute("UPDATE tags SET active = false WHERE id = 'old-campaign'")
    return conn


def test_the_system_tags_and_the_canary_team_exist(conn: Conn) -> None:
    assert rows(conn, "SELECT id, kind, active FROM tags WHERE kind = 'system' ORDER BY id") == [
        ("migrated-history", "system", True),
        ("testing", "system", True),
    ]
    assert rows(conn, "SELECT name FROM assignment_groups WHERE id = 'knots-canary'") == [
        ("KNOTS canary",)
    ]
    assert rows(conn, "SELECT count(*) FROM group_members WHERE group_id = 'knots-canary'") == [
        (0,)
    ]


def test_app_rw_manages_team_tags_only_and_never_deletes_one(base: Conn) -> None:
    """A system tag is out of reach: the update matches nothing, kind and id are not granted."""
    as_role(base, "app_rw")
    base.execute("INSERT INTO tags (id, label, kind) VALUES ('lessons-learned', 'LL', 'team')")
    base.execute("UPDATE tags SET label = 'Lessons learned' WHERE id = 'lessons-learned'")
    error = fails(base, "INSERT INTO tags (id, label, kind) VALUES ('hide-me', 'x', 'system')")
    assert isinstance(error, errors.InsufficientPrivilege)
    assert base.execute("UPDATE tags SET label = 'x' WHERE id = 'testing'").rowcount == 0
    for statement in (
        "UPDATE tags SET kind = 'system' WHERE id = 'third-party'",
        "UPDATE tags SET id = 'testing2' WHERE id = 'third-party'",
        "DELETE FROM tags WHERE id = 'third-party'",
        "DELETE FROM tags WHERE id = 'testing'",
    ):
        assert isinstance(fails(base, statement), errors.InsufficientPrivilege), statement


def test_readonly_reads_the_catalog(base: Conn) -> None:
    as_role(base, "readonly")
    assert len(rows(base, "SELECT id FROM tags")) == 4


def test_a_person_never_adds_or_removes_a_system_tag(base: Conn) -> None:
    """KNOTS' own writer tags a ticket; a person then cannot remove the tag."""
    as_role(base, "app_rw")
    scope(base, "cid")
    for tag in ("testing", "migrated-history"):
        error = fails(
            base, "INSERT INTO ticket_tags (ticket_id, tag_id) VALUES ('SEC-INC-0001', %s)", (tag,)
        )
        assert isinstance(error, errors.InsufficientPrivilege), tag
    scope(base, "cid", system=True)
    base.execute("INSERT INTO ticket_tags (ticket_id, tag_id) VALUES ('SEC-INC-0001', 'testing')")
    scope(base, "cid")
    assert rows(base, "SELECT tag_id FROM ticket_tags") == [("testing",)]
    assert base.execute("DELETE FROM ticket_tags WHERE tag_id = 'testing'").rowcount == 0
    scope(base, "cid", system=True)
    assert base.execute("DELETE FROM ticket_tags WHERE tag_id = 'testing'").rowcount == 1


def test_team_tags_follow_the_ticket_and_must_be_active(base: Conn) -> None:
    as_role(base, "app_rw")
    scope(base, "internal")
    base.execute(
        "INSERT INTO ticket_tags (ticket_id, tag_id, added_by) "
        "VALUES ('SEC-INC-0001', 'third-party', 'rkeller')"
    )
    for ticket, tag in (("SEC-INC-0001", "old-campaign"), ("SEC-INC-0002", "third-party")):
        error = fails(
            base,
            "INSERT INTO ticket_tags (ticket_id, tag_id) VALUES (%s, %s)",
            (ticket, tag),
        )
        assert isinstance(error, errors.InsufficientPrivilege), (ticket, tag)
    assert isinstance(
        fails(base, "UPDATE ticket_tags SET added_by = 'pfrei'"), errors.InsufficientPrivilege
    )
    assert base.execute("DELETE FROM ticket_tags WHERE tag_id = 'third-party'").rowcount == 1


def test_ticket_tags_are_hidden_with_their_ticket(base: Conn) -> None:
    base.execute(
        "INSERT INTO ticket_tags (ticket_id, tag_id) VALUES "
        "('SEC-INC-0001', 'third-party'), ('SEC-INC-0002', 'third-party')"
    )
    as_role(base, "app_rw")
    scope(base, "internal")
    assert rows(base, "SELECT ticket_id FROM ticket_tags") == [("SEC-INC-0001",)]
    as_role(base, "vibesoar_owner")
    scope(base, "cid", system=True)
    assert rows(base, "SELECT count(*) FROM ticket_tags") == [(0,)]


def test_signal_stats_leave_out_testing_signals(base: Conn) -> None:
    base.execute(
        "INSERT INTO signals (source_id, external_id, kind, severity, title, observed_at, "
        "received_at, disposition, testing) VALUES "
        "('defender-xdr', 'a1', 'alert', 'high', 'real', '2026-10-30T08:00Z', "
        "'2026-10-30T08:01Z', 'new', false), "
        "('defender-xdr', 'canary-1', 'alert', 'high', 'canary', '2026-10-30T08:00Z', "
        "'2026-10-30T08:01Z', 'new', true)"
    )
    as_role(base, "app_rw")
    scope(base, "internal")
    stats = rows(
        base,
        "SELECT source_id, received FROM signal_stats("
        "'2026-10-30T00:00Z', '2026-10-31T00:00Z', 'day')",
    )
    assert stats == [("defender-xdr", 1)]


def _flow(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO flows (id, name, stage, repository_path) "
        "VALUES ('defender-normalise', 'Defender', 'normalise', 'flows/defender-normalise/')"
    )


def _version(conn: Conn, version: int, status: str, **extra: object) -> None:
    """Register a version in TEST with a clean TEST run, then move it to ``status``: a
    version never enters PROD directly (0013)."""
    values: dict[str, object] = {
        "flow_id": "defender-normalise",
        "version": version,
        "commit_sha": f"{version}" * 40,
        "branch": "main",
        "notebook_sha256": HASH,
        "test_sha256": HASH,
        "author_id": "admin1",
        "committed_at": "2026-10-30T08:00Z",
        "test_passed": True,
        "tests_run": 3,
        "tests_failed": 0,
        "coverage_percent": 100,
        "test_ran_at": "2026-10-30T08:05Z",
        "deployed_by": "admin1",
        "deployed_at": "2026-10-30T08:10Z",
        "status": "in_test",
        "environment": "TEST",
    }
    names = sql.SQL(", ").join(sql.Identifier(k) for k in values)
    marks = sql.SQL(", ").join(sql.Placeholder() for _ in values)
    conn.execute(
        sql.SQL("INSERT INTO flow_versions ({}) VALUES ({})").format(names, marks),
        list(values.values()),
    )
    conn.execute(
        "INSERT INTO flow_runs (flow_id, version, environment, started_at, ended_at, status, "
        "input_count, output_count, rejected_count) VALUES ('defender-normalise', %s, 'TEST', "
        "'2026-10-30T08:20Z', '2026-10-30T08:21Z', 'succeeded', 1, 1, 0)",
        (version,),
    )
    environment = {"in_test": "TEST", "in_prod": "PROD", "degraded": "PROD"}.get(status, "none")
    target: dict[str, object] = {
        "promoted_by": "admin2",
        "promoted_at": "2026-10-30T09:00Z",
        "status": status,
        "environment": environment,
        **extra,
    }
    assignments = sql.SQL(", ").join(
        sql.SQL("{} = {}").format(sql.Identifier(k), sql.Placeholder()) for k in target
    )
    conn.execute(
        sql.SQL("UPDATE flow_versions SET {} WHERE version = %s").format(assignments),
        [*target.values(), version],
    )


DEGRADED = {
    "degraded_at": "2026-10-30T09:30Z",
    "degraded_canary_run_id": "5a7c9e1b-3d5f-4a7c-9e1b-3d5f7a9c1e3b",
}


def test_a_degraded_version_is_the_one_in_prod(base: Conn) -> None:
    """Rollback: the degraded version retires, the previous one returns, restored by anyone."""
    _flow(base)
    _version(base, 1, "retired")
    _version(base, 2, "degraded", **DEGRADED)
    with pytest.raises(errors.UniqueViolation), base.transaction():
        _version(base, 3, "in_prod")
    base.execute(
        "UPDATE flow_versions SET status = 'retired', environment = 'none' WHERE version = 2"
    )
    base.execute(
        "UPDATE flow_versions SET status = 'in_prod', environment = 'PROD', "
        "restored_by = 'admin1', restored_at = now() WHERE version = 1"
    )
    assert rows(base, "SELECT version, status FROM flow_versions ORDER BY version") == [
        (1, "in_prod"),
        (2, "retired"),
    ]


@pytest.mark.parametrize(
    ("status", "extra", "check"),
    [
        ("degraded", {}, "degraded_names_canary"),
        ("in_prod", DEGRADED, "degraded_only_after"),
        ("degraded", {"degraded_at": "2026-10-30T09:30Z"}, "degraded_together"),
        ("degraded", {**DEGRADED, "promoted_by": None, "promoted_at": None}, "promoter"),
        (
            "tested",
            {
                "restored_by": "admin1",
                "restored_at": "2026-10-30T10:00Z",
                "promoted_by": None,
                "promoted_at": None,
                "deployed_by": None,
                "deployed_at": None,
            },
            "restored_was_promoted",
        ),
    ],
)
def test_degraded_and_restored_are_consistent(
    base: Conn, status: str, extra: dict[str, object], check: str
) -> None:
    _flow(base)
    with pytest.raises(errors.CheckViolation, match=check):
        _version(base, 1, status, **extra)


def test_app_rw_may_mark_degraded_but_not_rewrite_the_commit(base: Conn) -> None:
    _flow(base)
    _version(base, 1, "in_prod")
    as_role(base, "app_rw")
    base.execute(
        "UPDATE flow_versions SET status = 'degraded', degraded_at = now(), "
        "degraded_canary_run_id = gen_random_uuid()"
    )
    assert isinstance(
        fails(base, "UPDATE flow_versions SET commit_sha = repeat('c', 40)"),
        errors.InsufficientPrivilege,
    )


def test_scenario_runs_name_failures_and_one_subject(base: Conn) -> None:
    _flow(base)
    _version(base, 1, "in_prod")
    insert = (
        "INSERT INTO scenario_runs (flow_id, version, automation_id, commit_sha, scenario_id, "
        "scenario_sha256, environment, status, started_at, ended_at, failures) VALUES "
        "(%s, %s, NULL, %s, 'credential-stealer', %s, 'TEST', %s, now(), now(), %s)"
    )
    base.execute(insert, ("defender-normalise", 1, SHA, HASH, "passed", "[]"))
    for status, failures, check in (
        ("failed", "[]", "failed_has_failures"),
        ("passed", '[{"expectationId": "work-item", "reason": "missing"}]', "failed_has"),
    ):
        with pytest.raises(errors.CheckViolation, match=check), base.transaction():
            base.execute(insert, ("defender-normalise", 1, SHA, HASH, status, failures))
    with pytest.raises(errors.CheckViolation, match="flow_has_version"), base.transaction():
        base.execute(insert, ("defender-normalise", None, SHA, HASH, "passed", "[]"))
    as_role(base, "app_rw")
    base.execute("UPDATE scenario_runs SET error_summary = NULL")
    for statement in (
        "UPDATE scenario_runs SET commit_sha = repeat('c', 40)",
        "UPDATE scenario_runs SET scenario_id = 'other'",
        "DELETE FROM scenario_runs",
    ):
        assert isinstance(fails(base, statement), errors.InsufficientPrivilege), statement


def test_shadow_runs_compare_another_version_and_never_store_values(base: Conn) -> None:
    _flow(base)
    _version(base, 1, "in_prod")
    insert = (
        "INSERT INTO shadow_runs (flow_id, candidate_version, candidate_commit_sha, "
        "prod_version, status, started_at, batches_planned, batches) VALUES "
        "('defender-normalise', %s, %s, 1, 'running', now(), 3, %s)"
    )
    with pytest.raises(errors.CheckViolation, match="other_than_prod"), base.transaction():
        base.execute(insert, (1, SHA, 0))
    with pytest.raises(errors.CheckViolation, match="batches_range"), base.transaction():
        base.execute(insert, (1, SHA, 4))
    columns = {
        r[0]
        for r in rows(
            base,
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'shadow_runs'",
        )
    }
    assert columns.isdisjoint({"records", "samples", "values", "payload", "diff"})


def test_canary_runs_are_append_mostly(base: Conn) -> None:
    _flow(base)
    _version(base, 1, "in_prod")
    base.execute(
        "INSERT INTO canary_runs (flow_id, version, trigger, status, started_at, steps) VALUES "
        "('defender-normalise', 1, 'schedule', 'running', now(), "
        '\'[{"name": "event_injected", "status": "pending"}]\')'
    )
    as_role(base, "app_rw")
    base.execute("UPDATE canary_runs SET status = 'passed', ended_at = now()")
    for statement in ("UPDATE canary_runs SET trigger = 'promotion'", "DELETE FROM canary_runs"):
        assert isinstance(fails(base, statement), errors.InsufficientPrivilege), statement


@pytest.fixture
def restore_sequence(conn: Conn) -> Iterator[None]:
    """``setval`` is not transactional: put the sequence back after the test."""
    row = conn.execute("SELECT last_value, is_called FROM ticket_number_seq").fetchone()
    assert row is not None
    yield
    conn.rollback()
    conn.execute("SELECT setval('ticket_number_seq', %s, %s)", row)
    conn.commit()


@pytest.mark.usefixtures("restore_sequence")
def test_live_ticket_numbers_start_where_the_seed_says(base: Conn) -> None:
    """The cid ticket SEC-INC-0002 is invisible to this scope but still counts, and the
    caller's clearance stays as it was."""
    as_role(base, "vibesoar_owner")
    scope(base, "internal")
    error = fails(base, "SELECT ticket_numbers_start_at(2)")
    assert isinstance(error, errors.CheckViolation)
    assert base.execute("SELECT ticket_numbers_start_at(48213)").fetchone() == (48213,)
    assert base.execute("SELECT nextval('ticket_number_seq')").fetchone() == (48213,)
    assert base.execute(
        "SELECT current_setting('vibesoar.max_classification', true)"
    ).fetchone() == ("internal",)


def test_app_rw_cannot_move_ticket_numbers(base: Conn) -> None:
    as_role(base, "app_rw")
    error = fails(base, "SELECT ticket_numbers_start_at(48213)")
    assert isinstance(error, errors.InsufficientPrivilege)
