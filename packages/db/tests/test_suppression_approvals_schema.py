"""Migration 0044 (FT-030 step 2b): the approvals subject ``suppression``, the waiting
renewal, the daily digests and the review triggers (ADR 0025 S4, S5)."""

import psycopg
import pytest
from psycopg import errors, sql
from sqlalchemy.engine import make_url

type Conn = psycopg.Connection[tuple[object, ...]]

SID = "SUP-1"
HOME = "SEC-PRB-48990"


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
def world(conn: Conn) -> Conn:
    conn.execute(
        "INSERT INTO users (id, display_name) VALUES ('avogel', 'A. Vogel'), "
        "('rkeller', 'R. Keller') ON CONFLICT DO NOTHING"
    )
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability) VALUES "
        "('soc-l1-0044', 'SOC L1', 'detection')"
    )
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id, description_md) VALUES (%s, 'problem', 'Printer', 'open', 'low', "
        "'confidential', '{}', 'soc-l1-0044', '')",
        (HOME,),
    )
    conn.execute(
        "INSERT INTO suppressions (id, state, ticket_id, created_by, source_id, kinds, "
        "severities, detection_title_prefix, entity_ids, width, outcome, reason, expires_at, "
        "classification, guardrails_version) VALUES (%s, 'requested', %s, 'avogel', "
        "'fortianalyzer', '[\"alert\"]', '[\"medium\"]', 'tcp_port_scan', "
        "'[\"device:prt-zh-01\"]', 'entities', 'suppress', "
        "'Printer discovery every hour, reported as a scan.', now() + interval '7 days', "
        "'confidential', 'detection:1')",
        (SID, HOME),
    )
    return conn


def test_a_suppression_decision_is_an_approval_with_four_eyes(world: Conn) -> None:
    world.execute(
        "INSERT INTO approvals (subject_type, subject_id, step, requested_by, approver_id, "
        "decision, decided_at) VALUES ('suppression', 'SUP-1:1', 1, 'avogel', 'rkeller', "
        "'approve', now())"
    )
    error = fails(
        world,
        "INSERT INTO approvals (subject_type, subject_id, step, requested_by, approver_id, "
        "decision, decided_at) VALUES ('suppression', 'SUP-1:1', 2, 'avogel', 'avogel', "
        "'approve', now())",
    )
    assert isinstance(error, errors.CheckViolation)


def test_a_waiting_renewal_is_above_the_revision_and_only_in_force(world: Conn) -> None:
    error = fails(world, "UPDATE suppressions SET pending_revision = 2 WHERE id = %s", (SID,))
    assert isinstance(error, errors.CheckViolation), "a request has no renewal"
    world.execute(
        "UPDATE suppressions SET state = 'active', starts_at = now() WHERE id = %s", (SID,)
    )
    world.execute("UPDATE suppressions SET pending_revision = 2 WHERE id = %s", (SID,))
    error = fails(world, "UPDATE suppressions SET pending_revision = 1 WHERE id = %s", (SID,))
    assert isinstance(error, errors.CheckViolation)


def test_a_review_note_is_plain_text_with_its_reviewer(world: Conn) -> None:
    error = fails(
        world,
        "UPDATE suppressions SET review_note = 'too short' WHERE id = %s",
        (SID,),
    )
    assert isinstance(error, errors.CheckViolation)


def test_match_days_and_reviews_are_insert_only(world: Conn) -> None:
    world.execute(
        "INSERT INTO suppression_match_days (suppression_id, day, suppressed, first_match_at, "
        "last_match_at, digest_sha256) VALUES (%s, current_date, 3, now(), now(), %s)",
        (SID, "a" * 64),
    )
    error = fails(world, "UPDATE suppression_match_days SET suppressed = 1")
    assert isinstance(error, errors.InsufficientPrivilege)
    world.execute(
        "INSERT INTO suppression_reviews (suppression_id, revision, trigger, trigger_ref) "
        "VALUES (%s, 1, 'true_positive', 'ticket:SEC-INC-50001')",
        (SID,),
    )
    error = fails(
        world,
        "INSERT INTO suppression_reviews (suppression_id, revision, trigger, trigger_ref) "
        "VALUES (%s, 1, 'true_positive', 'ticket:SEC-INC-50001')",
        (SID,),
    )
    assert isinstance(error, errors.UniqueViolation), "one incident triggers a review once"
    error = fails(world, "DELETE FROM suppression_reviews")
    assert isinstance(error, errors.InsufficientPrivilege)


def test_a_flag_names_its_match_and_who_flagged(world: Conn) -> None:
    error = fails(
        world,
        "INSERT INTO suppression_reviews (suppression_id, revision, trigger, trigger_ref) "
        "VALUES (%s, 1, 'flagged', 'match:1')",
        (SID,),
    )
    assert isinstance(error, errors.CheckViolation)


def test_the_new_tables_follow_the_suppression_under_row_level_security(world: Conn) -> None:
    world.execute(
        "INSERT INTO suppression_match_days (suppression_id, day, suppressed, first_match_at, "
        "last_match_at, digest_sha256) VALUES (%s, current_date, 1, now(), now(), %s)",
        (SID, "b" * 64),
    )
    world.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    world.execute("SELECT set_config('vibesoar.max_classification', 'internal', true)")
    row = world.execute("SELECT count(*) FROM suppression_match_days").fetchone()
    assert row == (0,), "a confidential home is not visible at internal clearance"


def test_0044_goes_down_to_0043_and_up_again(database_url: str, head: str) -> None:
    from vibesoar_db.migrate import current_revision, downgrade, upgrade

    downgrade("0043", database_url)
    url = make_url(database_url).set(drivername="postgresql").render_as_string(False)
    with psycopg.connect(url) as conn:
        gone = conn.execute(
            "SELECT to_regclass('suppression_match_days'), to_regclass('suppression_reviews')"
        ).fetchone()
        assert gone == (None, None)
    upgrade(database_url)
    assert current_revision(database_url) == head
