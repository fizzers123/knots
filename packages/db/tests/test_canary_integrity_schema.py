"""Migration 0015 (security review LR-1, LR-5, LR-12): a real work item is never test data.

``knots-canary`` holds only items tagged ``testing`` (checked at commit, deferred), a
``testing`` signal needs the canary run that registered it, and the registration of a
canary run cannot be changed by ``app_rw``.
"""

import psycopg
import pytest
from psycopg import errors, sql

type Conn = psycopg.Connection[tuple[object, ...]]

SIGNAL = "5b0c1f4e-8d7a-4c3b-9e2f-0a1b2c3d4e5f"
RUN = "7d2e3f40-1a2b-4c3d-8e4f-5a6b7c8d9e0f"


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


@pytest.fixture
def base(conn: Conn) -> Conn:
    """A team and a real incident (as the superuser)."""
    conn.execute("INSERT INTO assignment_groups VALUES ('soc', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES "
        "('SEC-INC-0001', 'incident', 'Phishing', 'new', 'medium', 'internal', '{}', 'soc')"
    )
    return conn


def immediate(conn: Conn) -> None:
    """Check the deferred constraint triggers now, as the commit would."""
    conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_lr5_a_real_incident_cannot_be_moved_into_knots_canary(base: Conn) -> None:
    """The reviewer's PoC moved SEC-INC-48213 into knots-canary as R. Keller: 200, and it
    left every queue. The database refuses it at commit, whichever path tried it."""
    as_role(base, "app_rw")
    scope(base, "cid")
    base.execute(
        "UPDATE tickets SET assignment_group_id = 'knots-canary' WHERE id = 'SEC-INC-0001'"
    )
    error = fails(base, "SET CONSTRAINTS ALL IMMEDIATE")
    assert isinstance(error, errors.CheckViolation)
    assert "knots-canary" in str(error)


def test_a_new_item_in_knots_canary_needs_the_testing_tag(base: Conn) -> None:
    as_role(base, "app_rw")
    scope(base, "cid", system=True)
    base.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES "
        "('SEC-INC-0003', 'incident', 'canary', 'new', 'high', 'internal', '{}', "
        "'knots-canary')"
    )
    assert isinstance(fails(base, "SET CONSTRAINTS ALL IMMEDIATE"), errors.CheckViolation)


def test_a_canary_item_tagged_in_the_same_transaction_commits(base: Conn) -> None:
    """Removing the tag again leaves an untagged canary item: refused."""
    as_role(base, "app_rw")
    scope(base, "cid", system=True)
    base.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES "
        "('SEC-INC-0003', 'incident', 'canary', 'new', 'high', 'internal', '{}', "
        "'knots-canary')"
    )
    base.execute("INSERT INTO ticket_tags (ticket_id, tag_id) VALUES ('SEC-INC-0003', 'testing')")
    immediate(base)
    base.execute("SET CONSTRAINTS ALL DEFERRED")
    base.execute("DELETE FROM ticket_tags WHERE ticket_id = 'SEC-INC-0003'")
    assert isinstance(fails(base, "SET CONSTRAINTS ALL IMMEDIATE"), errors.CheckViolation)


def test_moving_a_canary_item_out_and_deleting_it_is_fine(base: Conn) -> None:
    as_role(base, "app_rw")
    scope(base, "cid", system=True)
    base.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
        "assignment_group_id) VALUES "
        "('SEC-INC-0003', 'incident', 'canary', 'new', 'high', 'internal', '{}', "
        "'knots-canary')"
    )
    base.execute("INSERT INTO ticket_tags (ticket_id, tag_id) VALUES ('SEC-INC-0003', 'testing')")
    immediate(base)
    base.execute("UPDATE tickets SET assignment_group_id = 'soc' WHERE id = 'SEC-INC-0003'")
    immediate(base)


def _signal(conn: Conn, refs: str, *, testing: bool) -> None:
    conn.execute(
        "INSERT INTO signals (id, source_id, external_id, kind, severity, title, observed_at, "
        "received_at, disposition, entity_refs, testing) VALUES "
        "(%s, 'defender-xdr', 'canary-1', 'alert', 'high', 'canary', '2026-10-30T08:00Z', "
        "'2026-10-30T08:01Z', 'new', %s::jsonb, %s)",
        (SIGNAL, refs, testing),
    )


@pytest.mark.parametrize("refs", ['["device:canary-ws-07"]', "[]"])
def test_lr12_a_testing_signal_needs_its_registration(base: Conn, refs: str) -> None:
    """Setting ``testing`` directly (any app_rw session can turn on system scope) is
    refused without the canary run that registered the signal."""
    as_role(base, "app_rw")
    scope(base, "cid", system=True)
    error = fails(
        base,
        "INSERT INTO signals (id, source_id, external_id, kind, severity, title, observed_at, "
        "received_at, disposition, entity_refs, testing) VALUES "
        "(%s, 'defender-xdr', 'x1', 'alert', 'high', 'real', '2026-10-30T08:00Z', "
        "'2026-10-30T08:01Z', 'new', %s::jsonb, true)",
        (SIGNAL, refs),
    )
    assert isinstance(error, errors.CheckViolation)
    _signal(base, refs, testing=False)
    error = fails(base, "UPDATE signals SET testing = true WHERE id = %s", (SIGNAL,))
    assert isinstance(error, errors.CheckViolation)


def _canary_run(conn: Conn, signals: str, entities: str) -> None:
    """A running automation canary with its registration (rule inserted as the owner)."""
    conn.execute(
        "INSERT INTO canary_runs (id, automation_id, trigger, status, started_at, steps, "
        "registered_signal_ids, canary_entity_ids) VALUES (%s, 'isolate-critical-edr', "
        "'schedule', 'running', now(), "
        '\'[{"name": "event_injected", "status": "pending"}]\'::jsonb, %s, %s)',
        (RUN, signals, entities),
    )


def test_a_registered_canary_signal_is_testing(base: Conn) -> None:
    base.execute(
        "INSERT INTO automation_rules (id, name, trigger, playbook_id, requires_approval) "
        "VALUES ('isolate-critical-edr', 'Isolate', '{}'::jsonb, 'isolate', false)"
    )
    as_role(base, "app_rw")
    scope(base, "cid", system=True)
    _canary_run(base, f"{{{SIGNAL}}}", "{device:canary-xdr-01,user:canary-xdr}")
    _signal(base, '["device:canary-xdr-01", "user:canary-xdr"]', testing=False)
    base.execute("UPDATE signals SET testing = true WHERE id = %s", (SIGNAL,))
    undeclared_entity = fails(
        base,
        'UPDATE signals SET entity_refs = \'["device:canary-xdr-01", "user:rkeller"]\' '
        "WHERE id = %s",
        (SIGNAL,),
    )
    assert isinstance(undeclared_entity, errors.CheckViolation)
    registration_by_app_rw = fails(
        base, "UPDATE canary_runs SET registered_signal_ids = '{}' WHERE id = %s", (RUN,)
    )
    assert isinstance(registration_by_app_rw, errors.InsufficientPrivilege)


def test_a_flagged_signal_is_never_testing(base: Conn) -> None:
    """Even the superuser (exempt from the registration trigger) cannot mix the two."""
    _signal(base, '["device:canary-ws-07"]', testing=False)
    base.execute(
        "UPDATE signals SET integrity_reason = 'canary_impersonation' WHERE id = %s", (SIGNAL,)
    )
    assert isinstance(
        fails(base, "UPDATE signals SET integrity_reason = 'whatever' WHERE id = %s", (SIGNAL,)),
        errors.CheckViolation,
    )
    assert isinstance(
        fails(base, "UPDATE signals SET testing = true WHERE id = %s", (SIGNAL,)),
        errors.CheckViolation,
    )
