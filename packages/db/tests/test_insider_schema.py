"""Migration 0050 (AN-020, ADR 0029 IR4, IR5, IR7): the subject link behind its functions,
reveals, and legal holds.

The enum checks (type, approval subjects, roles, the ``insider`` domain) and the closed
state are compared with the contracts by ``test_knots_schema.py``; here: what is new in
behaviour. Fictional: the case ``SEC-ITP-0901`` about ``user:u0901``.
"""

from collections.abc import Sequence

import psycopg
import pytest
from psycopg import errors, sql

type Conn = psycopg.Connection[tuple[object, ...]]

CASE, OTHER_CASE, INCIDENT = "SEC-ITP-0901", "SEC-ITP-0902", "SEC-INC-0901"
SUBJECT = "user:u0901"
KEY = "c" * 64
REASON = "The DLP alert names a client list copied during the notice period."
APPROVE = (
    "INSERT INTO approvals (id, subject_type, subject_id, step, requested_by, approver_id, "
    "decision, decided_at) VALUES (gen_random_uuid(), 'insider_reveal', %s, %s, 'irt1', %s, "
    "%s, now())"
)


def fails(conn: Conn, statement: str, params: Sequence[object] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def as_app(conn: Conn, actor: str | None = None) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', 'cid', true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', '', true), "
        "set_config('vibesoar.actor_id', %s, true)",
        (actor or "",),
    )


def as_owner(conn: Conn) -> None:
    conn.execute("RESET ROLE")


@pytest.fixture
def case(conn: Conn) -> str:
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('irt1', 'I', '{analyst_l2}'), ('irt2', 'J', '{analyst_l2}'), "
        "('hr1', 'H', '{hr_case_officer}'), ('legal1', 'L', '{legal_counsel}'), "
        "('legal2', 'M', '{legal_counsel}'), ('soc1', 'S', '{analyst_l1}')"
    )
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability, topic) "
        "VALUES ('irt', 'Insider Risk', 'ueba', 'detection_response')"
    )
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id) VALUES "
        "(%s, 'insider_case', 'Insider risk case', 'investigating', 'high', 'confidential', "
        "'irt'), (%s, 'insider_case', 'Insider risk case', 'closed', 'high', 'confidential', "
        "'irt'), "
        "(%s, 'incident', 'x', 'new', 'high', 'confidential', 'irt')",
        (CASE, OTHER_CASE, INCIDENT),
    )
    as_app(conn)
    conn.execute(
        "SELECT * FROM insider_subject_assign(%s, %s, %s)", (OTHER_CASE, SUBJECT, KEY)
    ).fetchall()
    rows = conn.execute(
        "SELECT * FROM insider_subject_assign(%s, %s, %s)", (CASE, SUBJECT, KEY)
    ).fetchall()
    assert len(rows) == 1
    as_owner(conn)
    return CASE


def _reveal(conn: Conn, *, readers: str = "{irt2}") -> str:
    row = conn.execute(
        "INSERT INTO insider_reveals (case_id, requested_by, reason, readers, duration_days) "
        "VALUES (%s, 'irt1', %s, %s, 14) RETURNING id::text",
        (CASE, REASON, readers),
    ).fetchone()
    assert row is not None
    return str(row[0])


def _approve(conn: Conn, reveal: str) -> None:
    conn.execute(
        "UPDATE insider_reveals SET status = 'approved', approved_at = now(), "
        "expires_at = now() + interval '14 days' WHERE id = %s",
        (reveal,),
    )


def _revealed(conn: Conn, actor: str) -> list[tuple[object, ...]]:
    as_app(conn, actor)
    rows = conn.execute(
        "SELECT subject_entity_id FROM insider_subject_reveal(%s)", (CASE,)
    ).fetchall()
    as_owner(conn)
    return rows


@pytest.mark.usefixtures("case")
def test_app_rw_cannot_read_or_write_the_subject_link(conn: Conn) -> None:
    as_app(conn, "irt1")
    for statement in (
        "SELECT * FROM insider_case_subjects",
        "UPDATE insider_case_subjects SET subject_entity_id = 'user:x'",
        "DELETE FROM insider_case_subjects",
        "INSERT INTO insider_case_subjects VALUES ('SEC-ITP-0903', 'psn-0000000000000000', "
        "'Subject A', 'user:x', repeat('c', 64))",
    ):
        assert isinstance(fails(conn, statement), errors.InsufficientPrivilege), statement


@pytest.mark.usefixtures("case")
def test_readonly_and_public_cannot_read_it_either(conn: Conn) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("readonly")))
    assert isinstance(
        fails(conn, "SELECT * FROM insider_case_subjects"), errors.InsufficientPrivilege
    )
    assert isinstance(
        fails(conn, "SELECT * FROM insider_subject_reveal(%s)", (CASE,)),
        errors.InsufficientPrivilege,
    )


def test_the_link_is_forced_rls_without_a_grant(conn: Conn) -> None:
    row = conn.execute(
        "SELECT relrowsecurity, relforcerowsecurity, "
        "has_table_privilege('app_rw', 'insider_case_subjects', 'SELECT'), "
        "has_table_privilege('app_rw', 'insider_case_subjects', 'INSERT') "
        "FROM pg_class WHERE relname = 'insider_case_subjects'"
    ).fetchone()
    assert row == (True, True, False, False)


def test_the_functions_are_security_definer_and_only_for_app_rw(conn: Conn) -> None:
    rows = conn.execute(
        "SELECT proname, prosecdef, has_function_privilege('app_rw', p.oid, 'EXECUTE'), "
        "has_function_privilege('readonly', p.oid, 'EXECUTE') FROM pg_proc p "
        "WHERE proname LIKE 'insider_subject_%' ORDER BY proname"
    ).fetchall()
    assert [r[0] for r in rows] == [
        "insider_subject_assign",
        "insider_subject_forget",
        "insider_subject_match",
        "insider_subject_pseudonym",
        "insider_subject_reveal",
    ]
    assert all(r[1:] == (True, True, False) for r in rows)


@pytest.mark.usefixtures("case")
def test_the_pseudonym_is_random_per_case_and_made_once(conn: Conn) -> None:
    as_app(conn, "irt1")
    ours = conn.execute("SELECT * FROM insider_subject_pseudonym(%s)", (CASE,)).fetchall()
    theirs = conn.execute("SELECT * FROM insider_subject_pseudonym(%s)", (OTHER_CASE,)).fetchall()
    assert len(ours) == len(theirs) == 1
    assert ours[0][0] != theirs[0][0]
    assert str(ours[0][0]).startswith("psn-")
    assert str(ours[0][1]).startswith("Subject ")
    assert isinstance(
        fails(conn, "SELECT * FROM insider_subject_assign(%s, %s, %s)", (CASE, SUBJECT, KEY)),
        errors.UniqueViolation,
    )


@pytest.mark.usefixtures("case")
def test_match_answers_yes_or_no_and_earlier_cases_never_who(conn: Conn) -> None:
    as_app(conn, "irt1")
    row = conn.execute(
        "SELECT * FROM insider_subject_match(%s, %s)", (CASE, [SUBJECT, "device:x"])
    ).fetchone()
    assert row == (True, [OTHER_CASE])
    row = conn.execute("SELECT * FROM insider_subject_match(%s, %s)", (CASE, ["user:x"])).fetchone()
    assert row == (False, [OTHER_CASE])
    row = conn.execute("SELECT * FROM insider_subject_match(%s, %s)", (OTHER_CASE, [])).fetchone()
    assert row == (False, [])


@pytest.mark.usefixtures("case")
def test_the_reveal_function_returns_nothing_without_an_active_reveal(conn: Conn) -> None:
    """Nothing while requested and not approved, nor after the approvals alone. Once
    approved, the requester and a named reader (``irt2``) see the subject; anyone else
    (``soc1``), an approver (``hr1``) and a session without a person do not."""
    assert _revealed(conn, "irt1") == []
    reveal = _reveal(conn)
    assert _revealed(conn, "irt1") == []
    conn.execute(APPROVE, (reveal, 1, "hr1", "approve"))
    conn.execute(APPROVE, (reveal, 2, "legal1", "approve"))
    assert _revealed(conn, "irt1") == []
    _approve(conn, reveal)
    assert _revealed(conn, "irt1") == [(SUBJECT,)]
    assert _revealed(conn, "irt2") == [(SUBJECT,)]
    assert _revealed(conn, "soc1") == []
    assert _revealed(conn, "hr1") == []
    as_app(conn)
    assert conn.execute("SELECT * FROM insider_subject_reveal(%s)", (CASE,)).fetchall() == []


@pytest.mark.usefixtures("case")
def test_an_expired_reveal_returns_nothing(conn: Conn) -> None:
    reveal = _reveal(conn)
    conn.execute(APPROVE, (reveal, 1, "hr1", "approve"))
    conn.execute(APPROVE, (reveal, 2, "legal1", "approve"))
    _approve(conn, reveal)
    conn.execute("UPDATE insider_reveals SET status = 'expired' WHERE id = %s", (reveal,))
    assert _revealed(conn, "irt1") == []


@pytest.mark.parametrize(
    "approvals",
    [
        pytest.param([("hr1", "approve")], id="one approval"),
        pytest.param([("hr1", "approve"), ("hr1", "approve")], id="the same person twice"),
        pytest.param([("hr1", "approve"), ("irt2", "approve")], id="a named reader approved"),
        pytest.param(
            [("hr1", "approve"), ("legal1", "reject"), ("legal2", "approve")], id="a rejection"
        ),
    ],
)
@pytest.mark.usefixtures("case")
def test_the_database_repeats_four_eyes(conn: Conn, approvals: list[tuple[str, str]]) -> None:
    reveal = _reveal(conn)
    for step, (approver, decision) in enumerate(approvals, start=1):
        conn.execute(APPROVE, (reveal, step, approver, decision))
    _approve(conn, reveal)
    assert _revealed(conn, "irt1") == []


@pytest.mark.usefixtures("case")
def test_a_reveal_only_moves_forward_and_is_never_deleted(conn: Conn) -> None:
    reveal = _reveal(conn)
    as_app(conn, "irt1")
    for statement in (
        "UPDATE insider_reveals SET readers = '{soc1}' WHERE id = %s",
        "UPDATE insider_reveals SET status = 'expired' WHERE id = %s",
        "DELETE FROM insider_reveals WHERE id = %s",
    ):
        assert isinstance(fails(conn, statement, (reveal,)), errors.InsufficientPrivilege)
    conn.execute("UPDATE insider_reveals SET status = 'rejected' WHERE id = %s", (reveal,))
    error = fails(
        conn,
        "UPDATE insider_reveals SET status = 'approved', approved_at = now(), "
        "expires_at = now() + interval '1 day' WHERE id = %s",
        (reveal,),
    )
    assert isinstance(error, errors.InsufficientPrivilege)


@pytest.mark.usefixtures("case")
def test_a_reveal_names_at_most_four_readers_never_the_requester_and_30_days(conn: Conn) -> None:
    insert = (
        "INSERT INTO insider_reveals (case_id, requested_by, reason, readers, duration_days) "
        "VALUES (%s, 'irt1', %s, %s, %s)"
    )
    for readers, days in (("{a,b,c,d,e}", 14), ("{irt1}", 14), ("{}", 31), ("{}", 0)):
        error = fails(conn, insert, (CASE, REASON, readers, days))
        assert isinstance(error, errors.CheckViolation), (readers, days)
    reveal = _reveal(conn, readers="{}")
    longer_than_the_requested_14_days = fails(
        conn,
        "UPDATE insider_reveals SET status = 'approved', approved_at = now(), "
        "expires_at = now() + interval '15 days' WHERE id = %s",
        (reveal,),
    )
    assert isinstance(longer_than_the_requested_14_days, errors.CheckViolation)


def _hold(conn: Conn) -> str:
    row = conn.execute(
        "INSERT INTO legal_holds (legal_reference, reason, ordered_by) "
        "VALUES ('LH-2026-019', %s, 'legal1') RETURNING id",
        (REASON,),
    ).fetchone()
    assert row is not None
    hold = str(row[0])
    conn.execute(
        "INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id) "
        "VALUES (%s, 'ticket', %s, %s)",
        (hold, CASE, CASE),
    )
    return hold


@pytest.mark.usefixtures("case")
def test_a_held_case_keeps_its_subject_link(conn: Conn) -> None:
    hold = _hold(conn)
    assert hold.startswith("LH-")
    as_app(conn, "irt1")
    assert conn.execute("SELECT legal_hold_active('ticket', %s)", (CASE,)).fetchone() == (True,)
    error = fails(conn, "SELECT insider_subject_forget(%s)", (CASE,))
    assert isinstance(error, errors.InsufficientPrivilege)
    assert "legal_hold" in str(error)
    assert conn.execute("SELECT insider_subject_forget(%s)", (OTHER_CASE,)).fetchone() == (True,)
    assert (
        conn.execute("SELECT * FROM insider_subject_pseudonym(%s)", (OTHER_CASE,)).fetchall() == []
    )


@pytest.mark.usefixtures("case")
def test_a_release_needs_a_second_person_who_never_ordered_it(conn: Conn) -> None:
    hold = _hold(conn)
    as_app(conn, "legal1")
    conn.execute("UPDATE legal_holds SET status = 'release_requested' WHERE id = %s", (hold,))
    row = conn.execute(
        "INSERT INTO legal_hold_releases (hold_id, requested_by, reason) "
        "VALUES (%s, 'legal2', %s) RETURNING id::text",
        (hold, REASON),
    ).fetchone()
    assert row is not None
    release = str(row[0])
    decide = (
        "UPDATE legal_hold_releases SET decision = 'approve', decided_by = %s, "
        "decided_at = now() WHERE id = %s"
    )
    assert isinstance(fails(conn, decide, ("legal2", release)), errors.CheckViolation)
    assert isinstance(fails(conn, decide, ("legal1", release)), errors.InsufficientPrivilege)
    conn.execute(decide, ("hr1", release))
    assert isinstance(fails(conn, decide, ("legal1", release)), errors.InsufficientPrivilege)
    conn.execute(
        "UPDATE legal_holds SET status = 'released', released_at = now() WHERE id = %s", (hold,)
    )
    assert conn.execute("SELECT legal_hold_active('ticket', %s)", (CASE,)).fetchone() == (False,)
    error = fails(conn, "UPDATE legal_holds SET status = 'active', released_at = NULL")
    assert isinstance(error, errors.InsufficientPrivilege)


@pytest.mark.usefixtures("case")
def test_hold_records_are_never_deleted_or_rewritten(conn: Conn) -> None:
    hold = _hold(conn)
    conn.execute(
        "INSERT INTO legal_hold_tasks (hold_id, product, object_ref, created_by) "
        "VALUES (%s, 'exchange', 'Subject A mailbox', 'legal1')",
        (hold,),
    )
    as_app(conn, "legal1")
    for statement in (
        "DELETE FROM legal_holds",
        "DELETE FROM legal_hold_objects",
        "DELETE FROM legal_hold_tasks",
        "UPDATE legal_holds SET reason = 'changed reason, long enough to pass the check'",
    ):
        assert isinstance(fails(conn, statement), errors.InsufficientPrivilege), statement
    confirm = (
        "UPDATE legal_hold_tasks SET confirmed_by = 'legal1', confirmed_at = now(), "
        "product_reference = 'EXO-1'"
    )
    conn.execute(confirm)
    assert isinstance(fails(conn, confirm), errors.InsufficientPrivilege)
    as_owner(conn)
    assert isinstance(fails(conn, "DELETE FROM legal_holds"), errors.InsufficientPrivilege)


def test_the_insider_domain_and_the_case_roles_are_accepted(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('hr9', 'H', '{hr_case_officer}'), ('legal9', 'L', '{legal_counsel}')"
    )
    assert isinstance(
        fails(conn, "INSERT INTO users (id, display_name, roles) VALUES ('x9', 'X', '{dpo}')"),
        errors.CheckViolation,
    )
    for table in ("config_versions", "config_activations", "config_loads"):
        definition = conn.execute(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = %s",
            (f"ck_{table}_config_domain",),
        ).fetchone()
        assert definition is not None
        assert "'insider'" in str(definition[0])
