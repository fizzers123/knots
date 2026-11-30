"""Migration 0062 (AN-054, ADR 0029 IR1): the raises of an insider case's classification.

Forced row level security (a row follows its case's ticket); ``SELECT, INSERT`` for
``app_rw`` and ``UPDATE`` of ``note`` alone, nothing for ``readonly``; never deleted, for
the owner too; a row never changes except its note, which only becomes ``NULL`` once its
case is deleted and never while a legal hold holds the case; only upward; a trigger's raise
names the trigger and no person or note, an investigator's the person and a note; the
downgrade refuses while a row exists. Fictional: the cases ``SEC-ITP-0981`` and
``SEC-ITP-0982``, the incident ``SEC-INC-0981``."""

import secrets
from collections.abc import Iterator

import psycopg
import pytest
from alembic.script import ScriptDirectory
from psycopg import errors, sql
from sqlalchemy.engine import make_url

from vibesoar_db.migrate import alembic_config, current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

CASE, OTHER, INCIDENT = "SEC-ITP-0981", "SEC-ITP-0982", "SEC-INC-0981"
TABLE = "insider_case_raises"
SHA = "e" * 64
SUMMARY = "A whistleblowing report names a person; the report stays there."
NOTE = "The report now quotes a client list, so the case is classified cid."


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def as_app(conn: Conn, clearance: str = "cid", *, system: bool = False) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', %s, true)",
        (clearance, "on" if system else ""),
    )


def _cases(conn: Conn) -> None:
    """``CASE`` is ``cid`` (raised from ``confidential``), ``OTHER`` is ``confidential``;
    both closed with no finding, so the retention sweep's deletion applies."""
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('irt1', 'I', '{analyst_l2}'), ('legal1', 'L', '{legal_counsel}')"
    )
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability) VALUES ('irt', 'IR', 'ueba')"
    )
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id) VALUES (%s, 'insider_case', 'Insider risk case', 'closed', "
        "'medium', 'cid', 'irt'), (%s, 'insider_case', 'Insider risk case', 'open', 'medium', "
        "'confidential', 'irt'), (%s, 'incident', 'DLP', 'new', 'high', 'cid', 'irt')",
        (CASE, OTHER, INCIDENT),
    )
    as_app(conn)
    for case_id in (CASE, OTHER):
        conn.execute(
            "INSERT INTO insider_cases (ticket_id, trigger_kind, trigger_reference, "
            "trigger_summary, legal_entity_id, opened_by, opened_at, review_at, config_sha256, "
            "outcome_kind, outcome_rationale, outcome_recorded_by, outcome_recorded_at) "
            "VALUES (%s, 'whistleblowing_report', 'WB-2026-0007', %s, 'example-privatbank-ag', "
            "'irt1', now(), now() + interval '30 days', %s, 'no_finding', %s, 'irt1', now())",
            (case_id, SUMMARY, SHA, SUMMARY),
        )


@pytest.fixture
def cases(conn: Conn) -> str:
    _cases(conn)
    return CASE


INVESTIGATOR = (
    f"INSERT INTO {TABLE} (case_id, source, from_classification, to_classification, "  # noqa: S608 built from test constants
    "raised_by, raised_at, note) VALUES (%s, 'investigator', 'confidential', 'cid', 'irt1', "
    "now(), %s) RETURNING id"
)
TRIGGER = (
    f"INSERT INTO {TABLE} (case_id, source, from_classification, to_classification, "  # noqa: S608 built from test constants
    "trigger_ticket_id, raised_at) VALUES (%s, 'trigger', 'confidential', 'cid', %s, now()) "
    "RETURNING id"
)


def _raise(conn: Conn, case_id: str = CASE) -> object:
    row = conn.execute(INVESTIGATOR, (case_id, NOTE)).fetchone()
    assert row is not None
    return row[0]


def _delete_case(conn: Conn, case_id: str = CASE) -> None:
    """What the retention sweep does to a due case's record (the case is closed)."""
    conn.execute(
        "UPDATE insider_cases SET trigger_reference = NULL, trigger_summary = NULL, "
        "outcome_rationale = NULL, deleted_at = now() WHERE ticket_id = %s",
        (case_id,),
    )


def test_forced_row_level_security_and_the_grants(conn: Conn) -> None:
    row = conn.execute(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = %s", (TABLE,)
    ).fetchone()
    assert row == (True, True)
    granted = conn.execute(
        "SELECT has_table_privilege('readonly', %s, 'SELECT'), "
        "has_table_privilege('app_rw', %s, 'SELECT'), "
        "has_table_privilege('app_rw', %s, 'INSERT'), "
        "has_table_privilege('app_rw', %s, 'DELETE'), "
        "has_table_privilege('app_rw', %s, 'UPDATE'), "
        "has_column_privilege('app_rw', %s, 'note', 'UPDATE'), "
        "has_column_privilege('app_rw', %s, 'to_classification', 'UPDATE'), "
        "has_column_privilege('app_rw', %s, 'raised_by', 'UPDATE')",
        (TABLE,) * 8,
    ).fetchone()
    assert granted == (False, True, True, False, False, True, False, False)


def test_a_row_follows_its_case_under_row_level_security(conn: Conn, cases: str) -> None:
    _raise(conn, CASE)
    conn.execute(TRIGGER, (OTHER, INCIDENT))
    seen = f"SELECT case_id FROM {TABLE} ORDER BY case_id"  # noqa: S608 - constant
    assert [r[0] for r in conn.execute(seen).fetchall()] == [CASE, OTHER]
    as_app(conn, "confidential")
    assert [r[0] for r in conn.execute(seen).fetchall()] == [OTHER]
    as_app(conn, "internal")
    assert conn.execute(seen).fetchall() == []
    hidden = fails(conn, INVESTIGATOR, (CASE, NOTE))
    assert isinstance(hidden, errors.InsufficientPrivilege)


def test_never_deleted_and_never_changed(conn: Conn, cases: str) -> None:
    """Refused for app_rw, and for the owner after ``RESET ROLE``: the guard holds for every
    login."""
    raised = _raise(conn)
    for statement in (
        f"DELETE FROM {TABLE} WHERE id = %s",  # noqa: S608 built from test constants
        f"UPDATE {TABLE} SET note = 'Another note that is long enough.' WHERE id = %s",  # noqa: S608 built from test constants
        f"UPDATE {TABLE} SET note = NULL WHERE id = %s",  # noqa: S608 - its case is not deleted
    ):
        error = fails(conn, statement, (raised,))
        assert isinstance(error, errors.InsufficientPrivilege), statement
    conn.execute("RESET ROLE")
    for statement in (
        f"DELETE FROM {TABLE} WHERE id = %s",  # noqa: S608 built from test constants
        f"UPDATE {TABLE} SET to_classification = 'confidential' WHERE id = %s",  # noqa: S608 built from test constants
        f"UPDATE {TABLE} SET raised_by = 'legal1' WHERE id = %s",  # noqa: S608 built from test constants
        f"UPDATE {TABLE} SET raised_at = now() - interval '1 day' WHERE id = %s",  # noqa: S608 built from test constants
    ):
        error = fails(conn, statement, (raised,))
        assert isinstance(error, errors.InsufficientPrivilege | errors.CheckViolation), statement


def test_only_upward_and_the_shape_of_each_source(conn: Conn, cases: str) -> None:
    for statement, params in (
        (
            f"INSERT INTO {TABLE} (case_id, source, from_classification, "  # noqa: S608 built from test constants
            "to_classification, raised_by, raised_at, note) VALUES (%s, 'investigator', 'cid', "
            "'confidential', 'irt1', now(), %s)",
            (CASE, NOTE),
        ),
        (
            f"INSERT INTO {TABLE} (case_id, source, from_classification, "  # noqa: S608 built from test constants
            "to_classification, raised_by, raised_at, note) VALUES (%s, 'investigator', 'cid', "
            "'cid', 'irt1', now(), %s)",
            (CASE, NOTE),
        ),
        (INVESTIGATOR, (CASE, None)),
        (INVESTIGATOR, (CASE, "short")),
        (INVESTIGATOR, (CASE, "two lines\nof a note that is long enough")),
        (
            f"INSERT INTO {TABLE} (case_id, source, from_classification, "  # noqa: S608 built from test constants
            "to_classification, trigger_ticket_id, raised_by, raised_at) VALUES (%s, 'trigger', "
            "'confidential', 'cid', %s, 'irt1', now())",
            (CASE, INCIDENT),
        ),
        (
            f"INSERT INTO {TABLE} (case_id, source, from_classification, "  # noqa: S608 built from test constants
            "to_classification, trigger_ticket_id, raised_at, note) VALUES (%s, 'trigger', "
            "'confidential', 'cid', %s, now(), %s)",
            (CASE, INCIDENT, NOTE),
        ),
        (
            f"INSERT INTO {TABLE} (case_id, source, from_classification, "  # noqa: S608 built from test constants
            "to_classification, raised_at) VALUES (%s, 'trigger', 'confidential', 'cid', now())",
            (CASE,),
        ),
        (
            f"INSERT INTO {TABLE} (case_id, source, from_classification, "  # noqa: S608 built from test constants
            "to_classification, raised_by, raised_at, note) VALUES (%s, 'automation', "
            "'confidential', 'cid', 'irt1', now(), %s)",
            (CASE, NOTE),
        ),
    ):
        error = fails(conn, statement, params)
        assert isinstance(error, errors.CheckViolation), (statement, params)
    _raise(conn)
    conn.execute(TRIGGER, (CASE, INCIDENT))


def test_the_note_goes_with_the_deleted_case_only(conn: Conn, cases: str) -> None:
    raised = _raise(conn)
    as_app(conn, system=True)
    _delete_case(conn)
    conn.execute(f"UPDATE {TABLE} SET note = NULL WHERE id = %s", (raised,))  # noqa: S608 built from test constants
    row = conn.execute(
        f"SELECT note, to_classification, raised_by FROM {TABLE} WHERE id = %s",  # noqa: S608 built from test constants
        (raised,),
    ).fetchone()
    assert row == (None, "cid", "irt1")
    again = fails(
        conn,
        f"UPDATE {TABLE} SET note = %s WHERE id = %s",  # noqa: S608 built from test constants
        (NOTE, raised),
    )
    assert isinstance(again, errors.InsufficientPrivilege), "an erased note never comes back"


def test_a_held_case_keeps_its_note(conn: Conn, cases: str) -> None:
    """The record's own deletion is not this table's to refuse: the sweep never reaches a
    held case; the guard keeps the note even if a deleted case is held afterwards."""
    raised = _raise(conn)
    conn.execute("RESET ROLE")
    hold = conn.execute(
        "INSERT INTO legal_holds (legal_reference, reason, ordered_by) "
        "VALUES ('LH-2026-021', %s, 'legal1') RETURNING id",
        (SUMMARY,),
    ).fetchone()
    assert hold is not None
    conn.execute(
        "INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id) "
        "VALUES (%s, 'ticket', %s, %s)",
        (hold[0], CASE, CASE),
    )
    _delete_case(conn)
    as_app(conn, system=True)
    held = fails(conn, f"UPDATE {TABLE} SET note = NULL WHERE id = %s", (raised,))  # noqa: S608 built from test constants
    assert isinstance(held, errors.InsufficientPrivilege)
    assert "legal_hold" in str(held)
    conn.execute("RESET ROLE")
    owner = fails(conn, f"UPDATE {TABLE} SET note = NULL WHERE id = %s", (raised,))  # noqa: S608 built from test constants
    assert isinstance(owner, errors.InsufficientPrivilege), "the owner too"
    conn.execute("UPDATE legal_holds SET status = 'release_requested' WHERE id = %s", (hold[0],))
    conn.execute(
        "UPDATE legal_holds SET status = 'released', released_at = now() WHERE id = %s",
        (hold[0],),
    )
    as_app(conn, system=True)
    conn.execute(f"UPDATE {TABLE} SET note = NULL WHERE id = %s", (raised,))  # noqa: S608 built from test constants


def _dsn(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _below(url: str) -> str:
    """The revision under this migration, found by its file (a renumbering at merge keeps
    the test right)."""
    for script in ScriptDirectory.from_config(alembic_config(url)).walk_revisions():
        if str(script.path).endswith("_insider_case_raises.py"):
            below = script.down_revision
            assert isinstance(below, str)
            return below
    msg = "migration of AN-054 not found"
    raise AssertionError(msg)


@pytest.fixture
def scratch(database_url: str) -> Iterator[str]:
    """A database of this test alone, on the server of the session database."""
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    with psycopg.connect(_dsn(database_url), autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(database_url).set(database=name).render_as_string(hide_password=False)
    try:
        yield url
    finally:
        with psycopg.connect(_dsn(database_url), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _exists(conn: Conn) -> bool:
    row = conn.execute("SELECT to_regclass(%s) IS NOT NULL", (TABLE,)).fetchone()
    return bool(row and row[0])


def test_upgrade_and_downgrade_and_the_refused_downgrade(scratch: str) -> None:
    upgrade(scratch)
    head = current_revision(scratch)
    below = _below(scratch)
    downgrade(below, scratch)
    assert current_revision(scratch) == below
    with psycopg.connect(_dsn(scratch)) as conn:
        assert not _exists(conn)
        row = conn.execute(
            "SELECT count(*) FROM pg_proc WHERE proname = %s", (f"{TABLE}_guard",)
        ).fetchone()
        assert row == (0,)
    upgrade(scratch)
    assert current_revision(scratch) == head
    with psycopg.connect(_dsn(scratch)) as conn:
        assert _exists(conn)
        _cases(conn)
        _raise(conn)
    with pytest.raises(Exception, match="would lose the record"):
        downgrade(below, scratch)
    assert current_revision(scratch) == head
    with psycopg.connect(_dsn(scratch)) as conn:
        assert _exists(conn)
