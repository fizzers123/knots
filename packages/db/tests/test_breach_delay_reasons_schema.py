"""Migration 0067 (AN-081): the reasons for the delay of a submission a correction of
awareness made late.

Forced row level security (a row follows its breach's ticket, added only for a
``data_breach``, for a submission and a correction of that same ticket), no grant to
``readonly``, no update or delete for anyone (append-only), a plain reason of 20 to 2000
characters (a line break allowed) and a hex SHA-256; the downgrade refuses while a reason
would be lost. Fictional: ``SEC-PDB-0981``, ``SEC-PDB-0982`` and the incident
``SEC-INC-0983``."""

import secrets
from collections.abc import Iterator

import psycopg
import pytest
from alembic.script import ScriptDirectory
from psycopg import errors, sql
from sqlalchemy.engine import make_url

from vibesoar_db.migrate import alembic_config, current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

BREACH, OTHER, INCIDENT = "SEC-PDB-0981", "SEC-PDB-0982", "SEC-INC-0983"
TABLE = "breach_delay_reasons"
SHA = "d" * 64
REASON = "The awareness was corrected after the processor's log came in."
INSERT = (
    f"INSERT INTO {TABLE} (ticket_id, submission_id, correction_id, due_at, reason, "  # noqa: S608 - test constants, no input
    "sha256, given_by) VALUES (%s, %s, %s, %s, %s, %s, 'dpo1') RETURNING id"
)
AWARE, EARLIER, DUE = "2026-10-27T08:12:00Z", "2026-10-27T07:42:00Z", "2026-10-30T07:42:00Z"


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


def _one(conn: Conn, statement: str, params: tuple[object, ...]) -> object:
    row = conn.execute(statement, params).fetchone()
    assert row is not None
    return row[0]


def _tickets(conn: Conn) -> dict[str, object]:
    """``BREACH`` is ``cid``, ``OTHER`` ``confidential``, ``INCIDENT`` an incident; one
    submission each, a correction of ``BREACH`` and one of ``OTHER``. The ids by name."""
    conn.execute("INSERT INTO users (id, display_name, roles) VALUES ('dpo1', 'D', '{approver}')")
    conn.execute(
        "INSERT INTO assignment_groups (id, name, capability) VALUES ('dpo', 'DPO', 'ticketing')"
    )
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id, discovered_at) VALUES "
        "(%s, 'data_breach', 'Breach', 'new', 'high', 'cid', 'dpo', %s), "
        "(%s, 'data_breach', 'Breach', 'new', 'high', 'confidential', 'dpo', %s), "
        "(%s, 'incident', 'Incident', 'new', 'high', 'confidential', 'dpo', %s)",
        (BREACH, AWARE, OTHER, AWARE, INCIDENT, AWARE),
    )
    ids: dict[str, object] = {}
    for ticket in (BREACH, OTHER, INCIDENT):
        ids[f"submission:{ticket}"] = _one(
            conn,
            "INSERT INTO report_submissions (ticket_id, regime_id, rule_id, submitted_at, "
            "submitted_by, authority_reference) VALUES (%s, 'gdpr-art33', 'notification', "
            "%s, 'dpo1', 'CNPD-DEMO-0001') RETURNING id",
            (ticket, DUE),
        )
    for ticket in (BREACH, OTHER):
        ids[f"correction:{ticket}"] = _one(
            conn,
            "INSERT INTO ticket_discovered_corrections (ticket_id, previous_at, corrected_at, "
            "reason, corrected_by) VALUES (%s, %s, %s, %s, 'dpo1') RETURNING id",
            (ticket, AWARE, EARLIER, "The processor's first mail reached the DPO earlier."),
        )
    as_app(conn)
    return ids


def _reason(conn: Conn, ids: dict[str, object], ticket: str = BREACH) -> object:
    params = (ticket, ids[f"submission:{ticket}"], ids[f"correction:{ticket}"], DUE, REASON, SHA)
    return _one(conn, INSERT, params)


@pytest.fixture
def ids(conn: Conn) -> dict[str, object]:
    """In system scope: under 0048's trigger, the correction rows are inserted by the owner."""
    conn.execute("SELECT set_config('vibesoar.system_scope', 'on', true)")
    return _tickets(conn)


def test_forced_row_level_security_and_no_readonly_grant_update_or_delete(conn: Conn) -> None:
    row = conn.execute(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = %s", (TABLE,)
    ).fetchone()
    assert row == (True, True)
    granted = conn.execute(
        "SELECT has_table_privilege('readonly', %s, 'SELECT'), "
        "has_table_privilege('app_rw', %s, 'DELETE'), "
        "has_table_privilege('app_rw', %s, 'UPDATE'), "
        "has_table_privilege('app_rw', %s, 'INSERT')",
        (TABLE, TABLE, TABLE, TABLE),
    ).fetchone()
    assert granted == (False, False, False, True)


def test_the_append_order_is_an_identity_that_grows_within_one_transaction(
    conn: Conn, ids: dict[str, object]
) -> None:
    column = conn.execute(
        "SELECT is_identity, identity_generation, data_type FROM information_schema.columns "
        "WHERE table_name = %s AND column_name = 'seq'",
        (TABLE,),
    ).fetchone()
    assert column == ("YES", "ALWAYS", "bigint")
    unique = conn.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = %s",
        (f"uq_{TABLE}_seq",),
    ).fetchone()
    assert unique == ("UNIQUE (seq)",)
    first, second = _reason(conn, ids), _reason(conn, ids)
    order = f"SELECT id FROM {TABLE} ORDER BY seq"  # noqa: S608 - constant
    assert [r[0] for r in conn.execute(order).fetchall()] == [first, second]
    stamps = conn.execute(f"SELECT DISTINCT created_at FROM {TABLE}").fetchall()  # noqa: S608 - test constants, no input
    assert len(stamps) == 1, "one transaction: one created_at, so only seq orders them"
    given = fails(
        conn,
        f"INSERT INTO {TABLE} (seq, ticket_id, submission_id, due_at, reason, sha256, "  # noqa: S608 - test constants, no input
        "given_by) VALUES (1, %s, %s, %s, %s, %s, 'dpo1')",
        (BREACH, ids[f"submission:{BREACH}"], DUE, REASON, SHA),
    )
    assert isinstance(given, errors.GeneratedAlways), "never written by hand"


def test_a_row_follows_its_breach_and_only_a_breach_gets_one(
    conn: Conn, ids: dict[str, object]
) -> None:
    _reason(conn, ids, BREACH)
    _reason(conn, ids, OTHER)
    seen = f"SELECT ticket_id FROM {TABLE} ORDER BY ticket_id"  # noqa: S608 - constant
    assert [r[0] for r in conn.execute(seen).fetchall()] == [BREACH, OTHER]
    as_app(conn, "confidential")
    assert [r[0] for r in conn.execute(seen).fetchall()] == [OTHER]
    hidden = fails(
        conn,
        INSERT,
        (BREACH, ids[f"submission:{BREACH}"], None, DUE, REASON, SHA),
    )
    assert isinstance(hidden, errors.InsufficientPrivilege)
    incident = fails(
        conn, INSERT, (INCIDENT, ids[f"submission:{INCIDENT}"], None, DUE, REASON, SHA)
    )
    assert isinstance(incident, errors.InsufficientPrivilege)


def test_the_submission_and_the_correction_are_of_the_same_breach(
    conn: Conn, ids: dict[str, object]
) -> None:
    other_submission = fails(
        conn, INSERT, (OTHER, ids[f"submission:{BREACH}"], None, DUE, REASON, SHA)
    )
    assert isinstance(other_submission, errors.InsufficientPrivilege)
    other_correction = fails(
        conn,
        INSERT,
        (OTHER, ids[f"submission:{OTHER}"], ids[f"correction:{BREACH}"], DUE, REASON, SHA),
    )
    assert isinstance(other_correction, errors.InsufficientPrivilege)
    without = _one(conn, INSERT, (OTHER, ids[f"submission:{OTHER}"], None, DUE, REASON, SHA))
    assert without is not None, "no correction in force: a shorter rule made it late"


def test_a_plain_reason_and_a_hex_hash(conn: Conn, ids: dict[str, object]) -> None:
    submission, correction = ids[f"submission:{BREACH}"], ids[f"correction:{BREACH}"]
    for reason, sha in (
        ("Too short.", SHA),
        (f" {REASON}", SHA),
        (f"{REASON}\x07", SHA),
        (REASON, "D" * 64),
    ):
        error = fails(conn, INSERT, (BREACH, submission, correction, DUE, reason, sha))
        assert isinstance(error, errors.CheckViolation), reason[:30]
    too_long = fails(conn, INSERT, (BREACH, submission, correction, DUE, "x" * 2001, SHA))
    assert isinstance(too_long, errors.StringDataRightTruncation)
    two_lines = _one(conn, INSERT, (BREACH, submission, correction, DUE, f"{REASON}\nmore", SHA))
    assert two_lines is not None


def test_a_reason_never_changes_and_is_never_deleted(conn: Conn, ids: dict[str, object]) -> None:
    first = _reason(conn, ids)
    for statement in (
        f"UPDATE {TABLE} SET reason = reason WHERE id = %s",  # noqa: S608 - test constants, no input
        f"DELETE FROM {TABLE} WHERE id = %s",  # noqa: S608 - test constants, no input
    ):
        error = fails(conn, statement, (first,))
        assert isinstance(error, errors.InsufficientPrivilege), statement
    conn.execute("RESET ROLE")
    owner = fails(conn, f"DELETE FROM {TABLE} WHERE id = %s", (first,))  # noqa: S608 - test constants, no input
    assert isinstance(owner, errors.InsufficientPrivilege), "not even for the owner"


def _dsn(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _below(url: str) -> str:
    """The revision under this migration, found by its file (a renumbering at merge keeps
    the test right)."""
    for script in ScriptDirectory.from_config(alembic_config(url)).walk_revisions():
        if str(script.path).endswith("_breach_delay_reasons.py"):
            below = script.down_revision
            assert isinstance(below, str)
            return below
    msg = "migration of AN-081 not found"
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
    upgrade(scratch)
    assert current_revision(scratch) == head
    with psycopg.connect(_dsn(scratch)) as conn:
        assert _exists(conn)
        conn.execute("SELECT set_config('vibesoar.system_scope', 'on', true)")
        found = _tickets(conn)
        _reason(conn, found)
        conn.commit()
    with pytest.raises(Exception, match="would lose them"):
        downgrade(below, scratch)
    assert current_revision(scratch) == head
