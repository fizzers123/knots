"""Migration 0026 (AT-001, ADR 0023 A6): the files of a comment.

Insert-only for ``app_rw`` except the scan status, which only system scope (the worker)
moves; visible exactly when the comment and its work item are; the stored hash and size
are those of the content.
"""

import hashlib
from uuid import UUID

import psycopg
import pytest
from psycopg import errors, sql
from sqlalchemy.engine import make_url

type Conn = psycopg.Connection[tuple[object, ...]]

TABLE = "comment_attachments"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 24
PDF = b"%PDF-1.7\n%demo report\n%%EOF\n"
INSERT = (
    "INSERT INTO comment_attachments (ticket_id, entry_id, file_name, media_type, kind, "
    "size_bytes, sha256, width, height, scan_status, content, created_by) "
    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'rkeller')"
)


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def scope(conn: Conn, clearance: str, *, grants: str = "", system: bool = False) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', %s, true), "
        "set_config('vibesoar.system_scope', %s, true)",
        (clearance, grants, "on" if system else ""),
    )


def image(ticket: str, entry: UUID, name: str = "screenshot.png") -> tuple[object, ...]:
    digest = hashlib.sha256(PNG).hexdigest()
    return (ticket, entry, name, "image/png", "image", len(PNG), digest, 1, 1, "not_needed", PNG)


def document(
    ticket: str, entry: UUID, name: str = "report.pdf", status: str = "scanning"
) -> tuple[object, ...]:
    digest = hashlib.sha256(PDF).hexdigest()
    return (ticket, entry, name, "application/pdf", "document", len(PDF), digest, None, None,
            status, PDF)  # fmt: skip  # two lines in the order of the INSERT's columns


def _entry(conn: Conn, ticket: str, kind: str, classification: str) -> UUID:
    row = conn.execute(
        "INSERT INTO activity_entries (ticket_id, kind, actor_id, text_md, classification) "
        "VALUES (%s, %s, 'rkeller', 'x', %s) RETURNING id",
        (ticket, kind, classification),
    ).fetchone()
    assert row is not None
    entry = row[0]
    assert isinstance(entry, UUID)
    return entry


class Base:
    def __init__(self, conn: Conn) -> None:
        conn.execute("INSERT INTO users (id, display_name, roles) VALUES ('rkeller', 'R', '{}')")
        conn.execute("INSERT INTO assignment_groups VALUES ('soc', 'SOC', 'detection')")
        conn.execute(
            "INSERT INTO tickets (id, type, title, state, priority, classification, cid_fields, "
            "assignment_group_id) VALUES "
            "('SEC-INC-0001', 'incident', 'x', 'new', 'medium', 'internal', '{}', 'soc'), "
            "('SEC-INC-0002', 'incident', 'x', 'new', 'high', 'cid', '{}', 'soc')"
        )
        self.conn = conn
        self.comment = _entry(conn, "SEC-INC-0001", "comment", "internal")
        self.note = _entry(conn, "SEC-INC-0001", "system", "internal")
        self.cid_comment = _entry(conn, "SEC-INC-0002", "comment", "cid")


@pytest.fixture
def base(conn: Conn) -> Base:
    return Base(conn)


def count(conn: Conn) -> object:
    row = conn.execute("SELECT count(*) FROM comment_attachments").fetchone()
    assert row is not None
    return row[0]


def status(conn: Conn) -> list[tuple[object, ...]]:
    return conn.execute(
        "SELECT file_name, scan_status, scanner_signature FROM comment_attachments "
        "ORDER BY file_name"
    ).fetchall()


def test_the_table_has_forced_rls_policies_for_app_rw_only(conn: Conn) -> None:
    row = conn.execute(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = %s", (TABLE,)
    ).fetchone()
    assert row == (True, True)
    policies = conn.execute(
        "SELECT policyname, cmd, roles::text FROM pg_policies WHERE tablename = %s "
        "ORDER BY policyname",
        (TABLE,),
    ).fetchall()
    assert policies == [
        ("comment_attachments_insert", "INSERT", "{app_rw}"),
        ("comment_attachments_read", "SELECT", "{app_rw}"),
        ("comment_attachments_scan", "UPDATE", "{app_rw}"),
    ]


def test_content_is_bytea(conn: Conn) -> None:
    row = conn.execute(
        "SELECT data_type FROM information_schema.columns "
        "WHERE table_name = %s AND column_name = 'content'",
        (TABLE,),
    ).fetchone()
    assert row == ("bytea",)


def test_app_rw_updates_only_the_scan_columns_and_readonly_has_nothing(conn: Conn) -> None:
    rows = conn.execute(
        "SELECT column_name, "
        "has_column_privilege('app_rw', %s, column_name, 'UPDATE'), "
        "has_column_privilege('app_rw', %s, column_name, 'SELECT') "
        "FROM information_schema.columns WHERE table_name = %s",
        (TABLE, TABLE, TABLE),
    ).fetchall()
    updatable = {name for name, update, _ in rows if update}
    assert updatable == {"scan_status", "scanner_signature"}
    assert all(select for _, _, select in rows)
    privileges = conn.execute(
        "SELECT has_table_privilege('app_rw', %s, 'DELETE'), "
        "has_table_privilege('app_rw', %s, 'TRUNCATE'), "
        "has_table_privilege('readonly', %s, 'SELECT')",
        (TABLE, TABLE, TABLE),
    ).fetchone()
    assert privileges == (False, False, False)


def test_app_rw_inserts_and_reads_but_never_rewrites_or_deletes(base: Base) -> None:
    conn = base.conn
    scope(conn, "internal")
    conn.execute(INSERT, image("SEC-INC-0001", base.comment))
    conn.execute(INSERT, document("SEC-INC-0001", base.comment))
    assert count(conn) == 2
    for statement in (
        "UPDATE comment_attachments SET content = '\\x00'::bytea",
        "UPDATE comment_attachments SET sha256 = repeat('0', 64)",
        "UPDATE comment_attachments SET file_name = 'renamed.pdf'",
        "UPDATE comment_attachments SET kind = 'document'",
        "UPDATE comment_attachments SET media_type = 'application/pdf'",
        "UPDATE comment_attachments SET size_bytes = 1",
        "UPDATE comment_attachments SET entry_id = entry_id",
        "DELETE FROM comment_attachments",
        "TRUNCATE comment_attachments",
    ):
        assert isinstance(fails(conn, statement), errors.InsufficientPrivilege), statement
    assert count(conn) == 2


def test_a_person_never_moves_the_scan_status(base: Base) -> None:
    conn = base.conn
    scope(conn, "cid")
    conn.execute(INSERT, document("SEC-INC-0001", base.comment))
    done = conn.execute("UPDATE comment_attachments SET scan_status = 'clean'")
    assert done.rowcount == 0
    assert status(conn) == [("report.pdf", "scanning", None)]


def test_the_worker_moves_the_scan_status_along_the_allowed_paths(base: Base) -> None:
    """A repeated move to the same status is allowed: the worker's rerun is idempotent."""
    conn = base.conn
    scope(conn, "internal")
    conn.execute(INSERT, document("SEC-INC-0001", base.comment, "a.pdf"))
    conn.execute(INSERT, document("SEC-INC-0001", base.comment, "b.pdf"))
    conn.execute(INSERT, image("SEC-INC-0001", base.comment))
    scope(conn, "cid", system=True)
    update = "UPDATE comment_attachments SET scan_status = %s, scanner_signature = %s "
    conn.execute(update + "WHERE file_name = 'a.pdf'", ("failed", None))
    conn.execute(update + "WHERE file_name = 'a.pdf'", ("failed", None))
    conn.execute(update + "WHERE file_name = 'a.pdf'", ("scanning", None))
    conn.execute(update + "WHERE file_name = 'a.pdf'", ("clean", None))
    conn.execute(update + "WHERE file_name = 'b.pdf'", ("infected", "Win.Test.EICAR_HDB-1"))
    assert status(conn) == [
        ("a.pdf", "clean", None),
        ("b.pdf", "infected", "Win.Test.EICAR_HDB-1"),
        ("screenshot.png", "not_needed", None),
    ]
    for where, values in (
        ("a.pdf", ("scanning", None)),
        ("a.pdf", ("infected", "Win.Test.EICAR_HDB-1")),
        ("b.pdf", ("clean", None)),
        ("b.pdf", ("infected", "Other.Signature")),
        ("screenshot.png", ("scanning", None)),
    ):
        error = fails(conn, update + "WHERE file_name = %s", (*values, where))
        assert isinstance(error, errors.CheckViolation), (where, values)


def test_a_signature_is_stored_exactly_for_an_infected_file(base: Base) -> None:
    conn = base.conn
    scope(conn, "internal")
    conn.execute(INSERT, document("SEC-INC-0001", base.comment))
    scope(conn, "internal", system=True)
    update = "UPDATE comment_attachments SET scan_status = %s, scanner_signature = %s"
    for values in (("infected", None), ("clean", "Win.Test.EICAR_HDB-1"), ("infected", "a b")):
        assert isinstance(fails(conn, update, values), errors.CheckViolation), values


def test_a_new_file_starts_unscanned_on_a_visible_comment_of_its_work_item(base: Base) -> None:
    conn = base.conn
    scope(conn, "internal")
    for params in (
        document("SEC-INC-0001", base.comment, status="clean"),
        document("SEC-INC-0001", base.note),
        document("SEC-INC-0002", base.comment),
        document("SEC-INC-0002", base.cid_comment),
    ):
        error = fails(conn, INSERT, params)
        assert isinstance(error, errors.InsufficientPrivilege), params[:3]
        assert "row-level security" in str(error)
    assert count(conn) == 0


def test_a_reader_without_the_classification_sees_no_row(base: Base) -> None:
    conn = base.conn
    scope(conn, "internal")
    conn.execute(INSERT, image("SEC-INC-0001", base.comment))
    scope(conn, "cid")
    conn.execute(INSERT, document("SEC-INC-0002", base.cid_comment))
    for clearance, expected in (("internal", 1), ("confidential", 1), ("cid", 2)):
        scope(conn, clearance)
        assert count(conn) == expected, clearance
    scope(conn, "internal", grants="SEC-INC-0002")
    assert count(conn) == 2


def test_a_file_follows_its_work_item_too(base: Base) -> None:
    """Raised after the comment was written: the entry stays ``internal``, the work item
    is ``cid`` now, and the file is hidden with the work item."""
    conn = base.conn
    scope(conn, "internal")
    conn.execute(INSERT, image("SEC-INC-0001", base.comment))
    conn.execute("RESET ROLE")
    conn.execute("UPDATE tickets SET classification = 'cid' WHERE id = 'SEC-INC-0001'")
    scope(conn, "internal")
    assert count(conn) == 0
    entries = conn.execute(
        "SELECT count(*) FROM activity_entries WHERE id = %s", (base.comment,)
    ).fetchone()
    assert entries == (1,)
    scope(conn, "cid")
    assert count(conn) == 1


@pytest.mark.parametrize("role", ["vibesoar_owner", "readonly"])
def test_the_owner_and_readonly_see_nothing(base: Base, role: str) -> None:
    base.conn.execute(INSERT, image("SEC-INC-0001", base.comment))
    base.conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
    base.conn.execute(
        "SELECT set_config('vibesoar.max_classification', 'cid', true), "
        "set_config('vibesoar.system_scope', 'on', true)"
    )
    if role == "readonly":
        error = fails(base.conn, "SELECT count(*) FROM comment_attachments")
        assert isinstance(error, errors.InsufficientPrivilege)
    else:
        assert count(base.conn) == 0


@pytest.mark.parametrize(
    ("change", "constraint"),
    [
        ({5: len(PNG) + 1}, "size_is_content"),
        ({6: "0" * 64}, "sha256_is_content"),
        ({3: "application/pdf"}, "kind_matches_media_type"),
        ({7: None, 8: None}, "dimensions_for_images"),
        ({9: "scanning"}, "scanned_unless_image"),
        ({3: "image/svg+xml"}, "attachment_media_type"),
        ({4: "archive"}, "attachment_kind"),
        ({2: "../x.png"}, "file_name_safe"),
        ({2: "a/x.png"}, "file_name_safe"),
        ({2: "a\\x.png"}, "file_name_safe"),
        ({2: "a\x07.png"}, "file_name_safe"),
        ({2: "a\u202egnp.exe"}, "file_name_safe"),
        ({2: "x" * 121}, "file_name_safe"),
    ],
)
def test_the_database_checks_what_it_stores(
    base: Base, change: dict[int, object], constraint: str
) -> None:
    params = list(image("SEC-INC-0001", base.comment))
    for index, value in change.items():
        params[index] = value
    error = fails(base.conn, INSERT, tuple(params))
    assert isinstance(error, errors.CheckViolation | errors.StringDataRightTruncation)
    if isinstance(error, errors.CheckViolation):
        assert error.diag.constraint_name == f"ck_comment_attachments_{constraint}"


def test_a_document_has_no_dimensions(base: Base) -> None:
    params = list(document("SEC-INC-0001", base.comment))
    params[7] = params[8] = 10
    error = fails(base.conn, INSERT, tuple(params))
    assert isinstance(error, errors.CheckViolation)


def test_file_names_are_unique_within_a_comment(base: Base) -> None:
    base.conn.execute(INSERT, image("SEC-INC-0001", base.comment))
    error = fails(base.conn, INSERT, image("SEC-INC-0001", base.comment))
    assert isinstance(error, errors.UniqueViolation)
    other = _entry(base.conn, "SEC-INC-0001", "comment", "internal")
    base.conn.execute(INSERT, image("SEC-INC-0001", other))


def test_the_guard_binds_the_owner_too(base: Base) -> None:
    """Superusers aside, nobody rewrites a stored file: the trigger runs for every role."""
    base.conn.execute(INSERT, image("SEC-INC-0001", base.comment))
    error = fails(base.conn, "UPDATE comment_attachments SET file_name = 'other.png'")
    assert isinstance(error, errors.InsufficientPrivilege)
    assert "insert-only" in str(error)


def test_0026_goes_down_to_0025_and_up_again(database_url: str, head: str) -> None:
    from vibesoar_db.migrate import current_revision, downgrade, upgrade

    downgrade("0025", database_url)
    url = make_url(database_url).set(drivername="postgresql").render_as_string(False)
    with psycopg.connect(url) as conn:
        gone = conn.execute(
            "SELECT to_regclass('comment_attachments'), "
            "to_regprocedure('comment_attachments_guard()')"
        ).fetchone()
        assert gone == (None, None)
    upgrade(database_url)
    assert current_revision(database_url) == head
