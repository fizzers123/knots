"""AT-001: the files of a comment, ``comment_attachments`` (ADR 0023 A6).

One row per file of a comment: the stored bytes (``bytea``; an image re-encoded, a
document as uploaded), the sniffed media type, kind, size and SHA-256, width and height for
an image, and the scan status of a document with the scanner's signature name when it is
infected. No new storage service: backups and encryption at rest are the database's
(NFR-09), and the rows go with their comment and work item.

- **Integrity in the database.** ``size_bytes`` is ``octet_length(content)`` and ``sha256``
  is the hex SHA-256 of ``content`` (CHECKs), so the hash shown is the hash of what is
  served. An image is PNG or JPEG with width and height and is never scanned
  (``not_needed``); a document has no dimensions and is always scanned. A signature is
  stored exactly for an infected document. The file name follows
  ``vibesoar_contracts.activity.file_name_problem``; it is unique within its comment, so
  ``attachment:<name>`` resolves to one file.
- **Insert-only.** ``app_rw`` may select and insert, never delete or truncate, and may
  update only ``scan_status`` and ``scanner_signature`` (column grants). The update policy
  needs system scope, which only KNOTS' own writers set (the worker,
  ``vibesoar_db.rls.system_sessions``); a person's transaction never has it, so the API
  cannot mark a document clean. The worker has no database role of its own today (it logs
  in as ``vibesoar_app``, a member of ``app_rw``, like the API), so system scope is the
  line the database can draw. The trigger ``comment_attachments_guard`` (every role,
  ``BEFORE UPDATE``) refuses a change of any other column and allows only
  ``scanning -> clean | infected | failed`` and ``failed -> scanning | clean | infected``;
  ``not_needed``, ``clean`` and ``infected`` are final. Repeating the current status is a
  no-op (an idempotent rerun), changing a signature without a status change is refused.
- **Visible when the comment is.** Forced row level security, policies ``TO app_rw``
  only (the owner and ``readonly`` see nothing; ``readonly`` has no grant either). A row is
  visible exactly when its activity entry is visible under the ``activity_entries``
  policies (its classification within ``vibesoar.max_classification``, or a
  ``vibesoar.ticket_grants`` entry) **and** its work item is visible under the ``tickets``
  policies: the subqueries run under those policies, so the predicates are the same
  functions and settings, never a copy. An insert needs a visible ``comment`` entry of the
  same work item and starts as ``not_needed`` or ``scanning`` without a signature.
  Requester visibility (``activity_entries.visibility``) and CID masking are the API's, as
  for the comment itself (``vibesoar_policy``).

Value sets are frozen as at this revision: a migration never imports live enums.

The downgrade drops the table, which takes its policies, trigger, indexes and grants with
it.

Revision ID: 0026
Revises: 0025 (team topics)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0026"
down_revision: str | None = "0025"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "comment_attachments"
KINDS = ("image", "document")
SCAN_STATUSES = ("not_needed", "scanning", "clean", "infected", "failed")
MEDIA_TYPES = (
    "image/png",
    "image/jpeg",
    "application/pdf",
    "text/plain",
    "text/csv",
    "application/json",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
)
MAX_STORED_BYTES = 20 * 1024 * 1024
FILE_NAME_CHECK = (
    "char_length(file_name) BETWEEN 1 AND 120 AND strpos(file_name, '..') = 0 "
    r"AND file_name !~ '[/\\\x01-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]'"
)

ENTRY = (
    "SELECT 1 FROM activity_entries e WHERE e.id = comment_attachments.entry_id "
    "AND e.ticket_id = comment_attachments.ticket_id"
)
TICKET = "EXISTS (SELECT 1 FROM tickets t WHERE t.id = comment_attachments.ticket_id)"
VISIBLE = f"EXISTS ({ENTRY}) AND {TICKET}"
NEW_FILE = (
    f"EXISTS ({ENTRY} AND e.kind = 'comment') AND {TICKET} "
    "AND scan_status IN ('not_needed', 'scanning') AND scanner_signature IS NULL"
)
POLICIES = (
    (f"{TABLE}_read", "SELECT", f"USING ({VISIBLE})"),
    (f"{TABLE}_insert", "INSERT", f"WITH CHECK ({NEW_FILE})"),
    (
        f"{TABLE}_scan",
        "UPDATE",
        f"USING (vibesoar_system_scope() AND {VISIBLE}) "
        f"WITH CHECK (vibesoar_system_scope() AND {VISIBLE})",
    ),
)
WORKER_COLUMNS = ("scan_status", "scanner_signature")

GUARD = """
CREATE FUNCTION comment_attachments_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF (NEW.id, NEW.ticket_id, NEW.entry_id, NEW.file_name, NEW.media_type, NEW.kind,
        NEW.size_bytes, NEW.sha256, NEW.width, NEW.height, NEW.created_by, NEW.created_at)
       IS DISTINCT FROM
       (OLD.id, OLD.ticket_id, OLD.entry_id, OLD.file_name, OLD.media_type, OLD.kind,
        OLD.size_bytes, OLD.sha256, OLD.width, OLD.height, OLD.created_by, OLD.created_at)
    THEN
        RAISE EXCEPTION 'comment attachments are insert-only; only the scan status moves'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.scan_status = OLD.scan_status THEN
        IF NEW.scanner_signature IS DISTINCT FROM OLD.scanner_signature THEN
            RAISE EXCEPTION 'a scanner signature changes only with the scan status'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT ((OLD.scan_status = 'scanning' AND NEW.scan_status IN ('clean', 'infected', 'failed'))
            OR (OLD.scan_status = 'failed'
                AND NEW.scan_status IN ('scanning', 'clean', 'infected'))) THEN
        RAISE EXCEPTION 'scan status % cannot become %', OLD.scan_status, NEW.scan_status
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _enum(name: str, values: Sequence[str], length: int = 40) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=length)


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("entry_id", sa.Uuid(), nullable=False),
        sa.Column("file_name", sa.String(length=120), nullable=False),
        sa.Column("media_type", _enum("attachment_media_type", MEDIA_TYPES, 100), nullable=False),
        sa.Column("kind", _enum("attachment_kind", KINDS), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("width", sa.Integer(), nullable=True),
        sa.Column("height", sa.Integer(), nullable=True),
        sa.Column("scan_status", _enum("attachment_scan_status", SCAN_STATUSES), nullable=False),
        sa.Column("scanner_signature", sa.String(length=200), nullable=True),
        sa.Column("content", sa.LargeBinary(), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(FILE_NAME_CHECK, name=op.f("ck_comment_attachments_file_name_safe")),
        sa.CheckConstraint(
            f"size_bytes BETWEEN 1 AND {MAX_STORED_BYTES}",
            name=op.f("ck_comment_attachments_size_bounded"),
        ),
        sa.CheckConstraint(
            "size_bytes = octet_length(content)",
            name=op.f("ck_comment_attachments_size_is_content"),
        ),
        sa.CheckConstraint(
            "sha256 = encode(sha256(content), 'hex')",
            name=op.f("ck_comment_attachments_sha256_is_content"),
        ),
        sa.CheckConstraint(
            "(kind = 'image') = (media_type IN ('image/png', 'image/jpeg'))",
            name=op.f("ck_comment_attachments_kind_matches_media_type"),
        ),
        sa.CheckConstraint(
            "CASE WHEN kind = 'image' THEN coalesce(width >= 1 AND height >= 1, false) "
            "ELSE width IS NULL AND height IS NULL END",
            name=op.f("ck_comment_attachments_dimensions_for_images"),
        ),
        sa.CheckConstraint(
            "(kind = 'image') = (scan_status = 'not_needed')",
            name=op.f("ck_comment_attachments_scanned_unless_image"),
        ),
        sa.CheckConstraint(
            "(scan_status = 'infected') = (scanner_signature IS NOT NULL)",
            name=op.f("ck_comment_attachments_signature_when_infected"),
        ),
        sa.CheckConstraint(
            "scanner_signature IS NULL OR scanner_signature ~ '^[A-Za-z0-9._:/+-]{1,200}$'",
            name=op.f("ck_comment_attachments_signature_safe"),
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_comment_attachments_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["entry_id"],
            ["activity_entries.id"],
            name=op.f("fk_comment_attachments_entry_id_activity_entries"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name=op.f("fk_comment_attachments_created_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_comment_attachments")),
        sa.UniqueConstraint(
            "entry_id", "file_name", name=op.f("uq_comment_attachments_entry_id_file_name")
        ),
    )
    op.create_index("ix_comment_attachments_ticket_id", TABLE, ["ticket_id"])
    op.create_index(
        "ix_comment_attachments_open_scans",
        TABLE,
        ["scan_status"],
        postgresql_where=sa.text("scan_status IN ('scanning', 'failed')"),
    )
    op.execute(GUARD)
    op.execute(
        f"CREATE TRIGGER {TABLE}_guard BEFORE UPDATE ON {TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION comment_attachments_guard()"
    )
    for name, command, clauses in POLICIES:
        op.execute(f"CREATE POLICY {name} ON {TABLE} FOR {command} TO app_rw {clauses}")
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {TABLE} FROM app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT ON {TABLE} TO app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(WORKER_COLUMNS)}) ON {TABLE} TO app_rw")


def downgrade() -> None:
    op.drop_table(TABLE)
    op.execute("DROP FUNCTION IF EXISTS comment_attachments_guard()")
