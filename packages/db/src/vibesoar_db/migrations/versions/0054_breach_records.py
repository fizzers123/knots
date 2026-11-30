"""AN-013: the records of a personal-data breach (ADR 0028 PD1 to PD4).

Four tables, each with forced row level security following its ``data_breach`` ticket
(visible exactly when the ticket is; a row is added only for a visible ``data_breach``):

- ``breaches``: one row per breach ticket, written with it: the controller of the
  ``privacy`` configuration (PD1) and the one-line rationale of ``discovered_at``.
  Immutable (a trigger refuses every update and delete, also for the owner).
- ``breach_assessment_revisions``: every revision of the assessment (PD2), append-only:
  the content (JSON), its SHA-256, who saved it and when. The DPO's sign-off binds to
  one revision (``approvals`` of subject ``breach_assessment``, subject id
  ``<ticket>:<revision>``); a revision never changes, so neither does what was signed.
- ``breach_drafts``: the stored authority notification drafts (PD3), append-only: the
  regime and rule, the text after CID removal, its SHA-256, the assessment revision it was
  written from. Its four-eyes is ``approvals`` of subject ``breach_draft``.
- ``breach_notices``: the data-subject notices (PD3): the template, the sections, their
  SHA-256, the assessment revision. Their four-eyes is ``approvals`` of subject
  ``breach_notice``. The sending is recorded once (channel, count, time, the mailing's
  reference, who confirmed it; never recipients): a trigger refuses every other update,
  a second recording and every delete. ``app_rw`` may update only those columns.

Hashes are 64 lower-case hex characters; plain one-line texts carry no control
characters. ``SELECT`` and ``INSERT`` for ``app_rw`` (plus the sending columns of
``breach_notices``), nothing for ``readonly``, as 0048 grants
``ticket_discovered_corrections``.

Value sets are frozen as at this revision: a migration never imports live enums.

The downgrade drops each table, which takes its policies, triggers, indexes and grants with
it.

Revision ID: 0054
Revises: 0053 (AN-024).
"""

from collections.abc import Sequence
from typing import Final

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0054"
down_revision: str | None = "0053"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CHANNELS: Final = ("letter", "e_banking_message", "email", "public_announcement")
SHA = "sha256 ~ '^[0-9a-f]{64}$'"
PLAIN = "{col} = btrim({col}) AND {col} !~ '[\\x01-\\x1f\\x7f-\\x9f]'"
TABLES: Final = ("breaches", "breach_assessment_revisions", "breach_drafts", "breach_notices")
SENT_COLUMNS: Final = (
    "sent_channel",
    "sent_recipient_count",
    "sent_at",
    "sent_mailing_reference",
    "sent_confirmed_by",
    "sent_recorded_at",
)


def _visible(table: str) -> str:
    return f"EXISTS (SELECT 1 FROM tickets t WHERE t.id = {table}.ticket_id)"  # noqa: S608 SQL from this revision's constants, never input


def _a_breach(table: str) -> str:
    return (
        f"EXISTS (SELECT 1 FROM tickets t WHERE t.id = {table}.ticket_id "  # noqa: S608 SQL from this revision's constants, never input
        "AND t.type = 'data_breach')"
    )


def _ticket(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["ticket_id"], ["tickets.id"], name=op.f(f"fk_{table}_ticket_id_tickets")
    )


def _user_fk(table: str, column: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint([column], ["users.id"], name=op.f(f"fk_{table}_{column}_users"))


IMMUTABLE = """
CREATE FUNCTION {table}_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    RAISE EXCEPTION '{table} rows are never changed or deleted'
        USING ERRCODE = 'insufficient_privilege';
END
$$
"""

NOTICE_SENT_ONCE = """
CREATE FUNCTION breach_notices_sent_once() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'breach notices are never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.sent_at IS NOT NULL
       OR (NEW.id, NEW.ticket_id, NEW.template_id, NEW.sections, NEW.sha256,
           NEW.assessment_revision, NEW.author_id, NEW.created_at)
          IS DISTINCT FROM
          (OLD.id, OLD.ticket_id, OLD.template_id, OLD.sections, OLD.sha256,
           OLD.assessment_revision, OLD.author_id, OLD.created_at)
    THEN
        RAISE EXCEPTION 'a breach notice records its sending once, nothing else changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$
"""


def _breaches() -> None:
    table = "breaches"
    fk = _ticket(table)
    op.create_table(
        table,
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("controller_id", sa.String(length=64), nullable=False),
        sa.Column("discovered_rationale", sa.String(length=300), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "controller_id ~ '^[a-z0-9]+(-[a-z0-9]+)*$'", name=op.f(f"ck_{table}_controller_slug")
        ),
        sa.CheckConstraint(
            "char_length(discovered_rationale) >= 1 AND "
            + PLAIN.format(col="discovered_rationale"),
            name=op.f(f"ck_{table}_rationale_plain"),
        ),
        fk,
        sa.PrimaryKeyConstraint("ticket_id", name=op.f(f"pk_{table}")),
    )
    op.create_index(f"ix_{table}_controller_id", table, ["controller_id"])


def _revisions() -> None:
    table = "breach_assessment_revisions"
    fk = _ticket(table)
    op.create_table(
        table,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("content", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("assessed_by", sa.String(length=64), nullable=False),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("revision >= 1", name=op.f(f"ck_{table}_revision_positive")),
        sa.CheckConstraint(SHA, name=op.f(f"ck_{table}_sha256_hex")),
        sa.CheckConstraint(
            "jsonb_typeof(content) = 'object'", name=op.f(f"ck_{table}_content_object")
        ),
        fk,
        _user_fk(table, "assessed_by"),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        sa.UniqueConstraint("ticket_id", "revision", name=op.f(f"uq_{table}_ticket_id_revision")),
    )


def _drafts() -> None:
    table = "breach_drafts"
    fk = _ticket(table)
    op.create_table(
        table,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("regime_id", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("text_md", sa.Text(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("cid_removed", sa.Boolean(), nullable=False),
        sa.Column("assessment_revision", sa.Integer(), nullable=False),
        sa.Column("author_id", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(SHA, name=op.f(f"ck_{table}_sha256_hex")),
        sa.CheckConstraint(
            "char_length(text_md) BETWEEN 1 AND 20000", name=op.f(f"ck_{table}_text_length")
        ),
        sa.CheckConstraint(
            "assessment_revision >= 1", name=op.f(f"ck_{table}_assessment_revision_positive")
        ),
        fk,
        _user_fk(table, "author_id"),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
    )
    op.create_index(f"ix_{table}_ticket_id", table, ["ticket_id"])


def _notices() -> None:
    table = "breach_notices"
    fk = _ticket(table)
    channels = ", ".join(f"'{c}'" for c in CHANNELS)
    op.create_table(
        table,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("template_id", sa.String(length=64), nullable=False),
        sa.Column("sections", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("assessment_revision", sa.Integer(), nullable=False),
        sa.Column("author_id", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("sent_channel", sa.String(length=32), nullable=True),
        sa.Column("sent_recipient_count", sa.Integer(), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sent_mailing_reference", sa.String(length=200), nullable=True),
        sa.Column("sent_confirmed_by", sa.String(length=64), nullable=True),
        sa.Column("sent_recorded_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(SHA, name=op.f(f"ck_{table}_sha256_hex")),
        sa.CheckConstraint(
            "jsonb_typeof(sections) = 'array' AND jsonb_array_length(sections) >= 1",
            name=op.f(f"ck_{table}_sections_array"),
        ),
        sa.CheckConstraint(
            "assessment_revision >= 1", name=op.f(f"ck_{table}_assessment_revision_positive")
        ),
        sa.CheckConstraint(
            "(sent_at IS NULL) = (sent_channel IS NULL) "
            "AND (sent_at IS NULL) = (sent_recipient_count IS NULL) "
            "AND (sent_at IS NULL) = (sent_mailing_reference IS NULL) "
            "AND (sent_at IS NULL) = (sent_confirmed_by IS NULL) "
            "AND (sent_at IS NULL) = (sent_recorded_at IS NULL)",
            name=op.f(f"ck_{table}_sent_together"),
        ),
        sa.CheckConstraint(
            f"sent_channel IS NULL OR sent_channel IN ({channels})",
            name=op.f(f"ck_{table}_sent_channel"),
        ),
        sa.CheckConstraint(
            "sent_recipient_count IS NULL OR sent_recipient_count >= 1",
            name=op.f(f"ck_{table}_sent_count_positive"),
        ),
        sa.CheckConstraint(
            "sent_mailing_reference IS NULL OR (char_length(sent_mailing_reference) >= 1 AND "
            + PLAIN.format(col="sent_mailing_reference")
            + ")",
            name=op.f(f"ck_{table}_sent_reference_plain"),
        ),
        fk,
        _user_fk(table, "author_id"),
        _user_fk(table, "sent_confirmed_by"),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
    )
    op.create_index(f"ix_{table}_ticket_id", table, ["ticket_id"])


def _row_security(table: str) -> None:
    op.execute(
        f"CREATE POLICY {table}_read ON {table} FOR SELECT TO app_rw USING ({_visible(table)})"
    )
    op.execute(
        f"CREATE POLICY {table}_insert ON {table} FOR INSERT TO app_rw "
        f"WITH CHECK ({_a_breach(table)})"
    )
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {table} FROM app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT ON {table} TO app_rw")


def upgrade() -> None:
    _breaches()
    _revisions()
    _drafts()
    _notices()
    for table in TABLES:
        _row_security(table)
    for table in TABLES[:3]:
        op.execute(IMMUTABLE.format(table=table))
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION {table}_immutable()"
        )
    op.execute(NOTICE_SENT_ONCE)
    op.execute(
        "CREATE TRIGGER breach_notices_sent_once BEFORE UPDATE OR DELETE ON breach_notices "
        "FOR EACH ROW EXECUTE FUNCTION breach_notices_sent_once()"
    )
    op.execute(
        "CREATE POLICY breach_notices_sent ON breach_notices FOR UPDATE TO app_rw "
        f"USING ({_visible('breach_notices')}) WITH CHECK ({_visible('breach_notices')})"
    )
    op.execute(f"GRANT UPDATE ({', '.join(SENT_COLUMNS)}) ON breach_notices TO app_rw")


def downgrade() -> None:
    for table in reversed(TABLES):
        op.drop_table(table)
    op.execute("DROP FUNCTION IF EXISTS breach_notices_sent_once()")
    for table in TABLES[:3]:
        op.execute(f"DROP FUNCTION IF EXISTS {table}_immutable()")
