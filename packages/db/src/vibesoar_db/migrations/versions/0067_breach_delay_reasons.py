"""AN-081: the reasons for the delay of a submission a correction of awareness made late.

A submission sent on time carries no reasons for a delay (``report_submissions``, AN-011).
When an approved correction of awareness (AN-060), or a ``compliance`` version with a
shorter rule, puts its due time before it, the controller's DPO team gives the reasons
afterwards. The submission row never changes: the reasons are rows of their own.

``breach_delay_reasons``
    One row per reason given, append-only (a trigger refuses every update and delete, for
    the owner too), in the append order ``seq`` (``GENERATED ALWAYS AS IDENTITY``, unique:
    the newest reason has the highest, also within one transaction; ``created_at`` is for
    display and audit): the submission it explains, the due time it explains (``due_at``), the
    correction of awareness in force when it was given (``correction_id``, ``NULL`` when
    none was), the reason (20 to 2000 characters, trimmed, no control character but a line
    break or a tab), its SHA-256 and who gave it. Forced row level security following the
    ticket; a row is added only for a ``data_breach``, for a submission of that same ticket
    and a correction of that same ticket. ``SELECT, INSERT`` for ``app_rw``, nothing for
    ``readonly``.

Nothing is written. The downgrade fails while a reason exists (it would lose it).

On downgrade the owner sees the rows only without FORCE (no owner policy); a refusal rolls
it back. The downgrade drops the table, which takes its policies, trigger, index and grants
with it.

Revision ID: 0067
Revises: 0066 (AN-071).
"""

from collections.abc import Sequence
from typing import Final

import sqlalchemy as sa
from alembic import op

revision: str = "0067"
down_revision: str | None = "0066"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE: Final = "breach_delay_reasons"
REASON_CHECK: Final = (
    "char_length(reason) BETWEEN 20 AND 2000 AND reason = btrim(reason) "
    "AND reason !~ '[\\x01-\\x08\\x0b-\\x1f\\x7f-\\x9f]'"
)
VISIBLE: Final = f"EXISTS (SELECT 1 FROM tickets t WHERE t.id = {TABLE}.ticket_id)"  # noqa: S608 SQL from this revision's constants, never input
OWN_RECORDS: Final = (
    f"EXISTS (SELECT 1 FROM tickets t WHERE t.id = {TABLE}.ticket_id "  # noqa: S608 SQL from this revision's constants, never input
    "AND t.type = 'data_breach') "
    f"AND EXISTS (SELECT 1 FROM report_submissions s WHERE s.id = {TABLE}.submission_id "
    f"AND s.ticket_id = {TABLE}.ticket_id) "
    f"AND ({TABLE}.correction_id IS NULL OR EXISTS (SELECT 1 FROM "
    f"ticket_discovered_corrections c WHERE c.id = {TABLE}.correction_id "
    f"AND c.ticket_id = {TABLE}.ticket_id))"
)

IMMUTABLE: Final = f"""
CREATE FUNCTION {TABLE}_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    RAISE EXCEPTION '{TABLE} rows are never changed or deleted'
        USING ERRCODE = 'insufficient_privilege';
END
$$
"""


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("seq", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("submission_id", sa.Uuid(), nullable=False),
        sa.Column("correction_id", sa.Uuid(), nullable=True),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.String(length=2000), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("given_by", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(REASON_CHECK, name=op.f(f"ck_{TABLE}_reason_plain")),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name=op.f(f"ck_{TABLE}_sha256_hex")),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f(f"fk_{TABLE}_ticket_id_tickets")
        ),
        sa.ForeignKeyConstraint(
            ["submission_id"],
            ["report_submissions.id"],
            name=op.f(f"fk_{TABLE}_submission_id_report_submissions"),
        ),
        sa.ForeignKeyConstraint(
            ["correction_id"],
            ["ticket_discovered_corrections.id"],
            name=op.f(f"fk_{TABLE}_correction_id_ticket_discovered_corrections"),
        ),
        sa.ForeignKeyConstraint(
            ["given_by"], ["users.id"], name=op.f(f"fk_{TABLE}_given_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{TABLE}")),
        sa.UniqueConstraint("seq", name=op.f(f"uq_{TABLE}_seq")),
    )
    op.create_index(f"ix_{TABLE}_ticket_id", TABLE, ["ticket_id"])
    op.execute(IMMUTABLE)
    op.execute(
        f"CREATE TRIGGER {TABLE}_immutable BEFORE UPDATE OR DELETE ON {TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {TABLE}_immutable()"
    )
    op.execute(f"CREATE POLICY {TABLE}_read ON {TABLE} FOR SELECT TO app_rw USING ({VISIBLE})")
    op.execute(
        f"CREATE POLICY {TABLE}_insert ON {TABLE} FOR INSERT TO app_rw WITH CHECK ({OWN_RECORDS})"
    )
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {TABLE} FROM PUBLIC, app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT ON {TABLE} TO app_rw")


DOWNGRADE_REFUSED: Final = f"""
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM {TABLE}) THEN
        RAISE EXCEPTION 'reasons for a delay were given: the downgrade would lose them';
    END IF;
END
$$
"""  # noqa: S608 - constants


def downgrade() -> None:
    op.execute(f"ALTER TABLE {TABLE} NO FORCE ROW LEVEL SECURITY")
    op.execute(DOWNGRADE_REFUSED)
    op.drop_table(TABLE)
    op.execute(f"DROP FUNCTION IF EXISTS {TABLE}_immutable()")
