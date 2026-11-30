"""AN-060: the four-eyes correction of a breach's awareness (ADR 0028 PD1, NFR-05).

A correction of ``tickets.discovered_at`` of a ``data_breach`` moves every clock that
counts from awareness. Until AN-060 it applied at once; now it is asked first and applies
when another member of the controller's DPO team approves it.

Value sets
    ``ck_approvals_approval_subject_type`` gains ``breach_discovery``; every earlier subject
    type stays.

``breach_discovery_requests``
    One row per request, append-only (a trigger refuses every update and delete, for the
    owner too), the shape of 0054's ``breach_drafts``: the awareness the request saw
    (``previous_at``), the earlier time it asks for (``discovered_at < previous_at``, a
    check: a correction never pushes a clock out), the reason (20 to 500 plain characters,
    as 0048's corrections), its SHA-256 and who asked. Its decision is the ``approvals``
    row of subject ``breach_discovery`` (subject id: the request's id), never by the
    requester (the ``four_eyes`` check of ``approvals``). The correction itself is still
    0048's ``ticket_discovered_corrections`` row, written with the approval in one
    transaction (0048's trigger). Forced row level security following the ticket, a row
    added only for a ``data_breach``; ``SELECT, INSERT`` for ``app_rw``, nothing for
    ``readonly``.

Nothing is written. The downgrade fails while a request or an approval of subject
``breach_discovery`` exists (it would lose the four-eyes record).

Value sets are frozen as at this revision: a migration never imports live enums.

On downgrade the owner sees the rows only without FORCE (no owner policy); a refusal rolls
it back. The downgrade drops the table, which takes its policies, trigger, index and grants
with it.

Revision ID: 0064
Revises: 0063 (AN-063).
"""

from collections.abc import Sequence
from typing import Final

import sqlalchemy as sa
from alembic import op

revision: str = "0064"
down_revision: str | None = "0063"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE: Final = "breach_discovery_requests"

SUBJECT_TYPES_0057: Final = (
    "ticket", "action_run", "access_session", "config_version", "connector_version",
    "layer_backend", "suppression", "breach_assessment", "breach_draft", "breach_notice",
    "insider_reveal", "insider_collection", "insider_extension", "legal_hold_release",
    "insider_start",
)  # fmt: skip  # the value set as written at this revision
SUBJECT_TYPES: Final = (*SUBJECT_TYPES_0057, "breach_discovery")
SUBJECT_CHECK: Final = "ck_approvals_approval_subject_type"
REASON_CHECK: Final = (
    "char_length(reason) BETWEEN 20 AND 500 AND reason = btrim(reason) "
    "AND reason !~ '[\\x01-\\x1f\\x7f-\\x9f]'"
)
VISIBLE: Final = f"EXISTS (SELECT 1 FROM tickets t WHERE t.id = {TABLE}.ticket_id)"  # noqa: S608 SQL from this revision's constants, never input
A_BREACH: Final = (
    f"EXISTS (SELECT 1 FROM tickets t WHERE t.id = {TABLE}.ticket_id "  # noqa: S608 SQL from this revision's constants, never input
    "AND t.type = 'data_breach')"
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


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _subjects(values: Sequence[str]) -> None:
    op.execute(
        f"ALTER TABLE approvals DROP CONSTRAINT {SUBJECT_CHECK}, "
        f"ADD CONSTRAINT {SUBJECT_CHECK} CHECK (subject_type IN ({_in(values)}))"
    )


def upgrade() -> None:
    _subjects(SUBJECT_TYPES)
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("previous_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("discovered_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(REASON_CHECK, name=op.f(f"ck_{TABLE}_reason_plain")),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name=op.f(f"ck_{TABLE}_sha256_hex")),
        sa.CheckConstraint("discovered_at < previous_at", name=op.f(f"ck_{TABLE}_earlier_only")),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f(f"fk_{TABLE}_ticket_id_tickets")
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name=op.f(f"fk_{TABLE}_requested_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{TABLE}")),
    )
    op.create_index(f"ix_{TABLE}_ticket_id", TABLE, ["ticket_id"])
    op.execute(IMMUTABLE)
    op.execute(
        f"CREATE TRIGGER {TABLE}_immutable BEFORE UPDATE OR DELETE ON {TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {TABLE}_immutable()"
    )
    op.execute(f"CREATE POLICY {TABLE}_read ON {TABLE} FOR SELECT TO app_rw USING ({VISIBLE})")
    op.execute(
        f"CREATE POLICY {TABLE}_insert ON {TABLE} FOR INSERT TO app_rw WITH CHECK ({A_BREACH})"
    )
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {TABLE} FROM PUBLIC, app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT ON {TABLE} TO app_rw")


DOWNGRADE_REFUSED: Final = f"""
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM {TABLE})
       OR EXISTS (SELECT 1 FROM approvals WHERE subject_type = 'breach_discovery')
    THEN
        RAISE EXCEPTION 'awareness corrections were asked: the downgrade would lose them';
    END IF;
END
$$
"""  # noqa: S608 - constants


def downgrade() -> None:
    op.execute(f"ALTER TABLE {TABLE} NO FORCE ROW LEVEL SECURITY")
    op.execute(DOWNGRADE_REFUSED)
    op.drop_table(TABLE)
    op.execute(f"DROP FUNCTION IF EXISTS {TABLE}_immutable()")
    _subjects(SUBJECT_TYPES_0057)
