"""Keep earlier versions of edited comments (VS-014 review H1).

``activity_entry_versions`` is append-only (same trigger as audit_log) and under the same
row level security as ``activity_entries``. ``activity_entries.version`` replaces counting
outbox rows (review L10).

Revision ID: 0006
Revises: 0005
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CLASSIFICATIONS = "'internal', 'confidential', 'cid'"
GRANTED = (
    "ANY (string_to_array(coalesce(current_setting('vibesoar.ticket_grants', true), ''), ','))"
)


def upgrade() -> None:
    op.add_column(
        "activity_entries",
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
    )
    op.create_table(
        "activity_entry_versions",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("entry_id", sa.Uuid(), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("text_md", sa.Text(), nullable=False),
        sa.Column(
            "classification",
            sa.Enum(
                "internal",
                "confidential",
                "cid",
                name="classification",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("contains_cid", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("edited_by", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["entry_id"],
            ["activity_entries.id"],
            name=op.f("fk_activity_entry_versions_entry_id_activity_entries"),
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f("fk_activity_entry_versions_ticket_id_tickets")
        ),
        sa.ForeignKeyConstraint(
            ["edited_by"], ["users.id"], name=op.f("fk_activity_entry_versions_edited_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_activity_entry_versions")),
        sa.UniqueConstraint(
            "entry_id", "version", name=op.f("uq_activity_entry_versions_entry_id_version")
        ),
    )
    op.create_index(
        op.f("ix_activity_entry_versions_ticket_id"), "activity_entry_versions", ["ticket_id"]
    )
    op.execute(
        "CREATE TRIGGER activity_entry_versions_append_only BEFORE UPDATE OR DELETE "
        "ON activity_entry_versions FOR EACH ROW EXECUTE FUNCTION audit_log_reject_change()"
    )
    op.execute(
        "CREATE TRIGGER activity_entry_versions_no_truncate BEFORE TRUNCATE "
        "ON activity_entry_versions FOR EACH STATEMENT EXECUTE FUNCTION audit_log_reject_change()"
    )
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON activity_entry_versions FROM app_rw")
    op.execute(
        "CREATE POLICY activity_entry_versions_by_classification ON activity_entry_versions "
        "USING (classification_rank(classification) <= classification_rank("
        "coalesce(current_setting('vibesoar.max_classification', true), 'internal')))"
    )
    op.execute(
        "CREATE POLICY activity_entry_versions_by_grant ON activity_entry_versions "
        f"USING (ticket_id = {GRANTED})"
    )
    op.execute("ALTER TABLE activity_entry_versions ENABLE ROW LEVEL SECURITY")


def downgrade() -> None:
    op.drop_table("activity_entry_versions")
    op.drop_column("activity_entries", "version")
