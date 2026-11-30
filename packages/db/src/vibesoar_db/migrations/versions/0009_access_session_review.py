"""Persist the after-the-fact review of auto-approved access sessions (VS-026 review M5).

Revision ID: 0009
Revises: 0008
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "access_sessions",
        sa.Column("review_required", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.add_column("access_sessions", sa.Column("reviewed_by", sa.String(length=64), nullable=True))
    op.add_column(
        "access_sessions", sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "access_sessions",
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )
    op.create_foreign_key(
        op.f("fk_access_sessions_reviewed_by_users"),
        "access_sessions",
        "users",
        ["reviewed_by"],
        ["id"],
    )
    op.create_check_constraint(
        op.f("ck_access_sessions_review_four_eyes"),
        "access_sessions",
        "reviewed_by IS NULL OR reviewed_by <> requested_by",
    )
    op.create_index(
        "ix_access_sessions_review_pending",
        "access_sessions",
        ["ticket_id"],
        postgresql_where=sa.text("review_required AND reviewed_by IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_access_sessions_review_pending", table_name="access_sessions")
    op.drop_constraint(
        op.f("ck_access_sessions_review_four_eyes"), "access_sessions", type_="check"
    )
    op.drop_constraint(
        op.f("fk_access_sessions_reviewed_by_users"), "access_sessions", type_="foreignkey"
    )
    for column in ("created_at", "reviewed_at", "reviewed_by", "review_required"):
        op.drop_column("access_sessions", column)
