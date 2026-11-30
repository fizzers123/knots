"""Record who filed a ticket, so the creator can never approve it (VS-011 review H1).

Revision ID: 0008
Revises: 0007
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("tickets", sa.Column("created_by", sa.String(length=64), nullable=True))
    op.create_foreign_key(
        op.f("fk_tickets_created_by_users"), "tickets", "users", ["created_by"], ["id"]
    )


def downgrade() -> None:
    op.drop_constraint(op.f("fk_tickets_created_by_users"), "tickets", type_="foreignkey")
    op.drop_column("tickets", "created_by")
