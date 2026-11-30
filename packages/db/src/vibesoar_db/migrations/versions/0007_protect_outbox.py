"""The API may add outbox events but not delete them or mark them audited.

VS-012 security review M3: with UPDATE/DELETE on outbox a compromised API could drop
events or set audit_processed_at before the audit writer ran. app_rw keeps INSERT,
SELECT and UPDATE of activity_processed_at (the activity consumer).

Revision ID: 0007
Revises: 0006
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON outbox FROM app_rw")
    op.execute("GRANT UPDATE (activity_processed_at) ON outbox TO app_rw")


def downgrade() -> None:
    op.execute("REVOKE UPDATE (activity_processed_at) ON outbox FROM app_rw")
    op.execute("GRANT UPDATE, DELETE ON outbox TO app_rw")
