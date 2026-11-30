"""Enable row level security on classified tables, with explicit need-to-know grants.

Requested by VS-011. The API sets ``vibesoar.max_classification`` and
``vibesoar.ticket_grants`` (comma-separated ticket ids) per transaction. ENABLE, not
FORCE: the table owner (migrations, seeding) is not filtered. The API must therefore
connect as a non-owner login role that is a member of ``app_rw``.

Revision ID: 0004
Revises: 0003
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

GRANTED = (
    "ANY (string_to_array(coalesce(current_setting('vibesoar.ticket_grants', true), ''), ','))"
)


def upgrade() -> None:
    op.execute(f"CREATE POLICY tickets_by_grant ON tickets USING (id = {GRANTED})")
    op.execute(
        f"CREATE POLICY activity_entries_by_grant ON activity_entries USING (ticket_id = {GRANTED})"
    )
    op.execute("ALTER TABLE tickets ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE activity_entries ENABLE ROW LEVEL SECURITY")


def downgrade() -> None:
    op.execute("ALTER TABLE activity_entries DISABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tickets DISABLE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS activity_entries_by_grant ON activity_entries")
    op.execute("DROP POLICY IF EXISTS tickets_by_grant ON tickets")
