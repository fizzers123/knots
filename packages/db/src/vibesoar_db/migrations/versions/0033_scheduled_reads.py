"""NB-041: ``scheduled_reads``, the latest scheduled read of each source (NB-034's Silver
schedules, extended in NB-041).

The process that holds a source's intake kernel reads the source on the schedule of its
Silver notebook (``metadata.knots.schedule``) while a capability that reads that Silver is
switched to ``gold``. One row per source holds the latest attempt and the latest success:

- ``cursor_at``: where the next ``events`` read continues (the start of the last
  successful one; the reader subtracts its overlap), so a restart or a lease that moves
  reads on instead of starting over;
- ``status``, ``code``, ``started_at``: the latest attempt, so a Gold consumer in another
  process marks the source degraded when its latest read failed (UEBA's factors, the
  access section), as today's consumers do when their own read fails;
- ``succeeded_at``: the start of the latest successful read, for the staleness bound.

Ids, times, counts and codes only, never a record value. Forced row level security:
system scope only (the kernel host writes, the Gold consumers read, both in system scope).

Revision ID: 0033
Revises: 0031 (NB-036's Silver outcomes)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0033"
down_revision: str | None = "0031"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SYSTEM = "vibesoar_system_scope()"
SOURCE = "^[a-z][a-z0-9-]{1,63}$"
CODE = "^[a-z][a-z0-9_]{0,59}$"


def upgrade() -> None:
    op.create_table(
        "scheduled_reads",
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("every_seconds", sa.Integer(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("code", sa.String(length=60), nullable=True),
        sa.Column("succeeded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cursor_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(f"source_id ~ '{SOURCE}'", name=op.f("ck_scheduled_reads_source")),
        sa.CheckConstraint(
            "every_seconds BETWEEN 5 AND 86400", name=op.f("ck_scheduled_reads_interval")
        ),
        sa.CheckConstraint(
            "status IN ('succeeded', 'failed')", name=op.f("ck_scheduled_reads_status")
        ),
        sa.CheckConstraint(
            f"(status = 'failed') = (code IS NOT NULL) AND (code IS NULL OR code ~ '{CODE}')",
            name=op.f("ck_scheduled_reads_failed_has_code"),
        ),
        sa.CheckConstraint(
            "succeeded_at IS NULL OR succeeded_at <= started_at",
            name=op.f("ck_scheduled_reads_success_not_after_attempt"),
        ),
        sa.PrimaryKeyConstraint("source_id", name=op.f("pk_scheduled_reads")),
    )
    op.execute(
        f"CREATE POLICY scheduled_reads_system ON scheduled_reads FOR ALL TO app_rw "
        f"USING ({SYSTEM}) WITH CHECK ({SYSTEM})"
    )
    op.execute("ALTER TABLE scheduled_reads ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE scheduled_reads FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON scheduled_reads FROM PUBLIC, app_rw, readonly")
    op.execute("GRANT SELECT, INSERT, UPDATE ON scheduled_reads TO app_rw")


def downgrade() -> None:
    op.drop_table("scheduled_reads")
