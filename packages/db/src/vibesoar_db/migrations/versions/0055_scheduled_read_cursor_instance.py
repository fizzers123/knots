"""AN-038: the cursor of a scheduled read belongs to the instance it was read from.

``scheduled_reads.cursor_at`` (migration 0033) is where a source's next ``events`` read
continues. A source's instance can change (``config/connectors``: ``taxii-cti`` from the
mock world's ``cti-mock`` to a bank's own TAXII server): the old server's cursor would then
ask the new one for ``added_after`` its last time, and every object the new server added
before it would never be read. So the cursor names the instance it belongs to:

- ``cursor_instance_id``: the ``instanceId`` attribute of the source's instance in force
  when the cursor moved, or ``-`` for an instance that names none (every source but
  ``taxii-cti`` today). The runtime counts the cursor only while it equals the instance in
  force; otherwise the next read is a first read (``LOOKBACK_DAYS`` back) and moves the
  cursor to the new instance (``vibesoar_worker.capability_data.runtime``).

Existing rows: ``taxii-cti``'s cursor was read from ``cti-mock`` (demo version 2 of
``connectors``, the only ``taxii-cti`` instance so far); every other source gets ``-``, so
nothing else changes. No key change: one row per source, as before. The column keeps
``-`` as its default, so a writer that names no instance writes what it wrote before. The
downgrade drops the column.

Revision ID: 0055
Revises: 0054 (AN-013's breach records; 0052 on the branch until AN-013 merged).
"""

from collections.abc import Sequence
from typing import Final

import sqlalchemy as sa
from alembic import op

revision: str = "0055"
down_revision: str | None = "0054"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE: Final = "scheduled_reads"
COLUMN: Final = "cursor_instance_id"
NO_INSTANCE: Final = "-"
CHECK: Final = "ck_scheduled_reads_cursor_instance"
INSTANCE: Final = "^[a-z][a-z0-9_-]{1,63}$"
"""``vibesoar_contracts.ids.SLUG_PATTERN``: an ``instanceId`` as Silver rows carry it."""


def upgrade() -> None:
    op.add_column(
        TABLE,
        sa.Column(
            COLUMN, sa.String(64), nullable=False, server_default=sa.text(f"'{NO_INSTANCE}'")
        ),
    )
    op.execute(
        "UPDATE scheduled_reads SET cursor_instance_id = 'cti-mock' WHERE source_id = 'taxii-cti'"
    )
    op.create_check_constraint(
        op.f(CHECK), TABLE, f"{COLUMN} = '{NO_INSTANCE}' OR {COLUMN} ~ '{INSTANCE}'"
    )


def downgrade() -> None:
    op.drop_constraint(op.f(CHECK), TABLE, type_="check")
    op.drop_column(TABLE, COLUMN)
