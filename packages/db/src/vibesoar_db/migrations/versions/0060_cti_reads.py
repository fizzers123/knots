"""AN-050: ``cti_reads``, the latest read of each TAXII collection, and ``cti.ingested`` as a
system kind of the outbox.

Each PROD read of a collection of a ``taxii-cti`` instance writes one ``cti.ingested``
outbox event (ADR 0030 CT9: one audit record per read, never per object; no ticket, so no
activity entry) and, in the same transaction, this table's row of its collection: the
counts the CTI sources page shows (objects read, accepted, used as context, refused per
reason code) and, for a read that failed part-way, its code (``failed``). ``read_id`` is the
event's ``event_id``, a UUIDv5 of the read, so a read writes one record at most. A row is
replaced only by a read that finished later.

``cti.ingested`` joins the system kinds (``outbox_system_kind``, migration 0040): only KNOTS'
own system writers (the worker in system scope, and the registered system login once one is
registered) may append the counts the page and the audit trail show.

Ids, counts, reason codes and times only, never an object's content, an indicator value, a
credential or a server's text. Forced row level security: system scope only (the worker
writes, the API reads in a system-scope savepoint after its permission check), as
``scheduled_reads``.

The system event kinds are frozen copies of ``vibesoar_db.outbox.SYSTEM_EVENT_TYPES`` and
``SYSTEM_EVENT_PREFIXES`` at 0060 (and at 0040, for the downgrade);
``packages/db/tests/test_outbox_append_schema.py`` keeps the latest equal to the module's.

Revision ID: 0060
Revises: 0058 (AN-043's Gold commit marks)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0060"
down_revision: str | None = "0058"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SYSTEM = "vibesoar_system_scope()"
TABLE = "cti_reads"
INSTANCE = "^[a-z][a-z0-9_-]{1,63}$"
COLLECTION = "^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$"
CODE = "^[a-z][a-z0-9_]{0,59}$"

SYSTEM_EVENT_TYPES_0040 = (
    "action_run.succeeded",
    "action_run.failed",
    "detection.alert_attached",
    "signal.canary_impersonation",
    "canary.integrity_violation",
    "canary.run_finished",
    "bronze.sealed",
    "bronze.purged",
)
SYSTEM_EVENT_TYPES = (*SYSTEM_EVENT_TYPES_0040, "cti.ingested")
SYSTEM_EVENT_PREFIXES = ("playbook.",)


def _array(values: Sequence[str]) -> str:
    return "ARRAY[" + ", ".join(f"'{v}'" for v in values) + "]::text[]"


def _system_kind(types: Sequence[str]) -> None:
    op.execute(
        f"""
        CREATE OR REPLACE FUNCTION outbox_system_kind(event_type text) RETURNS boolean
        LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
            SELECT event_type = ANY ({_array(types)})
                OR EXISTS (SELECT 1 FROM unnest({_array(SYSTEM_EVENT_PREFIXES)}) AS p(prefix)
                           WHERE starts_with(event_type, p.prefix))
        $$
        """  # noqa: S608 - constants
    )


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("instance_id", sa.String(length=64), nullable=False),
        sa.Column("collection_id", sa.String(length=128), nullable=False),
        sa.Column("read_id", sa.Uuid(), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("read", sa.Integer(), nullable=False),
        sa.Column("accepted", sa.Integer(), nullable=False),
        sa.Column("context", sa.Integer(), nullable=False),
        sa.Column(
            "refused",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("failed", sa.String(length=60), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(f"instance_id ~ '{INSTANCE}'", name=op.f(f"ck_{TABLE}_instance")),
        sa.CheckConstraint(f"collection_id ~ '{COLLECTION}'", name=op.f(f"ck_{TABLE}_collection")),
        sa.CheckConstraint(
            "read >= 0 AND accepted >= 0 AND context >= 0", name=op.f(f"ck_{TABLE}_counts")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(refused) = 'object'", name=op.f(f"ck_{TABLE}_refused_object")
        ),
        sa.CheckConstraint(
            f"failed IS NULL OR failed ~ '{CODE}'", name=op.f(f"ck_{TABLE}_failed_code")
        ),
        sa.PrimaryKeyConstraint("instance_id", "collection_id", name=op.f(f"pk_{TABLE}")),
    )
    op.execute(
        f"CREATE POLICY {TABLE}_system ON {TABLE} FOR ALL TO app_rw "
        f"USING ({SYSTEM}) WITH CHECK ({SYSTEM})"
    )
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {TABLE} FROM PUBLIC, app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {TABLE} TO app_rw")
    _system_kind(SYSTEM_EVENT_TYPES)


def downgrade() -> None:
    _system_kind(SYSTEM_EVENT_TYPES_0040)
    op.drop_table(TABLE)
