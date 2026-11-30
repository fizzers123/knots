"""NB-036: ``silver_outcomes``, what a Silver notebook rejected (the Silver runtime, ND10).

A Silver notebook of a source (``capabilities/<capability>/silver-<source>.ipynb``) reads
the items the broker sealed and writes records to ``silver_records``; an item it rejects is
reported with a reason code and the names of the fields, never a value. One row per item,
notebook version and reason:

- **insert-only** for everyone (``bronze_reject_change``), as ``bronze_outcomes``;
- it names a broker row of ``bronze_events`` (step ``intake`` or ``request``, never a
  candidate's ``shadow`` copy) with the same ``(received_at, id)`` (statement trigger);
- ``decided_at`` is the writing transaction's ``now()``;
- forced row level security: system scope only (the runtime writes in system scope).

``bronze_outcomes`` stays the intake's (one outcome per item): a Silver notebook rejects an
item for one dataset while another reader keeps it, so its rejections are their own rows.

Revision ID: 0031
Revises: 0030 (NB-035's Silver change order)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0031"
down_revision: str | None = "0030"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SYSTEM = "vibesoar_system_scope()"
REASON = "^[a-z][a-z0-9_]{0,39}$"
FLOW_ID = "^[a-z][a-z0-9_-]{1,63}$"

CHECK = """
CREATE FUNCTION silver_outcomes_check() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM fresh n
        WHERE NOT EXISTS (
            SELECT 1 FROM bronze_events b
            WHERE b.received_at = n.received_at AND b.id = n.item_id
              AND b.step IN ('intake', 'request')
        )
    ) THEN
        RAISE EXCEPTION 'a Silver outcome names a sealed item'
            USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM fresh n WHERE n.decided_at IS DISTINCT FROM now()) THEN
        RAISE EXCEPTION 'a Silver outcome is dated when it is written'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END
$$
"""


def upgrade() -> None:
    op.create_table(
        "silver_outcomes",
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("item_id", sa.Uuid(), nullable=False),
        sa.Column("flow_id", sa.String(length=64), nullable=False),
        sa.Column("flow_version", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(length=40), nullable=False),
        sa.Column(
            "fields",
            postgresql.ARRAY(sa.String(length=100)),
            server_default=sa.text("'{}'::varchar[]"),
            nullable=False,
        ),
        sa.Column(
            "decided_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(f"reason ~ '{REASON}'", name=op.f("ck_silver_outcomes_reason_format")),
        sa.CheckConstraint(f"flow_id ~ '{FLOW_ID}'", name=op.f("ck_silver_outcomes_flow_format")),
        sa.CheckConstraint("flow_version >= 1", name=op.f("ck_silver_outcomes_flow_version")),
        sa.CheckConstraint(
            "cardinality(fields) <= 50", name=op.f("ck_silver_outcomes_at_most_50_fields")
        ),
        sa.CheckConstraint(
            "decided_at >= received_at", name=op.f("ck_silver_outcomes_decided_after_received")
        ),
        sa.PrimaryKeyConstraint(
            "received_at",
            "item_id",
            "flow_id",
            "flow_version",
            "reason",
            name=op.f("pk_silver_outcomes"),
        ),
    )
    op.create_index("ix_silver_outcomes_item_id", "silver_outcomes", ["item_id"])
    op.execute(CHECK)
    op.execute(
        "CREATE TRIGGER silver_outcomes_check AFTER INSERT ON silver_outcomes "
        "REFERENCING NEW TABLE AS fresh FOR EACH STATEMENT EXECUTE FUNCTION silver_outcomes_check()"
    )
    op.execute(
        "CREATE TRIGGER silver_outcomes_append_only BEFORE UPDATE OR DELETE ON silver_outcomes "
        "FOR EACH ROW EXECUTE FUNCTION bronze_reject_change()"
    )
    op.execute(
        "CREATE TRIGGER silver_outcomes_no_truncate BEFORE TRUNCATE ON silver_outcomes "
        "FOR EACH STATEMENT EXECUTE FUNCTION bronze_reject_change()"
    )
    op.execute(
        f"CREATE POLICY silver_outcomes_system ON silver_outcomes FOR ALL TO app_rw "
        f"USING ({SYSTEM}) WITH CHECK ({SYSTEM})"
    )
    op.execute("ALTER TABLE silver_outcomes ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE silver_outcomes FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON silver_outcomes FROM PUBLIC, app_rw, readonly")
    op.execute("GRANT SELECT, INSERT ON silver_outcomes TO app_rw")


def downgrade() -> None:
    op.drop_table("silver_outcomes")
    op.execute("DROP FUNCTION silver_outcomes_check()")
