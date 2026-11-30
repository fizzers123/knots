"""NB-037: ``canary_records``, the Silver and Gold records of canary runs.

The canary of a Silver record notebook or a Gold notebook (``vibesoar_worker.canary``) runs
the PROD version on the canary's registered items and keeps what it emits **here**, never in
``silver_records`` or ``gold_records``: no consumer, no ``DatasetReader``, no equivalence run
and no freshness view reads this table, so a canary record can never reach a consumer. One
row per run, layer, dataset and record key, with the notebook version that emitted it:

- ``canary_run_id``: the run (``canary_runs``) that registered the items (LR-1). No
  foreign key: a run's records go with the purge, and truncating ``canary_runs`` (the
  test worlds) stays possible;
- ``layer`` (``silver`` or ``gold``), ``source_id`` (Silver) or ``capability`` (Gold);
- ``dataset``, ``record_key``, ``record`` (bounded), ``record_sha256``, ``classification``;
- ``notebook_id``, ``notebook_version``: the step passes only for the PROD version.

Insert-only for ``app_rw`` (no update, no delete); forced row level security, system scope
only. ``canary_records_purge()`` (``SECURITY DEFINER``, fixed ``search_path``, ``EXECUTE`` for
``app_rw``) deletes the rows written more than 2 days ago, as canary Bronze rows are kept;
it takes no argument, so it can never delete a younger row.

``canary_runs.steps`` holds up to 12 steps (was 10): the path gains ``silver_recorded`` and
``gold_recorded`` (``CanaryStepName``).

The purge runs as the owner (``SECURITY DEFINER``): only rows past the retention.

The downgrade sets the step limit back to 10: a run with the two new steps no longer fits,
so downgrade before any such run exists.

Revision ID: 0034
Revises: 0033 (NB-041's scheduled reads)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0034"
down_revision: str | None = "0033"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SYSTEM = "vibesoar_system_scope()"
CLASSIFICATIONS = ("internal", "confidential", "cid")
CAPABILITIES = (
    "detection",
    "orchestration",
    "firewall_policy",
    "identity",
    "ueba",
    "sandbox",
    "ticketing",
)
DATASET = "^[a-z][a-z0-9_]{1,63}$"
SOURCE = "^[a-z][a-z0-9-]{1,63}$"
SHA256 = "^[0-9a-f]{64}$"
STEM = "[a-z][a-z0-9]*(-[a-z0-9]+)*"
NOTEBOOK_ID = f"^({'|'.join(CAPABILITIES)})/{STEM}$"
MAX_RECORD_BYTES = 64 * 1024
RETENTION = "2 days"

PURGE = """
CREATE FUNCTION canary_records_purge() RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_deleted bigint;
BEGIN
    DELETE FROM canary_records WHERE written_at < now() - interval '2 days';
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END;
$$
"""


def _enum(name: str, values: Sequence[str]) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=40)


STEPS_CHECK = "ck_canary_runs_steps_array"


def _steps(most: int) -> None:
    op.drop_constraint(op.f(STEPS_CHECK), "canary_runs", type_="check")
    op.create_check_constraint(
        op.f(STEPS_CHECK),
        "canary_runs",
        f"jsonb_typeof(steps) = 'array' AND jsonb_array_length(steps) BETWEEN 1 AND {most}",
    )


def upgrade() -> None:
    _steps(12)
    op.create_table(
        "canary_records",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("canary_run_id", sa.Uuid(), nullable=False),
        sa.Column("layer", sa.String(length=6), nullable=False),
        sa.Column("source_id", sa.String(length=64), nullable=True),
        sa.Column("capability", _enum("capability", CAPABILITIES), nullable=True),
        sa.Column("dataset", sa.String(length=64), nullable=False),
        sa.Column("record_key", sa.String(length=500), nullable=False),
        sa.Column("record", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("record_sha256", sa.String(length=64), nullable=False),
        sa.Column("classification", _enum("classification", CLASSIFICATIONS), nullable=False),
        sa.Column("notebook_id", sa.String(length=130), nullable=False),
        sa.Column("notebook_version", sa.Integer(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "written_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(layer = 'silver' AND source_id IS NOT NULL AND capability IS NULL) OR "
            "(layer = 'gold' AND source_id IS NULL AND capability IS NOT NULL "
            "AND capability <> 'orchestration')",
            name=op.f("ck_canary_records_layer_owner"),
        ),
        sa.CheckConstraint(
            f"source_id IS NULL OR source_id ~ '{SOURCE}'",
            name=op.f("ck_canary_records_source_format"),
        ),
        sa.CheckConstraint(f"dataset ~ '{DATASET}'", name=op.f("ck_canary_records_dataset_format")),
        sa.CheckConstraint(
            "char_length(record_key) BETWEEN 1 AND 500",
            name=op.f("ck_canary_records_record_key_length"),
        ),
        sa.CheckConstraint(
            f"jsonb_typeof(record) = 'object' AND octet_length(record::text) <= {MAX_RECORD_BYTES}",
            name=op.f("ck_canary_records_record_bounded"),
        ),
        sa.CheckConstraint(
            f"record_sha256 ~ '{SHA256}'", name=op.f("ck_canary_records_record_sha256_hex")
        ),
        sa.CheckConstraint(
            "notebook_version >= 1", name=op.f("ck_canary_records_notebook_version_positive")
        ),
        sa.CheckConstraint(
            f"notebook_id ~ '{NOTEBOOK_ID}'", name=op.f("ck_canary_records_notebook_id_format")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_canary_records")),
        sa.UniqueConstraint(
            "canary_run_id",
            "layer",
            "dataset",
            "record_key",
            name=op.f("uq_canary_records_canary_run_id_layer_dataset_record_key"),
        ),
    )
    op.create_index("ix_canary_records_written", "canary_records", ["written_at"])
    op.execute(
        f"CREATE POLICY canary_records_system ON canary_records FOR ALL TO app_rw "
        f"USING ({SYSTEM}) WITH CHECK ({SYSTEM})"
    )
    op.execute(
        "CREATE POLICY canary_records_purge_read ON canary_records FOR SELECT TO CURRENT_USER "
        f"USING (written_at < now() - interval '{RETENTION}')"
    )
    op.execute(
        "CREATE POLICY canary_records_purge ON canary_records FOR DELETE TO CURRENT_USER "
        f"USING (written_at < now() - interval '{RETENTION}')"
    )
    op.execute("ALTER TABLE canary_records ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE canary_records FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON canary_records FROM PUBLIC, app_rw, readonly")
    op.execute("GRANT SELECT, INSERT ON canary_records TO app_rw")
    op.execute(PURGE)
    op.execute("REVOKE ALL ON FUNCTION canary_records_purge() FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION canary_records_purge() TO app_rw")


def downgrade() -> None:
    op.execute("DROP FUNCTION canary_records_purge()")
    op.drop_index("ix_canary_records_written", table_name="canary_records")
    op.drop_table("canary_records")
    _steps(10)
