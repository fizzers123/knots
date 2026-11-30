"""NB-035: Silver records carry their commit order, for Gold reading changes (ND11a).

A Gold input that reads ``changes`` gets only the Silver records committed since its last
committed tick. Wall clock and ``observed_at`` cannot say that (a late observation, a
clock step, two writers), and a transaction id cannot either without the cluster-wide
snapshot horizon, which any long write transaction on the server holds back. So:

- ``change_seq`` (``bigint``) is ``nextval('silver_records_change_seq')``, set by the
  trigger ``silver_records_change_seq`` (``BEFORE INSERT OR UPDATE``) whatever the writer
  sends, so no writer can backdate a change; ``app_rw`` may not update the column;
- the trigger first takes ``pg_advisory_xact_lock(CHANGE_LOCK)``, held until the
  transaction ends: Silver writers take their numbers one transaction at a time, so a
  number is only handed out once every transaction holding a lower one has committed or
  rolled back. **A visible number therefore means every lower number is visible or never
  will be.** A reader's watermark is the highest number it read; the next read takes the
  numbers above it, and a transaction still in flight during a read (a Silver commit landing
  during a tick) is read next time with its higher number. A rolled-back number is a gap,
  never a miss;
- an upsert that keeps the stored record (an older or identical observation) changes
  nothing, also not this column;
- ``ix_silver_records_dataset_change`` (``dataset, change_seq``) serves the read.

The lock serialises Silver write transactions against each other (never readers, and never
other tables): a Silver writer keeps its transaction short (``RecordWriter.write``, one
statement per 1,000 records). ``records_guard`` (0027) lets the column change on an update
(it is the trigger's); every other rule of the guard stays. Existing rows are numbered in
key order. ``gold_records`` is unchanged: no input reads Gold changes.

On downgrade the sequence goes with its column.

Revision ID: 0030
Revises: 0029 (bronze_stats on notebooks)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0030"
down_revision: str | None = "0029"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SEQUENCE = "silver_records_change_seq"
CHANGE_LOCK = 0x4B534C56
"""``KSLV``: the advisory lock Silver writers take their change numbers under."""

CHANGE_SEQ = f"""
CREATE FUNCTION records_change_seq() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock({CHANGE_LOCK});
    NEW.change_seq := nextval('{SEQUENCE}');
    RETURN NEW;
END
$$
"""
CHANGE_TRIGGER = (
    "CREATE TRIGGER silver_records_change_seq BEFORE INSERT OR UPDATE ON silver_records "
    "FOR EACH ROW EXECUTE FUNCTION records_change_seq()"
)


def _guard(excluded: str) -> str:
    columns = (
        "'record' - 'record_sha256' - 'classification' - 'need_to_know' - 'version' "
        f"- 'notebook_id' - 'notebook_version' - 'observed_at' - 'written_at'{excluded}"
    )
    return f"""
CREATE OR REPLACE FUNCTION records_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF to_jsonb(NEW) - {columns}
       IS DISTINCT FROM
       to_jsonb(OLD) - {columns} THEN
        RAISE EXCEPTION 'a record keeps its dataset and key'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.version <> OLD.version + 1 THEN
        RAISE EXCEPTION 'an upsert writes the next version'
            USING ERRCODE = 'check_violation';
    END IF;
    IF classification_rank(NEW.classification) < classification_rank(OLD.classification)
       OR (OLD.need_to_know IS NOT NULL
           AND NEW.need_to_know IS DISTINCT FROM OLD.need_to_know) THEN
        RAISE EXCEPTION 'a record''s classification is never lowered'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.written_at < OLD.written_at THEN
        RAISE EXCEPTION 'a record is rewritten later, never earlier'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""


def upgrade() -> None:
    op.execute(f"CREATE SEQUENCE {SEQUENCE} AS bigint")
    op.add_column("silver_records", sa.Column("change_seq", sa.BigInteger(), nullable=True))
    op.execute("ALTER TABLE silver_records DISABLE TRIGGER silver_records_guard")
    op.execute(
        "UPDATE silver_records SET change_seq = o.n FROM (SELECT id, row_number() OVER "
        "(ORDER BY dataset, record_key) AS n FROM silver_records) o "
        "WHERE o.id = silver_records.id"
    )
    op.execute("ALTER TABLE silver_records ENABLE TRIGGER silver_records_guard")
    op.execute(
        f"SELECT setval('{SEQUENCE}', coalesce((SELECT max(change_seq) FROM silver_records), 0) "  # noqa: S608 - a constant
        "+ 1, false)"
    )
    op.alter_column(
        "silver_records",
        "change_seq",
        nullable=False,
        server_default=sa.text(f"nextval('{SEQUENCE}')"),
    )
    op.create_index("ix_silver_records_dataset_change", "silver_records", ["dataset", "change_seq"])
    op.execute(f"ALTER SEQUENCE {SEQUENCE} OWNED BY silver_records.change_seq")
    op.execute(f"GRANT USAGE ON SEQUENCE {SEQUENCE} TO app_rw")
    op.execute(_guard(" - 'change_seq'"))
    op.execute(CHANGE_SEQ)
    op.execute(CHANGE_TRIGGER)


def downgrade() -> None:
    op.execute("DROP TRIGGER silver_records_change_seq ON silver_records")
    op.execute("DROP FUNCTION records_change_seq()")
    op.execute(_guard(""))
    op.drop_index("ix_silver_records_dataset_change", table_name="silver_records")
    op.drop_column("silver_records", "change_seq")
