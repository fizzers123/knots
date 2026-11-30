"""Signals: ``signal_stats()`` as VOLATILE, and a durable cursor per source (KN-013 review).

``signal_stats()`` calls ``set_config`` around its query, so it is not ``STABLE``: the
planner may not fold, cache or reorder calls of it (review L5). Same body and grants;
``CREATE OR REPLACE`` keeps the ``EXECUTE`` grant to ``app_rw``.

``signal_source_cursors``: where the signal intake continues reading each source (the
publication time of the last item read, and the ids already processed at exactly that
time). Kept in the database, so a restart, a second worker or an outage longer than the
look-back never skips items (review H1). Ids and times only, no business data, no RLS.

Revision ID: 0012
Revises: 0011
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SIGNAL_STATS_VOLATILE = """
CREATE OR REPLACE FUNCTION signal_stats(
    p_from timestamptz, p_to timestamptz, p_bucket text, p_source text DEFAULT NULL
) RETURNS TABLE (
    source_id text, bucket_start timestamptz, received bigint, new bigint, correlated bigint,
    suppressed bigint, false_positive bigint, rejected bigint, duplicates bigint,
    lag_median_seconds double precision, last_received_at timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
#variable_conflict use_column
BEGIN
    IF p_bucket NOT IN ('hour', 'day') THEN
        RAISE EXCEPTION 'bucket must be hour or day' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_from IS NULL OR p_to IS NULL OR p_to <= p_from OR p_to - p_from > interval '32 days' THEN
        RAISE EXCEPTION 'range must be positive and at most 32 days'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    -- Opens the owner's SELECT policy on signals for this query only. RETURN QUERY runs
    -- the query here; the setting is cleared before control returns to the caller, and
    -- an error rolls it back with the (sub)transaction.
    PERFORM set_config('vibesoar.signal_stats', 'on', true);
    RETURN QUERY
    WITH s AS (
        SELECT g.source_id::text AS source_id,
               date_trunc(p_bucket, g.received_at, 'UTC') AS bucket_start,
               count(*) AS received,
               count(*) FILTER (WHERE g.disposition = 'new') AS new,
               count(*) FILTER (WHERE g.disposition = 'correlated') AS correlated,
               count(*) FILTER (WHERE g.disposition = 'suppressed') AS suppressed,
               count(*) FILTER (WHERE g.disposition = 'false_positive') AS false_positive,
               percentile_cont(0.5) WITHIN GROUP (
                   ORDER BY extract(epoch FROM g.received_at - g.observed_at)
               ) AS lag_median_seconds,
               max(g.received_at) AS last_received_at
        FROM signals g
        WHERE g.received_at >= p_from AND g.received_at < p_to
          AND (p_source IS NULL OR g.source_id = p_source)
        GROUP BY 1, 2
    ), c AS (
        SELECT k.source_id::text AS source_id,
               date_trunc(p_bucket, k.bucket_start, 'UTC') AS bucket_start,
               sum(k.rejected)::bigint AS rejected, sum(k.duplicates)::bigint AS duplicates
        FROM signal_intake_counters k
        WHERE k.bucket_start >= p_from AND k.bucket_start < p_to
          AND (p_source IS NULL OR k.source_id = p_source)
        GROUP BY 1, 2
    )
    SELECT coalesce(s.source_id, c.source_id), coalesce(s.bucket_start, c.bucket_start),
           coalesce(s.received, 0), coalesce(s.new, 0), coalesce(s.correlated, 0),
           coalesce(s.suppressed, 0), coalesce(s.false_positive, 0),
           coalesce(c.rejected, 0), coalesce(c.duplicates, 0),
           s.lag_median_seconds, s.last_received_at
    FROM s FULL JOIN c ON c.source_id = s.source_id AND c.bucket_start = s.bucket_start
    ORDER BY 1, 2;
    PERFORM set_config('vibesoar.signal_stats', '', true);
END
$$
"""

SIGNAL_STATS_STABLE = SIGNAL_STATS_VOLATILE.replace(
    "LANGUAGE plpgsql VOLATILE SECURITY DEFINER", "LANGUAGE plpgsql STABLE SECURITY DEFINER"
)


def upgrade() -> None:
    op.execute(SIGNAL_STATS_VOLATILE)
    op.create_table(
        "signal_source_cursors",
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("cursor_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "boundary_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "jsonb_typeof(boundary_ids) = 'array' AND jsonb_array_length(boundary_ids) <= 5000",
            name=op.f("ck_signal_source_cursors_boundary_ids_array"),
        ),
        sa.PrimaryKeyConstraint("source_id", name=op.f("pk_signal_source_cursors")),
    )


def downgrade() -> None:
    op.drop_table("signal_source_cursors")
    op.execute(SIGNAL_STATS_STABLE)
