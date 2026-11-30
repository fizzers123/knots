"""NB-024: ``bronze_stats`` on notebooks (ND3, ND8): items awaiting their outcome.

Found on the slot 4 proof: ``GET /layers`` answered 500, because ``bronze_stats`` counted
items without an outcome while ``BronzeStatsDay`` requires the outcomes to add up to the
items. Now, per source and UTC day:

- ``items`` are the intake rows the broker sealed and the legacy rows; a requests
  notebook's sealed answers (step ``request``) and a candidate's copies (``shadow``) count
  nowhere (they are no intake items);
- a transport reject (an intake row sealed with its reason, metadata only) is ``rejected``;
- an intake row without an outcome yet counts in the new column ``awaiting_outcome``, so
  ``emitted + ignored + rejected + duplicate + awaiting_outcome = items``.

The function's result gains a column, so it is dropped and created again with 0021's
grants (``app_rw`` only, never ``PUBLIC``). The downgrade restores 0027's definition.

Revision ID: 0029
Revises: 0028 (context section refs)
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0029"
down_revision: str | None = "0028"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OWNER_SETTING = "vibesoar.bronze_owner"
SIGNATURE = "bronze_stats(timestamptz, timestamptz)"

BRONZE_STATS = f"""
CREATE FUNCTION bronze_stats(p_from timestamptz, p_to timestamptz)
RETURNS TABLE (
    source_id text, day date, items bigint, emitted bigint, ignored bigint, rejected bigint,
    duplicate bigint, bytes bigint, dropped_budget bigint, awaiting_outcome bigint
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
#variable_conflict use_column
BEGIN
    IF p_from IS NULL OR p_to IS NULL OR p_to <= p_from OR p_to - p_from > interval '92 days' THEN
        RAISE EXCEPTION 'range must be positive and at most 92 days'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM set_config('{OWNER_SETTING}', 'on', true);
    -- The outcome of an item: its own (legacy), the intake's (bronze_outcomes), rejected for
    -- a transport reject, NULL while it awaits one. Request and shadow rows are no items.
    RETURN QUERY
    WITH counted AS (
        SELECT b.source_id, b.received_at, b.payload_bytes, b.payload_dropped,
               CASE WHEN b.step = 'intake' AND b.reason IS NOT NULL THEN 'rejected'
                    ELSE coalesce(b.outcome, o.outcome)::text END AS outcome
        FROM bronze_events b
        LEFT JOIN bronze_outcomes o ON o.received_at = b.received_at AND o.item_id = b.id
        WHERE b.received_at >= p_from AND b.received_at < p_to AND NOT b.testing
          AND b.step NOT IN ('request', 'shadow')
    )
    SELECT c.source_id::text, (c.received_at AT TIME ZONE 'UTC')::date,
           count(*)::bigint,
           count(*) FILTER (WHERE c.outcome = 'emitted')::bigint,
           count(*) FILTER (WHERE c.outcome = 'ignored')::bigint,
           count(*) FILTER (WHERE c.outcome = 'rejected')::bigint,
           count(*) FILTER (WHERE c.outcome = 'duplicate')::bigint,
           coalesce(sum(c.payload_bytes), 0)::bigint,
           count(*) FILTER (WHERE c.payload_dropped IS NOT NULL)::bigint,
           count(*) FILTER (WHERE c.outcome IS NULL)::bigint
    FROM counted c
    GROUP BY 1, 2
    ORDER BY 1, 2;
    PERFORM set_config('{OWNER_SETTING}', '', true);
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input


def _grants() -> None:
    op.execute(f"REVOKE ALL ON FUNCTION {SIGNATURE} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO app_rw")


def upgrade() -> None:
    op.execute(f"DROP FUNCTION {SIGNATURE}")
    op.execute(BRONZE_STATS)
    _grants()


def _stats_0027() -> str:
    from importlib.util import module_from_spec, spec_from_file_location
    from pathlib import Path

    path = Path(__file__).with_name("0027_notebooks.py")
    spec = spec_from_file_location("vibesoar_db_migration_0027", path)
    if spec is None or spec.loader is None:
        msg = f"cannot load {path.name}"
        raise RuntimeError(msg)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    previous = module.BRONZE_STATS
    if not isinstance(previous, str):
        msg = f"{path.name}: BRONZE_STATS is not SQL"
        raise TypeError(msg)
    return previous


def downgrade() -> None:
    op.execute(f"DROP FUNCTION {SIGNATURE}")
    op.execute(_stats_0027())
    _grants()
