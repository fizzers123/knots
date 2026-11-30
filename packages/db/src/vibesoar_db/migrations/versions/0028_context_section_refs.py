"""NB-024: the sealed items a context section was answered from (ND8, the lineage).

``context_sections.bronze_refs``
    The ids (``uuid[]``, at most 64, no ``NULL``) of the Bronze items that a requests
    notebook cited in the answers the section was built from. The list is empty for a
    section read without a notebook. Enrichment writes it with the section and replaces
    it on every save, like ``connector_version``. A GIN index serves the lookup by id.

``bronze_ref_states(ids)``
    ``SECURITY DEFINER``, like ``bronze_lineage`` (0021, 0027). For at most 64 ids it
    answers each id that a context section cites, with its state, and nothing else:
    - ``retained``: kept as evidence (``bronze_evidence``);
    - ``sealed``: a ``request`` row in ``bronze_events`` whose hour has a seal;
    - ``recorded``: such a row in an hour that is not sealed yet.
    An id that no section cites, or that is not stored (any more), is not answered. The
    API passes only ids of sections it read for a work item the caller reads, so the
    function never widens what a person sees.

Revision ID: 0028
Revises: 0027 (notebooks)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0028"
down_revision: str | None = "0027"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OWNER_SETTING = "vibesoar.bronze_owner"
MAX_REFS = 64
"""``vibesoar_contracts.context.MAX_BRONZE_REFS`` at this revision."""
SIGNATURE = "bronze_ref_states(uuid[])"

BRONZE_REF_STATES = f"""
CREATE FUNCTION bronze_ref_states(p_ids uuid[])
RETURNS TABLE (id uuid, state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
#variable_conflict use_column
BEGIN
    IF p_ids IS NULL OR cardinality(p_ids) > {MAX_REFS} THEN
        RAISE EXCEPTION 'at most {MAX_REFS} ids' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM set_config('{OWNER_SETTING}', 'on', true);
    RETURN QUERY
    WITH wanted AS (
        SELECT DISTINCT u AS id FROM unnest(p_ids) AS u
        WHERE u IS NOT NULL
          AND EXISTS (SELECT 1 FROM context_sections c WHERE c.bronze_refs @> ARRAY[u])
    )
    SELECT w.id,
           CASE WHEN k.id IS NOT NULL THEN 'retained'
                WHEN r.sealed THEN 'sealed'
                ELSE 'recorded' END
    FROM wanted w
    LEFT JOIN LATERAL (
        SELECT e.id FROM bronze_evidence e WHERE e.id = w.id LIMIT 1
    ) k ON true
    LEFT JOIN LATERAL (
        SELECT EXISTS (
                   SELECT 1 FROM bronze_seals z
                   WHERE z.source_id = b.source_id
                     AND z.hour = date_trunc('hour', b.received_at, 'UTC')
               ) AS sealed
        FROM bronze_events b
        WHERE b.id = w.id AND b.step = 'request'
        ORDER BY b.received_at
        LIMIT 1
    ) r ON true
    WHERE k.id IS NOT NULL OR r.sealed IS NOT NULL
    ORDER BY w.id;
    PERFORM set_config('{OWNER_SETTING}', '', true);
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input


def upgrade() -> None:
    op.add_column(
        "context_sections",
        sa.Column(
            "bronze_refs",
            postgresql.ARRAY(sa.Uuid()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
    )
    op.create_check_constraint(
        op.f("ck_context_sections_bronze_refs_ids"),
        "context_sections",
        f"cardinality(bronze_refs) <= {MAX_REFS} AND array_position(bronze_refs, NULL) IS NULL",
    )
    op.create_index(
        "ix_context_sections_bronze_refs",
        "context_sections",
        ["bronze_refs"],
        postgresql_using="gin",
    )
    op.execute(BRONZE_REF_STATES)
    op.execute(f"REVOKE ALL ON FUNCTION {SIGNATURE} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO app_rw")


def downgrade() -> None:
    op.execute(f"DROP FUNCTION IF EXISTS {SIGNATURE}")
    op.drop_index("ix_context_sections_bronze_refs", table_name="context_sections")
    op.drop_constraint(
        op.f("ck_context_sections_bronze_refs_ids"), "context_sections", type_="check"
    )
    op.drop_column("context_sections", "bronze_refs")
