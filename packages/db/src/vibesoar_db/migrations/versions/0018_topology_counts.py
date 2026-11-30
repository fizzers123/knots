"""GP-011: ``topology_counts()``, the counts of Admin → Topology without system scope.

The topology page shows the scale of the installation to platform admins, SOC leads and
auditors: work items by type, connector action runs, automation runs and context fetches.
Those tables are under row level security per person (a platform admin sees no work item
at all), so their counts must not depend on who asks, and the API never switches to
system scope on behalf of a person. Like ``signal_stats()`` (0011, 0012), this
``SECURITY DEFINER`` function returns **counts only**, never a row:

- ``work_items``: per ticket type (``key``), ``total``;
- ``action_runs``: per action id (``key``) and status, runs that reached the connector
  (``running``, ``succeeded``, ``failed``): ``recent`` (created since ``p_since``),
  ``total`` and ``last_at`` (the newest finish, else creation);
- ``automation_runs``: ``recent`` (triggered since ``p_since``) and ``total``;
- ``context``: per connector (``key``), section kind (``sub``) and status (``ok``,
  ``degraded``): ``recent`` (fetched since ``p_since``), ``total`` and ``last_at``.

Work items tagged ``testing`` and everything run on them count nowhere
(``vibesoar_policy.testing``). Fixed statements, fixed ``search_path``, ``EXECUTE`` for
``app_rw`` only (revoked from ``PUBLIC``). The owner reads the four tables through
SELECT policies that hold only while ``vibesoar.topology_counts`` is ``on``, which the
function sets around its one query and clears before it returns; the policies name the
owner role, so the setting gives ``app_rw`` nothing.

Revision ID: 0018
Revises: 0017 (decisions)
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OWNER = "vibesoar_owner"
SETTING = "vibesoar.topology_counts"
TABLES = ("tickets", "ticket_tags", "action_runs", "automation_runs")
SIGNATURE = "topology_counts(timestamptz)"

TOPOLOGY_COUNTS = """
CREATE FUNCTION topology_counts(p_since timestamptz)
RETURNS TABLE (
    metric text, key text, sub text, status text, recent bigint, total bigint,
    last_at timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
#variable_conflict use_column
BEGIN
    IF p_since IS NULL THEN
        RAISE EXCEPTION 'since is required' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    -- Opens the owner's SELECT policies of 0018 for this query only; cleared before
    -- control returns, and an error rolls it back with the (sub)transaction.
    PERFORM set_config('vibesoar.topology_counts', 'on', true);
    RETURN QUERY
    WITH testing AS (
        SELECT g.ticket_id FROM ticket_tags g WHERE g.tag_id = 'testing'
    )
    SELECT 'work_items'::text, t.type::text, NULL::text, NULL::text,
           0::bigint, count(*)::bigint, NULL::timestamptz
    FROM tickets t
    WHERE t.id NOT IN (SELECT ticket_id FROM testing)
    GROUP BY t.type
    UNION ALL
    SELECT 'action_runs', a.action_id::text, NULL, a.status::text,
           count(*) FILTER (WHERE a.created_at >= p_since), count(*),
           max(coalesce(a.finished_at, a.created_at))
    FROM action_runs a
    WHERE a.status::text IN ('running', 'succeeded', 'failed')
      AND a.ticket_id NOT IN (SELECT ticket_id FROM testing)
    GROUP BY a.action_id, a.status
    UNION ALL
    SELECT 'automation_runs', NULL, NULL, NULL,
           count(*) FILTER (WHERE r.triggered_at >= p_since), count(*), max(r.triggered_at)
    FROM automation_runs r
    WHERE r.ticket_id IS NULL OR r.ticket_id NOT IN (SELECT ticket_id FROM testing)
    UNION ALL
    SELECT 'context', c.source::text, c.kind::text, c.status::text,
           count(*) FILTER (WHERE c.fetched_at >= p_since), count(*), max(c.fetched_at)
    FROM context_sections c
    WHERE c.source IS NOT NULL AND c.fetched_at IS NOT NULL
      AND c.status::text IN ('ok', 'degraded')
      AND c.ticket_id NOT IN (SELECT ticket_id FROM testing)
    GROUP BY c.source, c.kind, c.status;
    PERFORM set_config('vibesoar.topology_counts', '', true);
END
$$
"""


def upgrade() -> None:
    for table in TABLES:
        op.execute(
            f"CREATE POLICY {table}_topology_counts ON {table} FOR SELECT TO {OWNER} "
            f"USING (coalesce(current_setting('{SETTING}', true), '') = 'on')"
        )
    op.execute(TOPOLOGY_COUNTS)
    op.execute(f"REVOKE ALL ON FUNCTION {SIGNATURE} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO app_rw")


def downgrade() -> None:
    op.execute(f"DROP FUNCTION IF EXISTS {SIGNATURE}")
    for table in TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_topology_counts ON {table}")
