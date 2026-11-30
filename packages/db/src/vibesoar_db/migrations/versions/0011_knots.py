"""KNOTS: work item fields, inventory, signals, flows, automations, shift handovers.

KN-003 (with the KN-002b details of KN-016). Runs as ``vibesoar_owner`` like every
revision after ``0010``, so the new tables get the default grants for ``app_rw`` and
``readonly``; the grants below only narrow them.

Tickets
    ``closed_at``, ``due_at``, ``source``, ``requested_for_id`` (the person a portal request
    is for), ``outcome_text`` and ``report_outcome`` (requester-facing triage result). The
    trigger ``tickets_track_changes`` keeps ``updated_at`` (unless the writer sets it) and
    ``closed_at`` (from the closed states of the workflows, ``ticket_closed_state()``).
    Keyset indexes ``(<sort key>, id)`` for every sort of ``TicketQuery``;
    ``priority_rank()`` orders priorities (critical = 4 ... low = 1). The CHECKs on ticket
    type, user roles, entity kind and edge kind get the KN-002 values.

Ticket-scoped tables (FORCE RLS, policies ``TO app_rw`` only, like ``action_runs``)
    ``ticket_watchers``, ``ticket_services``, ``finding_details``, ``exception_details``,
    ``advisory_applicability``: a row is visible and writable exactly when its ticket is.
    ``automation_runs``: the same, and runs without a ticket are visible to ``app_rw``
    (they name a rule and a signal id, nothing else).

Signals (FORCE RLS, ADR 0013)
    For ``app_rw``: system scope sees all; otherwise the signal's classification must be
    within ``vibesoar.max_classification`` and either its ticket is visible or, for an
    unlinked signal, ``vibesoar.unlinked_signals = 'on'`` (set by the API only after the
    policy allows the person to triage unlinked signals; never for ``platform_admin``).
    ``signal_stats()`` is a ``SECURITY DEFINER`` function that returns counts per source,
    bucket and disposition, the median lag and the last receipt, never a row: it runs as
    ``vibesoar_owner`` and switches ``vibesoar.signal_stats`` on around its one query (off
    again before it returns); only that setting opens the owner's ``SELECT`` policy, and
    that policy binds the owner alone, so nobody else gains anything by setting it.
    ``signal_intake_counters`` holds rejected and duplicate counts (counts only, no RLS).

Inventory and platform metadata (no RLS, no business data)
    ``services``, ``service_instances`` (CMDB copy, ADR 0013: like ``entities``),
    ``flows``, ``flow_versions``, ``flow_runs``, ``automation_rules``, ``shift_handovers``.
    The database enforces four-eyes where it can: a flow version is never promoted by its
    author and is tested, in TEST or in PROD only with a passing test at 100 % coverage;
    an automation that requires approval is enabled by someone other than who asked; a
    shift handover is not acknowledged by its author. ``app_rw`` may not delete flow
    versions, flow runs, automation runs or handovers, and may update only their mutable
    columns (hashes, author and commit stay as registered).

Also: ``activity_entries.visibility`` (``internal`` | ``requester``),
``approvals.assigned_to`` (the person routing assigned a step to, never the requester,
and only that person decides it), ``users.manager_id`` and an index for mentions.

Value sets are frozen as at this revision: a migration never imports live enums.

``tickets_track_changes``: ``updated_at`` is ``now()`` on every real change, unless the
writer set it (API clocks). ``closed_at`` is set on entering a closed state (to the update
time, or the writer's value), kept while closed, cleared on reopening. Inserted closed
tickets (seeds) get their last update time.

Tickets that are already closed get their last update as ``closed_at``, before the trigger
exists, so ``updated_at`` stays as it was. Then the row level security policies follow.

Revision ID: 0011
Revises: 0010
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OWNER = "vibesoar_owner"


def _values(*values: str) -> str:
    return ", ".join(f"'{v}'" for v in values)


_TICKET_TYPES_0001 = (
    "incident", "threat_hunt", "problem", "firewall_change", "firewall_request",
    "access_request", "joiner", "mover", "leaver", "access_review", "rule_recertification",
    "vulnerability", "service_request",
)  # fmt: skip  # the value set as written at this revision
TICKET_TYPES = (
    *_TICKET_TYPES_0001,
    "security_report",
    "threat_advisory",
    "finding",
    "security_exception",
)
_ROLES_0001 = (
    "analyst_l1",
    "analyst_l2",
    "incident_responder",
    "approver",
    "auditor",
    "platform_admin",
)
ROLES = (*_ROLES_0001, "employee", "soc_lead")
_ENTITY_KINDS_0001 = (
    "user", "device", "ip", "domain", "file", "process", "mail", "firewall_rule", "zone",
    "vulnerability", "share", "group", "application",
)  # fmt: skip  # the value set as written at this revision
ENTITY_KINDS = (*_ENTITY_KINDS_0001, "service", "service_instance")
_EDGE_KINDS_0001 = (
    "owns", "member_of", "runs_on", "allowed_by", "created_by_request", "communicates_with",
    "executed", "received", "located_in", "has_vulnerability", "grants_access_to",
    "resolves_to", "logged_on_to",
)  # fmt: skip  # the value set as written at this revision
EDGE_KINDS = (*_EDGE_KINDS_0001, "instance_of", "owned_by")


def _checks(ticket_types: Sequence[str], roles: Sequence[str], entity_kinds: Sequence[str],
            edge_kinds: Sequence[str]) -> None:  # fmt: skip  # as written at 0011
    for table, name, expression in (
        ("tickets", "ck_tickets_ticket_type", f"type IN ({_values(*ticket_types)})"),
        ("users", "ck_users_roles_known", f"roles <@ ARRAY[{_values(*roles)}]::varchar[]"),
        ("entities", "ck_entities_entity_kind", f"kind IN ({_values(*entity_kinds)})"),
        ("edges", "ck_edges_edge_kind", f"kind IN ({_values(*edge_kinds)})"),
    ):
        op.execute(
            f"ALTER TABLE {table} DROP CONSTRAINT {name}, "
            f"ADD CONSTRAINT {name} CHECK ({expression})"
        )


CLOSED_STATES: dict[str, tuple[str, ...]] = {
    "incident": ("resolved",),
    "threat_hunt": ("resolved", "closed"),
    "problem": ("resolved", "closed"),
    "vulnerability": ("resolved", "closed"),
    "firewall_change": ("rejected", "closed"),
    "firewall_request": ("rejected", "closed"),
    "rule_recertification": ("rejected", "closed"),
    "access_request": ("rejected", "closed"),
    "joiner": ("rejected", "closed"),
    "mover": ("rejected", "closed"),
    "leaver": ("rejected", "closed"),
    "access_review": ("rejected", "closed"),
    "service_request": ("rejected", "closed"),
    "security_report": ("converted", "closed"),
    "threat_advisory": ("not_applicable", "closed"),
    "finding": ("verified", "closed"),
    "security_exception": ("rejected", "expired", "revoked"),
}
"""``WorkflowDefinition.closed_states`` per type (a test compares it with the contract)."""

_CLOSED_CASES = "\n".join(
    f"                WHEN '{t}' THEN state IN ({_values(*s)})" for t, s in CLOSED_STATES.items()
)

FUNCTIONS = (
    """
    CREATE FUNCTION priority_rank(priority text) RETURNS integer
    LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
        SELECT CASE priority WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                             WHEN 'medium' THEN 2 WHEN 'low' THEN 1 END
    $$
    """,
    f"""
    CREATE FUNCTION ticket_closed_state(ticket_type text, state text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
        SELECT coalesce(CASE ticket_type
{_CLOSED_CASES}
            END, false)
    $$
    """,
    """
    CREATE FUNCTION tickets_track_changes() RETURNS trigger
    LANGUAGE plpgsql AS $$
    BEGIN
        IF TG_OP = 'UPDATE' THEN
            IF NEW IS NOT DISTINCT FROM OLD THEN
                RETURN NEW;
            END IF;
            IF NEW.updated_at IS NOT DISTINCT FROM OLD.updated_at THEN
                NEW.updated_at := now();
            END IF;
        END IF;
        IF ticket_closed_state(NEW.type, NEW.state) THEN
            IF NEW.closed_at IS NULL
               OR (TG_OP = 'UPDATE' AND NOT ticket_closed_state(OLD.type, OLD.state)
                   AND NEW.closed_at IS NOT DISTINCT FROM OLD.closed_at) THEN
                NEW.closed_at := greatest(coalesce(NEW.updated_at, NEW.created_at), NEW.created_at);
            END IF;
        ELSE
            NEW.closed_at := NULL;
        END IF;
        RETURN NEW;
    END
    $$
    """,
    """
    CREATE FUNCTION vibesoar_unlinked_signals_scope() RETURNS boolean
    LANGUAGE sql STABLE PARALLEL SAFE AS $$
        SELECT coalesce(current_setting('vibesoar.unlinked_signals', true), '') = 'on'
    $$
    """,
)

TICKET_SCOPED = (
    "ticket_watchers",
    "ticket_services",
    "finding_details",
    "exception_details",
    "advisory_applicability",
)
FORCED = (*TICKET_SCOPED, "automation_runs", "signals")

CLEARED = (
    "classification_rank(classification) <= classification_rank("
    "coalesce(current_setting('vibesoar.max_classification', true), 'internal'))"
)
SIGNAL_VISIBLE = (
    f"vibesoar_system_scope() OR (({CLEARED}) AND CASE WHEN ticket_id IS NULL "  # noqa: S608 SQL from this revision's constants, never input
    "THEN vibesoar_unlinked_signals_scope() "
    "ELSE EXISTS (SELECT 1 FROM tickets t WHERE t.id = signals.ticket_id) END)"
)

SIGNAL_STATS = """
CREATE FUNCTION signal_stats(
    p_from timestamptz, p_to timestamptz, p_bucket text, p_source text DEFAULT NULL
) RETURNS TABLE (
    source_id text, bucket_start timestamptz, received bigint, new bigint, correlated bigint,
    suppressed bigint, false_positive bigint, rejected bigint, duplicates bigint,
    lag_median_seconds double precision, last_received_at timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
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
SIGNAL_STATS_SIGNATURE = "signal_stats(timestamptz, timestamptz, text, text)"

APPEND_MOSTLY: dict[str, tuple[str, ...]] = {
    "flow_versions": (
        "test_passed", "tests_run", "tests_failed", "coverage_percent", "uncovered_lines",
        "test_summary", "test_ran_at", "environment", "deployed_by", "deployed_at",
        "promoted_by", "promoted_at", "status",
    ),
    "flow_runs": (
        "ended_at", "status", "input_count", "output_count", "rejected_count", "error_summary",
    ),
    "automation_runs": ("ticket_id", "playbook_run_id", "status", "message"),
    "shift_handovers": ("acknowledged_by", "acknowledged_at"),
}  # fmt: skip  # the value set as written at this revision
"""``app_rw`` may update only these columns and never delete the row."""


def upgrade() -> None:
    _checks(TICKET_TYPES, ROLES, ENTITY_KINDS, EDGE_KINDS)
    for function in FUNCTIONS:
        op.execute(function)

    op.create_table(
        "flows",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column(
            "stage",
            sa.Enum(
                "ingest",
                "normalise",
                "enrich",
                "correlate",
                "route",
                name="flow_stage",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("source_id", sa.String(length=64), nullable=True),
        sa.Column("description", sa.String(length=2000), server_default="", nullable=False),
        sa.Column("repository_path", sa.String(length=100), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "repository_path ~ '^flows/[a-z0-9][a-z0-9_-]{0,63}/$'",
            name=op.f("ck_flows_repository_path"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_flows")),
        sa.UniqueConstraint("repository_path", name=op.f("uq_flows_repository_path")),
    )
    op.create_table(
        "signal_intake_counters",
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("bucket_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("rejected", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("duplicates", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.CheckConstraint(
            "rejected >= 0 AND duplicates >= 0",
            name=op.f("ck_signal_intake_counters_counts_not_negative"),
        ),
        sa.PrimaryKeyConstraint(
            "source_id", "bucket_start", name=op.f("pk_signal_intake_counters")
        ),
    )
    op.create_table(
        "automation_rules",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.String(length=2000), server_default="", nullable=False),
        sa.Column("trigger", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "conditions",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("playbook_id", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("requires_approval", sa.Boolean(), nullable=False),
        sa.Column(
            "max_risk_class",
            sa.Enum(
                "low",
                "medium",
                "high",
                "critical",
                name="risk_class",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=True,
        ),
        sa.Column("enable_requested_by", sa.String(length=64), nullable=True),
        sa.Column("enable_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("enabled_by", sa.String(length=64), nullable=True),
        sa.Column("enabled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "jsonb_typeof(conditions) = 'array'", name=op.f("ck_automation_rules_conditions_array")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(trigger) = 'object'", name=op.f("ck_automation_rules_trigger_object")
        ),
        sa.CheckConstraint(
            "max_risk_class IS NULL OR max_risk_class = 'low' OR requires_approval",
            name=op.f("ck_automation_rules_risky_requires_approval"),
        ),
        sa.CheckConstraint(
            "(enable_requested_by IS NULL) = (enable_requested_at IS NULL)",
            name=op.f("ck_automation_rules_requested_together"),
        ),
        sa.CheckConstraint(
            "NOT (requires_approval AND enabled) OR (enable_requested_by IS NOT NULL "
            "AND enabled_by <> enable_requested_by)",
            name=op.f("ck_automation_rules_enable_four_eyes"),
        ),
        sa.CheckConstraint(
            "enabled = (enabled_by IS NOT NULL) AND (enabled_by IS NULL) = (enabled_at IS NULL)",
            name=op.f("ck_automation_rules_enabled_together"),
        ),
        sa.CheckConstraint(
            "requires_approval OR enable_requested_by IS NULL",
            name=op.f("ck_automation_rules_request_only_if_required"),
        ),
        sa.ForeignKeyConstraint(
            ["enable_requested_by"],
            ["users.id"],
            name=op.f("fk_automation_rules_enable_requested_by_users"),
        ),
        sa.ForeignKeyConstraint(
            ["enabled_by"], ["users.id"], name=op.f("fk_automation_rules_enabled_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_automation_rules")),
    )
    op.create_table(
        "flow_versions",
        sa.Column("flow_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("commit_sha", sa.String(length=64), nullable=False),
        sa.Column("branch", sa.String(length=200), nullable=False),
        sa.Column("notebook_sha256", sa.String(length=64), nullable=False),
        sa.Column("test_sha256", sa.String(length=64), nullable=False),
        sa.Column("author_id", sa.String(length=64), nullable=False),
        sa.Column("committed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("test_passed", sa.Boolean(), nullable=True),
        sa.Column("tests_run", sa.Integer(), nullable=True),
        sa.Column("tests_failed", sa.Integer(), nullable=True),
        sa.Column("coverage_percent", sa.Numeric(precision=5, scale=2), nullable=True),
        sa.Column(
            "uncovered_lines",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("test_summary", sa.Text(), server_default="", nullable=False),
        sa.Column("test_ran_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "environment",
            sa.Enum(
                "none",
                "TEST",
                "PROD",
                name="flow_environment",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            server_default="none",
            nullable=False,
        ),
        sa.Column("deployed_by", sa.String(length=64), nullable=True),
        sa.Column("deployed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("promoted_by", sa.String(length=64), nullable=True),
        sa.Column("promoted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "draft",
                "tested",
                "in_test",
                "in_prod",
                "retired",
                name="flow_version_status",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "commit_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'",
            name=op.f("ck_flow_versions_commit_sha_hex"),
        ),
        sa.CheckConstraint(
            "environment = CASE status WHEN 'in_test' THEN 'TEST' WHEN 'in_prod' THEN 'PROD' "
            "ELSE 'none' END",
            name=op.f("ck_flow_versions_environment_matches_status"),
        ),
        sa.CheckConstraint(
            "notebook_sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_flow_versions_notebook_sha256_hex")
        ),
        sa.CheckConstraint(
            "status <> 'in_prod' OR promoted_by IS NOT NULL",
            name=op.f("ck_flow_versions_prod_names_promoter"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('draft', 'tested') OR deployed_by IS NULL",
            name=op.f("ck_flow_versions_not_deployed_before_test"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('draft', 'tested', 'in_test') OR promoted_by IS NULL",
            name=op.f("ck_flow_versions_promoted_only_to_prod"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('in_test', 'in_prod') OR deployed_by IS NOT NULL",
            name=op.f("ck_flow_versions_deployed_when_running"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('tested', 'in_test', 'in_prod') OR (test_passed AND tests_run > 0 "
            "AND tests_failed = 0 AND coverage_percent >= 100)",
            name=op.f("ck_flow_versions_sufficient_test"),
        ),
        sa.CheckConstraint(
            "test_sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_flow_versions_test_sha256_hex")
        ),
        sa.CheckConstraint(
            "(deployed_by IS NULL) = (deployed_at IS NULL)",
            name=op.f("ck_flow_versions_deployed_together"),
        ),
        sa.CheckConstraint(
            "(promoted_by IS NULL) = (promoted_at IS NULL)",
            name=op.f("ck_flow_versions_promoted_together"),
        ),
        sa.CheckConstraint(
            "(test_ran_at IS NULL) = (test_passed IS NULL) "
            "AND (test_ran_at IS NULL) = (tests_run IS NULL) "
            "AND (test_ran_at IS NULL) = (tests_failed IS NULL) "
            "AND (test_ran_at IS NULL) = (coverage_percent IS NULL)",
            name=op.f("ck_flow_versions_test_report_together"),
        ),
        sa.CheckConstraint(
            "coverage_percent IS NULL OR coverage_percent BETWEEN 0 AND 100",
            name=op.f("ck_flow_versions_coverage_range"),
        ),
        sa.CheckConstraint(
            "promoted_by IS NULL OR promoted_by <> author_id",
            name=op.f("ck_flow_versions_promoter_not_author"),
        ),
        sa.CheckConstraint(
            "tests_run IS NULL OR (tests_run >= 0 AND tests_failed BETWEEN 0 AND tests_run)",
            name=op.f("ck_flow_versions_test_counts"),
        ),
        sa.CheckConstraint("version >= 1", name=op.f("ck_flow_versions_version_positive")),
        sa.ForeignKeyConstraint(
            ["author_id"], ["users.id"], name=op.f("fk_flow_versions_author_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["deployed_by"], ["users.id"], name=op.f("fk_flow_versions_deployed_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["flow_id"],
            ["flows.id"],
            name=op.f("fk_flow_versions_flow_id_flows"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["promoted_by"], ["users.id"], name=op.f("fk_flow_versions_promoted_by_users")
        ),
        sa.PrimaryKeyConstraint("flow_id", "version", name=op.f("pk_flow_versions")),
        sa.UniqueConstraint(
            "flow_id", "commit_sha", name=op.f("uq_flow_versions_flow_id_commit_sha")
        ),
    )
    op.create_index(
        "ix_flow_versions_one_in_prod",
        "flow_versions",
        ["flow_id"],
        unique=True,
        postgresql_where=sa.text("status = 'in_prod'"),
    )
    op.create_index(
        "ix_flow_versions_one_in_test",
        "flow_versions",
        ["flow_id"],
        unique=True,
        postgresql_where=sa.text("status = 'in_test'"),
    )
    op.create_table(
        "services",
        sa.Column("id", sa.String(length=7), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.String(length=2000), server_default="", nullable=False),
        sa.Column(
            "criticality",
            sa.Enum(
                "tier0",
                "tier1",
                "tier2",
                "tier3",
                name="service_criticality",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column(
            "data_classification",
            sa.Enum(
                "internal",
                "confidential",
                "cid",
                name="classification",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("owner_id", sa.String(length=64), nullable=False),
        sa.Column("business_unit", sa.String(length=100), nullable=False),
        sa.Column("source", sa.String(length=64), server_default="servicenow-cmdb", nullable=False),
        sa.Column(
            "synced_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="Last sync from the CMDB.",
        ),
        sa.CheckConstraint("id ~ '^AA-[0-9]{4}$'", name=op.f("ck_services_id_format")),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"], name=op.f("fk_services_owner_id_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_services")),
    )
    op.create_index(op.f("ix_services_owner_id"), "services", ["owner_id"], unique=False)
    op.create_table(
        "shift_handovers",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("team_id", sa.String(length=64), nullable=False),
        sa.Column("shift_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("shift_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("author_id", sa.String(length=64), nullable=False),
        sa.Column("notes_md", sa.Text(), nullable=False),
        sa.Column(
            "open_items",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("acknowledged_by", sa.String(length=64), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "jsonb_typeof(open_items) = 'array'", name=op.f("ck_shift_handovers_open_items_array")
        ),
        sa.CheckConstraint(
            "(acknowledged_by IS NULL) = (acknowledged_at IS NULL)",
            name=op.f("ck_shift_handovers_acknowledged_together"),
        ),
        sa.CheckConstraint(
            "acknowledged_by IS NULL OR acknowledged_by <> author_id",
            name=op.f("ck_shift_handovers_ack_not_author"),
        ),
        sa.CheckConstraint("shift_end > shift_start", name=op.f("ck_shift_handovers_shift_order")),
        sa.ForeignKeyConstraint(
            ["acknowledged_by"], ["users.id"], name=op.f("fk_shift_handovers_acknowledged_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["author_id"], ["users.id"], name=op.f("fk_shift_handovers_author_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["team_id"],
            ["assignment_groups.id"],
            name=op.f("fk_shift_handovers_team_id_assignment_groups"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_shift_handovers")),
    )
    op.create_index(
        "ix_shift_handovers_team_end", "shift_handovers", ["team_id", "shift_end"], unique=False
    )
    op.create_table(
        "advisory_applicability",
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "applicable",
                "not_applicable",
                "unknown",
                name="applicability_status",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "criteria",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "matched_service_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "matched_host_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("message", sa.String(length=500), nullable=True),
        sa.CheckConstraint(
            "(status = 'applicable') = (jsonb_array_length(matched_service_ids) > 0 "
            "OR jsonb_array_length(matched_host_ids) > 0)",
            name=op.f("ck_advisory_applicability_matches_iff_applicable"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(criteria) = 'array' AND jsonb_typeof(matched_service_ids) = 'array' "
            "AND jsonb_typeof(matched_host_ids) = 'array'",
            name=op.f("ck_advisory_applicability_lists_are_arrays"),
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_advisory_applicability_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("ticket_id", name=op.f("pk_advisory_applicability")),
    )
    op.create_table(
        "automation_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("triggered_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("trigger_ref", sa.String(length=128), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=True),
        sa.Column("playbook_run_id", sa.Uuid(), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "started",
                "skipped",
                "succeeded",
                "failed",
                name="automation_run_status",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("message", sa.String(length=500), nullable=True),
        sa.CheckConstraint(
            "status = 'skipped' OR playbook_run_id IS NOT NULL",
            name=op.f("ck_automation_runs_started_a_playbook"),
        ),
        sa.CheckConstraint(
            "playbook_run_id IS NULL OR ticket_id IS NOT NULL",
            name=op.f("ck_automation_runs_playbook_run_has_ticket"),
        ),
        sa.ForeignKeyConstraint(
            ["rule_id"],
            ["automation_rules.id"],
            name=op.f("fk_automation_runs_rule_id_automation_rules"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f("fk_automation_runs_ticket_id_tickets")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_automation_runs")),
    )
    op.create_index(
        "ix_automation_runs_rule_time", "automation_runs", ["rule_id", "triggered_at"], unique=False
    )
    op.create_index("ix_automation_runs_ticket_id", "automation_runs", ["ticket_id"], unique=False)
    op.create_table(
        "exception_details",
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("risk_owner_id", sa.String(length=64), nullable=False),
        sa.Column("risk_statement", sa.String(length=2000), nullable=False),
        sa.Column("compensating_controls", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reminder_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "covered_ticket_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "expires_at > coalesce(approved_at, requested_at) "
            "AND expires_at <= ((coalesce(approved_at, requested_at) AT TIME ZONE 'UTC') "
            "+ interval '12 months') AT TIME ZONE 'UTC'",
            name=op.f("ck_exception_details_at_most_12_months"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(compensating_controls) = 'array' "
            "AND jsonb_array_length(compensating_controls) >= 1",
            name=op.f("ck_exception_details_compensating_controls_present"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(covered_ticket_ids) = 'array' "
            "AND NOT covered_ticket_ids @> jsonb_build_array(ticket_id)",
            name=op.f("ck_exception_details_covered_ticket_ids_valid"),
        ),
        sa.CheckConstraint(
            "reminder_at = expires_at - interval '720 hours'",
            name=op.f("ck_exception_details_reminder_30_days"),
        ),
        sa.CheckConstraint(
            "approved_at IS NULL OR approved_at >= requested_at",
            name=op.f("ck_exception_details_approved_after_request"),
        ),
        sa.ForeignKeyConstraint(
            ["risk_owner_id"], ["users.id"], name=op.f("fk_exception_details_risk_owner_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_exception_details_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("ticket_id", name=op.f("pk_exception_details")),
    )
    op.create_index(
        "ix_exception_details_expires_at", "exception_details", ["expires_at"], unique=False
    )
    op.create_index(
        "ix_exception_details_reminder_at", "exception_details", ["reminder_at"], unique=False
    )
    op.create_index(
        op.f("ix_exception_details_risk_owner_id"),
        "exception_details",
        ["risk_owner_id"],
        unique=False,
    )
    op.create_table(
        "finding_details",
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column(
            "source",
            sa.Enum(
                "internal_audit",
                "external_audit",
                "pentest",
                "regulator",
                name="finding_source",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("authority", sa.String(length=50), nullable=True),
        sa.Column("reference", sa.String(length=100), nullable=False),
        sa.Column("remediation_owner_id", sa.String(length=64), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "evidence_refs",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(source = 'regulator') = (authority IS NOT NULL)",
            name=op.f("ck_finding_details_authority_for_regulator"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(evidence_refs) = 'array'",
            name=op.f("ck_finding_details_evidence_refs_array"),
        ),
        sa.ForeignKeyConstraint(
            ["remediation_owner_id"],
            ["users.id"],
            name=op.f("fk_finding_details_remediation_owner_id_users"),
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_finding_details_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("ticket_id", name=op.f("pk_finding_details")),
    )
    op.create_index(
        op.f("ix_finding_details_remediation_owner_id"),
        "finding_details",
        ["remediation_owner_id"],
        unique=False,
    )
    op.create_table(
        "flow_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("flow_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column(
            "environment",
            sa.Enum(
                "TEST",
                "PROD",
                name="run_environment",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "running",
                "succeeded",
                "failed",
                "timed_out",
                name="flow_run_status",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("input_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("output_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("rejected_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("error_summary", sa.String(length=500), nullable=True),
        sa.CheckConstraint(
            "(status IN ('succeeded', 'failed', 'timed_out')) = (ended_at IS NOT NULL)",
            name=op.f("ck_flow_runs_ended_when_finished"),
        ),
        sa.CheckConstraint(
            "ended_at IS NULL OR ended_at >= started_at",
            name=op.f("ck_flow_runs_ended_after_start"),
        ),
        sa.CheckConstraint(
            "input_count >= 0 AND output_count >= 0 AND rejected_count >= 0",
            name=op.f("ck_flow_runs_counts_not_negative"),
        ),
        sa.ForeignKeyConstraint(
            ["flow_id", "version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            name=op.f("fk_flow_runs_flow_id_flow_versions"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_flow_runs")),
    )
    op.create_index(
        "ix_flow_runs_flow_env_started",
        "flow_runs",
        ["flow_id", "environment", "started_at"],
        unique=False,
    )
    op.create_table(
        "service_instances",
        sa.Column("id", sa.String(length=7), nullable=False),
        sa.Column("service_id", sa.String(length=7), nullable=False),
        sa.Column(
            "environment",
            sa.Enum(
                "DEV",
                "TEST",
                "PROD",
                name="environment",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("id ~ '^AT-[0-9]{4}$'", name=op.f("ck_service_instances_id_format")),
        sa.ForeignKeyConstraint(
            ["service_id"],
            ["services.id"],
            name=op.f("fk_service_instances_service_id_services"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_service_instances")),
    )
    op.create_index(
        op.f("ix_service_instances_service_id"), "service_instances", ["service_id"], unique=False
    )
    op.create_table(
        "signals",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("external_id", sa.String(length=200), nullable=False),
        sa.Column(
            "kind",
            sa.Enum(
                "alert",
                "event",
                "reported_mail",
                "portal_report",
                name="signal_kind",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column(
            "severity",
            sa.Enum(
                "informational",
                "low",
                "medium",
                "high",
                "critical",
                name="signal_severity",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "entity_refs",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("ticket_id", sa.String(length=32), nullable=True),
        sa.Column(
            "disposition",
            sa.Enum(
                "new",
                "correlated",
                "suppressed",
                "false_positive",
                name="signal_disposition",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column(
            "classification",
            sa.Enum(
                "internal",
                "confidential",
                "cid",
                name="classification",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            server_default="internal",
            nullable=False,
        ),
        sa.CheckConstraint(
            "disposition <> 'correlated' OR ticket_id IS NOT NULL",
            name=op.f("ck_signals_correlated_has_ticket"),
        ),
        sa.CheckConstraint(
            "disposition <> 'new' OR ticket_id IS NULL", name=op.f("ck_signals_new_has_no_ticket")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(entity_refs) = 'array'", name=op.f("ck_signals_entity_refs_array")
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f("fk_signals_ticket_id_tickets")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_signals")),
        sa.UniqueConstraint(
            "source_id", "external_id", name=op.f("uq_signals_source_id_external_id")
        ),
    )
    op.create_index(
        "ix_signals_entity_refs",
        "signals",
        ["entity_refs"],
        unique=False,
        postgresql_using="gin",
        postgresql_ops={"entity_refs": "jsonb_path_ops"},
    )
    op.create_index("ix_signals_received_at", "signals", ["received_at"], unique=False)
    op.create_index(
        "ix_signals_source_received", "signals", ["source_id", "received_at"], unique=False
    )
    op.create_index("ix_signals_ticket_id", "signals", ["ticket_id"], unique=False)
    op.create_index(
        "ix_signals_unlinked",
        "signals",
        ["received_at"],
        unique=False,
        postgresql_where=sa.text("ticket_id IS NULL"),
    )
    op.create_table(
        "ticket_services",
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("service_id", sa.String(length=7), nullable=False),
        sa.ForeignKeyConstraint(
            ["service_id"], ["services.id"], name=op.f("fk_ticket_services_service_id_services")
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_ticket_services_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("ticket_id", "service_id", name=op.f("pk_ticket_services")),
    )
    op.create_index(
        op.f("ix_ticket_services_service_id"), "ticket_services", ["service_id"], unique=False
    )
    op.create_table(
        "ticket_watchers",
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_ticket_watchers_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_ticket_watchers_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("ticket_id", "user_id", name=op.f("pk_ticket_watchers")),
    )
    op.create_index(
        op.f("ix_ticket_watchers_user_id"), "ticket_watchers", ["user_id"], unique=False
    )
    op.add_column(
        "activity_entries",
        sa.Column(
            "visibility",
            sa.Enum(
                "internal",
                "requester",
                name="activity_visibility",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            server_default="internal",
            nullable=False,
        ),
    )
    op.add_column(
        "approvals",
        sa.Column(
            "assigned_to",
            sa.String(length=64),
            nullable=True,
            comment="The person routing assigned this step to (line manager, service owner).",
        ),
    )
    op.create_index(
        "ix_approvals_pending_assigned",
        "approvals",
        ["assigned_to"],
        unique=False,
        postgresql_where=sa.text("decision IS NULL"),
    )
    op.create_foreign_key(
        op.f("fk_approvals_assigned_to_users"), "approvals", "users", ["assigned_to"], ["id"]
    )
    op.create_index(
        "ix_notifications_user_kind_ticket",
        "notifications",
        ["user_id", "kind", "ticket_id"],
        unique=False,
    )
    op.add_column(
        "tickets",
        sa.Column(
            "closed_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="Maintained by tickets_track_changes from the workflow's closed states.",
        ),
    )
    op.add_column("tickets", sa.Column("due_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "tickets",
        sa.Column("source", sa.String(length=64), nullable=True, comment="Connector id or portal."),
    )
    op.add_column(
        "tickets",
        sa.Column(
            "requested_for_id",
            sa.String(length=64),
            nullable=True,
            comment="The person a portal request is for (named on it).",
        ),
    )
    op.add_column(
        "tickets",
        sa.Column(
            "outcome_text",
            sa.String(length=500),
            nullable=True,
            comment="Plain-language outcome the requester reads.",
        ),
    )
    op.add_column(
        "tickets",
        sa.Column(
            "report_outcome",
            sa.Enum(
                "converted_to_case",
                "no_threat",
                "duplicate",
                "already_handled",
                "marketing_or_spam",
                "other",
                name="security_report_outcome",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=True,
        ),
    )
    op.create_index("ix_tickets_closed_at", "tickets", ["closed_at"], unique=False)
    op.create_index("ix_tickets_created_at_id", "tickets", ["created_at", "id"], unique=False)
    op.create_index("ix_tickets_created_by", "tickets", ["created_by"], unique=False)
    op.create_index("ix_tickets_due_at_id", "tickets", ["due_at", "id"], unique=False)
    op.create_index(
        "ix_tickets_priority_rank_id",
        "tickets",
        [sa.literal_column("priority_rank(priority::text)"), "id"],
        unique=False,
    )
    op.create_index("ix_tickets_requested_for_id", "tickets", ["requested_for_id"], unique=False)
    op.create_index("ix_tickets_requester_id", "tickets", ["requester_id"], unique=False)
    op.create_index("ix_tickets_source", "tickets", ["source"], unique=False)
    op.create_index("ix_tickets_state_id", "tickets", ["state", "id"], unique=False)
    op.create_index(
        "ix_tickets_title_trgm",
        "tickets",
        ["title"],
        unique=False,
        postgresql_using="gin",
        postgresql_ops={"title": "gin_trgm_ops"},
    )
    op.create_index("ix_tickets_type", "tickets", ["type"], unique=False)
    op.create_index("ix_tickets_updated_at_id", "tickets", ["updated_at", "id"], unique=False)
    op.create_foreign_key(
        op.f("fk_tickets_requested_for_id_users"), "tickets", "users", ["requested_for_id"], ["id"]
    )
    op.add_column(
        "users",
        sa.Column(
            "manager_id",
            sa.String(length=64),
            nullable=True,
            comment="Line manager (directory), KNOTS D4.",
        ),
    )
    op.create_index(op.f("ix_users_manager_id"), "users", ["manager_id"], unique=False)
    op.create_foreign_key(
        op.f("fk_users_manager_id_users"), "users", "users", ["manager_id"], ["id"]
    )

    op.create_check_constraint(
        op.f("ck_tickets_closed_after_created"),
        "tickets",
        "closed_at IS NULL OR closed_at >= created_at",
    )
    op.create_check_constraint(
        op.f("ck_tickets_report_outcome_type"),
        "tickets",
        "report_outcome IS NULL OR type = 'security_report'",
    )
    op.create_check_constraint(
        op.f("ck_approvals_assigned_four_eyes"),
        "approvals",
        "assigned_to IS NULL OR assigned_to <> requested_by",
    )
    op.create_check_constraint(
        op.f("ck_approvals_decided_by_assignee"),
        "approvals",
        "assigned_to IS NULL OR approver_id IS NULL OR approver_id = assigned_to",
    )
    op.execute(
        "UPDATE tickets SET closed_at = greatest(coalesce(updated_at, created_at), created_at) "
        "WHERE ticket_closed_state(type, state)"
    )
    op.execute(
        "CREATE TRIGGER tickets_track_changes BEFORE INSERT OR UPDATE ON tickets "
        "FOR EACH ROW EXECUTE FUNCTION tickets_track_changes()"
    )

    for table in TICKET_SCOPED:
        op.execute(
            f"CREATE POLICY {table}_by_ticket ON {table} TO app_rw "  # noqa: S608 SQL from this revision's constants, never input
            f"USING (EXISTS (SELECT 1 FROM tickets t WHERE t.id = {table}.ticket_id))"
        )
    op.execute(
        "CREATE POLICY automation_runs_by_ticket ON automation_runs TO app_rw "
        "USING (vibesoar_system_scope() OR ticket_id IS NULL "
        "OR EXISTS (SELECT 1 FROM tickets t WHERE t.id = automation_runs.ticket_id))"
    )
    op.execute(f"CREATE POLICY signals_visible ON signals TO app_rw USING ({SIGNAL_VISIBLE})")
    op.execute(
        f"CREATE POLICY signals_stats ON signals FOR SELECT TO {OWNER} "
        "USING (coalesce(current_setting('vibesoar.signal_stats', true), '') = 'on')"
    )
    for table in FORCED:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")

    op.execute(SIGNAL_STATS)
    op.execute(f"REVOKE ALL ON FUNCTION {SIGNAL_STATS_SIGNATURE} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {SIGNAL_STATS_SIGNATURE} TO app_rw")

    for table, columns in APPEND_MOSTLY.items():
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {table} FROM app_rw")
        op.execute(f"GRANT UPDATE ({', '.join(columns)}) ON {table} TO app_rw")


def downgrade() -> None:
    op.execute(f"DROP FUNCTION IF EXISTS {SIGNAL_STATS_SIGNATURE}")
    op.execute("DROP TRIGGER IF EXISTS tickets_track_changes ON tickets")
    op.drop_constraint(op.f("ck_approvals_decided_by_assignee"), "approvals", type_="check")
    op.drop_constraint(op.f("ck_approvals_assigned_four_eyes"), "approvals", type_="check")
    op.drop_constraint(op.f("ck_tickets_report_outcome_type"), "tickets", type_="check")
    op.drop_constraint(op.f("ck_tickets_closed_after_created"), "tickets", type_="check")
    op.drop_constraint(op.f("fk_users_manager_id_users"), "users", type_="foreignkey")
    op.drop_index(op.f("ix_users_manager_id"), table_name="users")
    op.drop_column("users", "manager_id")
    op.drop_constraint(op.f("fk_tickets_requested_for_id_users"), "tickets", type_="foreignkey")
    op.drop_index("ix_tickets_updated_at_id", table_name="tickets")
    op.drop_index("ix_tickets_type", table_name="tickets")
    op.drop_index(
        "ix_tickets_title_trgm",
        table_name="tickets",
        postgresql_using="gin",
        postgresql_ops={"title": "gin_trgm_ops"},
    )
    op.drop_index("ix_tickets_state_id", table_name="tickets")
    op.drop_index("ix_tickets_source", table_name="tickets")
    op.drop_index("ix_tickets_requester_id", table_name="tickets")
    op.drop_index("ix_tickets_requested_for_id", table_name="tickets")
    op.drop_index("ix_tickets_priority_rank_id", table_name="tickets")
    op.drop_index("ix_tickets_due_at_id", table_name="tickets")
    op.drop_index("ix_tickets_created_by", table_name="tickets")
    op.drop_index("ix_tickets_created_at_id", table_name="tickets")
    op.drop_index("ix_tickets_closed_at", table_name="tickets")
    op.drop_column("tickets", "report_outcome")
    op.drop_column("tickets", "outcome_text")
    op.drop_column("tickets", "requested_for_id")
    op.drop_column("tickets", "source")
    op.drop_column("tickets", "due_at")
    op.drop_column("tickets", "closed_at")
    op.drop_index("ix_notifications_user_kind_ticket", table_name="notifications")
    op.drop_constraint(op.f("fk_approvals_assigned_to_users"), "approvals", type_="foreignkey")
    op.drop_index(
        "ix_approvals_pending_assigned",
        table_name="approvals",
        postgresql_where=sa.text("decision IS NULL"),
    )
    op.drop_column("approvals", "assigned_to")
    op.drop_column("activity_entries", "visibility")
    op.drop_index(op.f("ix_ticket_watchers_user_id"), table_name="ticket_watchers")
    op.drop_table("ticket_watchers")
    op.drop_index(op.f("ix_ticket_services_service_id"), table_name="ticket_services")
    op.drop_table("ticket_services")
    op.drop_index(
        "ix_signals_unlinked", table_name="signals", postgresql_where=sa.text("ticket_id IS NULL")
    )
    op.drop_index("ix_signals_ticket_id", table_name="signals")
    op.drop_index("ix_signals_source_received", table_name="signals")
    op.drop_index("ix_signals_received_at", table_name="signals")
    op.drop_index(
        "ix_signals_entity_refs",
        table_name="signals",
        postgresql_using="gin",
        postgresql_ops={"entity_refs": "jsonb_path_ops"},
    )
    op.drop_table("signals")
    op.drop_index(op.f("ix_service_instances_service_id"), table_name="service_instances")
    op.drop_table("service_instances")
    op.drop_index("ix_flow_runs_flow_env_started", table_name="flow_runs")
    op.drop_table("flow_runs")
    op.drop_index(op.f("ix_finding_details_remediation_owner_id"), table_name="finding_details")
    op.drop_table("finding_details")
    op.drop_index(op.f("ix_exception_details_risk_owner_id"), table_name="exception_details")
    op.drop_index("ix_exception_details_reminder_at", table_name="exception_details")
    op.drop_index("ix_exception_details_expires_at", table_name="exception_details")
    op.drop_table("exception_details")
    op.drop_index("ix_automation_runs_ticket_id", table_name="automation_runs")
    op.drop_index("ix_automation_runs_rule_time", table_name="automation_runs")
    op.drop_table("automation_runs")
    op.drop_table("advisory_applicability")
    op.drop_index("ix_shift_handovers_team_end", table_name="shift_handovers")
    op.drop_table("shift_handovers")
    op.drop_index(op.f("ix_services_owner_id"), table_name="services")
    op.drop_table("services")
    op.drop_index(
        "ix_flow_versions_one_in_test",
        table_name="flow_versions",
        postgresql_where=sa.text("status = 'in_test'"),
    )
    op.drop_index(
        "ix_flow_versions_one_in_prod",
        table_name="flow_versions",
        postgresql_where=sa.text("status = 'in_prod'"),
    )
    op.drop_table("flow_versions")
    op.drop_table("automation_rules")
    op.drop_table("signal_intake_counters")
    op.drop_table("flows")
    for function in (
        "tickets_track_changes()",
        "ticket_closed_state(text, text)",
        "priority_rank(text)",
        "vibesoar_unlinked_signals_scope()",
    ):
        op.execute(f"DROP FUNCTION IF EXISTS {function}")
    _checks(_TICKET_TYPES_0001, _ROLES_0001, _ENTITY_KINDS_0001, _EDGE_KINDS_0001)
