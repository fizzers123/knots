"""LIVE (LV-001): tags, content tests of flows and automations, canaries, live IDs.

Tags (L12)
    ``tags``: the catalog. Row level security, enabled but not forced (the owner writes
    the system tags below): everyone may read it; ``app_rw`` inserts and updates team
    tags only (``kind = 'team'``), may change only label, description, colour, the active
    flag and the update stamp, and never deletes a tag. The system tags ``testing`` and
    ``migrated-history`` are inserted here and nowhere else.
    ``ticket_tags``: tag IDs on work items. Forced RLS with policies ``TO app_rw`` only,
    like ``ticket_watchers``: a row is visible and writable exactly when its ticket is.
    Two restrictive policies add: a row with a **system** tag is inserted or deleted only
    in system scope (``vibesoar_system_scope()``, KNOTS' own writers, never a person), and
    a team tag is added only while it is active. ``app_rw`` cannot update rows. Index
    ``(tag_id, ticket_id)`` for the ``tag`` / ``excludeTag`` filters.

Test data in PROD (L9)
    ``signals.testing``: set by the intake for canary signals; ``signal_stats()`` leaves
    them out of every business count (same signature and grants). The system team
    ``knots-canary`` (capability ``orchestration``, no members) owns canary work items.

Content tests (L7, L8, L10)
    ``scenario_runs``, ``shadow_runs``, ``canary_runs``: ids, statuses, counts, durations,
    expectation ids and field names, never record values; no business data, so no RLS.
    ``app_rw`` inserts and reads them, updates only the columns a running run fills in,
    and never deletes one.
    ``flow_versions``: status ``degraded`` (still the version PROD runs, at most one
    ``in_prod`` or ``degraded`` per flow), ``degraded_at`` and ``degraded_canary_run_id``
    (set together; only on degraded versions and on versions retired after it),
    ``restored_by`` and ``restored_at`` (the admin who last rolled PROD back to this
    version; only on versions promoted before, whose four-eyes promotion stands). The
    CHECKs and the clean TEST run trigger treat ``degraded`` like ``in_prod``.

Live incident IDs (L5)
    ``ticket_numbers_start_at(next)``: the next ticket gets number ``next``. For the seed,
    as the owner (``EXECUTE`` revoked from ``PUBLIC``): it refuses when a ticket of any
    classification already has that number or a higher one, so IDs never collide. Use
    ``vibesoar_db.models.START_TICKET_NUMBERS_AT``.

Value sets are frozen as at this revision: a migration never imports live enums.

``FLOW_VERSION_CHECKS`` maps each ``flow_versions`` CHECK that changes to its 0011/0013
definition and its 0014 definition.

On downgrade a degraded version is the one PROD runs: it goes back to ``in_prod`` (no
clean-run check under the 0014 trigger, it had one when it was promoted). The system team
``knots-canary`` stays (canary work items may still name it), like roles.

Revision ID: 0014
Revises: 0013
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CANARY_TEAM = "knots-canary"
SYSTEM_TAGS = (
    (
        "testing",
        "Test item",
        "Canaries, scenario runs and operator rehearsals. Set by KNOTS only.",
        "warning",
    ),
    (
        "migrated-history",
        "Migrated history",
        "Imported from the previous ticket system. Set by KNOTS only.",
        "neutral",
    ),
)

FLOW_VERSION_STATUS_0011 = ("draft", "tested", "in_test", "in_prod", "retired")
FLOW_VERSION_STATUS = (*FLOW_VERSION_STATUS_0011, "degraded")


def _values(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=40)


SYSTEM_TAG_ROW = (
    "EXISTS (SELECT 1 FROM tags g WHERE g.id = ticket_tags.tag_id AND g.kind = 'system')"
)
ADDABLE_TAG = (
    "EXISTS (SELECT 1 FROM tags g WHERE g.id = ticket_tags.tag_id "
    "AND (vibesoar_system_scope() OR (g.kind = 'team' AND g.active)))"
)

FLOW_VERSION_CHECKS: dict[str, tuple[str, str]] = {
    "flow_version_status": (
        f"status IN ({_values(FLOW_VERSION_STATUS_0011)})",
        f"status IN ({_values(FLOW_VERSION_STATUS)})",
    ),
    "environment_matches_status": (
        "environment = CASE status WHEN 'in_test' THEN 'TEST' WHEN 'in_prod' THEN 'PROD' "
        "ELSE 'none' END",
        "environment = CASE status WHEN 'in_test' THEN 'TEST' WHEN 'in_prod' THEN 'PROD' "
        "WHEN 'degraded' THEN 'PROD' ELSE 'none' END",
    ),
    "sufficient_test": (
        "status NOT IN ('tested', 'in_test', 'in_prod') OR (test_passed AND tests_run > 0 "
        "AND tests_failed = 0 AND coverage_percent >= 100)",
        "status NOT IN ('tested', 'in_test', 'in_prod', 'degraded') OR (test_passed "
        "AND tests_run > 0 AND tests_failed = 0 AND coverage_percent >= 100)",
    ),
    "deployed_when_running": (
        "status NOT IN ('in_test', 'in_prod') OR deployed_by IS NOT NULL",
        "status NOT IN ('in_test', 'in_prod', 'degraded') OR deployed_by IS NOT NULL",
    ),
    "prod_names_promoter": (
        "status <> 'in_prod' OR promoted_by IS NOT NULL",
        "status NOT IN ('in_prod', 'degraded') OR promoted_by IS NOT NULL",
    ),
}
FLOW_VERSION_NEW_CHECKS = {
    "degraded_together": "(degraded_at IS NULL) = (degraded_canary_run_id IS NULL)",
    "degraded_names_canary": "status <> 'degraded' OR degraded_at IS NOT NULL",
    "degraded_only_after": "degraded_at IS NULL OR status IN ('degraded', 'retired')",
    "restored_together": "(restored_by IS NULL) = (restored_at IS NULL)",
    "restored_was_promoted": "restored_by IS NULL OR promoted_by IS NOT NULL",
}

CLEAN_TEST_RUN_0013 = """
CREATE OR REPLACE FUNCTION flow_versions_clean_test_run() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    last_status text;
    last_rejected integer;
BEGIN
    IF NEW.status = 'in_prod' AND (TG_OP = 'INSERT' OR OLD.status IS DISTINCT FROM 'in_prod') THEN
        SELECT r.status::text, r.rejected_count INTO last_status, last_rejected
        FROM flow_runs r
        WHERE r.flow_id = NEW.flow_id AND r.version = NEW.version AND r.environment = 'TEST'
        ORDER BY r.started_at DESC, r.id DESC
        LIMIT 1;
        IF last_status IS DISTINCT FROM 'succeeded' OR last_rejected <> 0 THEN
            RAISE EXCEPTION 'flow version % of % has no clean TEST run', NEW.version, NEW.flow_id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$
"""
CLEAN_TEST_RUN = CLEAN_TEST_RUN_0013.replace(
    "IF NEW.status = 'in_prod' AND (TG_OP = 'INSERT' OR OLD.status IS DISTINCT FROM 'in_prod') "
    "THEN",
    "IF NEW.status IN ('in_prod', 'degraded')\n"
    "       AND (TG_OP = 'INSERT' OR OLD.status NOT IN ('in_prod', 'degraded')) THEN",
)

SIGNAL_STATS_0012 = """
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
SIGNAL_STATS = SIGNAL_STATS_0012.replace(
    "          AND (p_source IS NULL OR g.source_id = p_source)\n",
    "          AND (p_source IS NULL OR g.source_id = p_source)\n          AND NOT g.testing\n",
)

START_AT_SIGNATURE = "ticket_numbers_start_at(bigint)"
START_AT = """
CREATE FUNCTION ticket_numbers_start_at(p_next bigint) RETURNS bigint
LANGUAGE plpgsql VOLATILE
SET search_path = public, pg_temp
AS $$
DECLARE
    previous text := current_setting('vibesoar.max_classification', true);
    highest bigint;
BEGIN
    IF p_next IS NULL OR p_next < 1 OR p_next > 999999999 THEN
        RAISE EXCEPTION 'ticket number must be between 1 and 999999999'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    -- Every ticket counts, whatever its classification. Restored before returning.
    PERFORM set_config('vibesoar.max_classification', 'cid', true);
    SELECT max(split_part(t.id, '-', 3)::bigint) INTO highest FROM tickets t;
    PERFORM set_config('vibesoar.max_classification', coalesce(previous, 'internal'), true);
    IF highest IS NOT NULL AND highest >= p_next THEN
        RAISE EXCEPTION 'ticket number % is already in use', highest
            USING ERRCODE = 'check_violation';
    END IF;
    PERFORM setval('ticket_number_seq', p_next, false);
    RETURN p_next;
END
$$
"""

APPEND_MOSTLY: dict[str, tuple[str, ...]] = {
    "scenario_runs": ("ended_at", "status", "failures", "error_summary"),
    "shadow_runs": (
        "ended_at", "status", "batches", "same", "changed", "new", "missing", "changed_fields",
        "error_summary",
    ),
    "canary_runs": ("ended_at", "status", "steps", "ticket_id", "error_summary"),
}  # fmt: skip  # the value set as written at this revision
"""``app_rw`` may update only these columns and never delete the row."""
FLOW_VERSION_COLUMNS = ("degraded_at", "degraded_canary_run_id", "restored_by", "restored_at")


def _ended_checks(table: str) -> list[sa.CheckConstraint]:
    return [
        sa.CheckConstraint(
            "(status <> 'running') = (ended_at IS NOT NULL)",
            name=op.f(f"ck_{table}_ended_when_finished"),
        ),
        sa.CheckConstraint(
            "ended_at IS NULL OR ended_at >= started_at",
            name=op.f(f"ck_{table}_ended_after_start"),
        ),
    ]


def _tags() -> None:
    op.create_table(
        "tags",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("label", sa.String(length=60), nullable=False),
        sa.Column("description", sa.String(length=300), server_default="", nullable=False),
        sa.Column("kind", _enum("tag_kind", "system", "team"), nullable=False),
        sa.Column(
            "color",
            _enum("tag_color", "neutral", "accent", "success", "warning", "danger"),
            server_default="neutral",
            nullable=False,
        ),
        sa.Column("active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("updated_by", sa.String(length=64), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("id ~ '^[a-z][a-z0-9_-]{1,63}$'", name=op.f("ck_tags_id_slug")),
        sa.CheckConstraint("kind <> 'system' OR active", name=op.f("ck_tags_system_active")),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name=op.f("fk_tags_created_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"], ["users.id"], name=op.f("fk_tags_updated_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tags")),
    )
    for tag_id, label, description, color in SYSTEM_TAGS:
        op.execute(
            sa.text(
                "INSERT INTO tags (id, label, description, kind, color) "
                "VALUES (:id, :label, :description, 'system', :color)"
            ).bindparams(id=tag_id, label=label, description=description, color=color)
        )
    op.execute("ALTER TABLE tags ENABLE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tags_read ON tags FOR SELECT USING (true)")
    op.execute(
        "CREATE POLICY tags_team_insert ON tags FOR INSERT TO app_rw WITH CHECK (kind = 'team')"
    )
    op.execute(
        "CREATE POLICY tags_team_update ON tags FOR UPDATE TO app_rw "
        "USING (kind = 'team') WITH CHECK (kind = 'team')"
    )
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON tags FROM app_rw")
    op.execute(
        "GRANT UPDATE (label, description, color, active, updated_by, updated_at) ON tags TO app_rw"
    )

    op.create_table(
        "ticket_tags",
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("tag_id", sa.String(length=64), nullable=False),
        sa.Column(
            "added_by",
            sa.String(length=64),
            nullable=True,
            comment="Absent when KNOTS tagged it (system tags).",
        ),
        sa.Column(
            "added_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["added_by"], ["users.id"], name=op.f("fk_ticket_tags_added_by_users")
        ),
        sa.ForeignKeyConstraint(["tag_id"], ["tags.id"], name=op.f("fk_ticket_tags_tag_id_tags")),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_ticket_tags_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("ticket_id", "tag_id", name=op.f("pk_ticket_tags")),
    )
    op.create_index("ix_ticket_tags_tag_id_ticket_id", "ticket_tags", ["tag_id", "ticket_id"])
    op.execute(
        "CREATE POLICY ticket_tags_by_ticket ON ticket_tags TO app_rw "
        "USING (EXISTS (SELECT 1 FROM tickets t WHERE t.id = ticket_tags.ticket_id))"
    )
    op.execute(
        "CREATE POLICY ticket_tags_addable ON ticket_tags AS RESTRICTIVE FOR INSERT TO app_rw "
        f"WITH CHECK ({ADDABLE_TAG})"
    )
    op.execute(
        "CREATE POLICY ticket_tags_system_removed_by_knots ON ticket_tags AS RESTRICTIVE "
        f"FOR DELETE TO app_rw USING (vibesoar_system_scope() OR NOT {SYSTEM_TAG_ROW})"
    )
    op.execute("ALTER TABLE ticket_tags ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ticket_tags FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE UPDATE, TRUNCATE ON ticket_tags FROM app_rw")


def _signals_and_canary_team() -> None:
    op.add_column(
        "signals",
        sa.Column(
            "testing",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
            comment="Canary or scenario signal (LIVE L9); left out of signal_stats().",
        ),
    )
    op.create_index(
        "ix_signals_testing",
        "signals",
        ["received_at"],
        postgresql_where=sa.text("testing"),
    )
    op.execute(SIGNAL_STATS)
    op.execute(
        sa.text(
            "INSERT INTO assignment_groups (id, name, capability) "
            "VALUES (:id, 'KNOTS canary', 'orchestration') ON CONFLICT (id) DO NOTHING"
        ).bindparams(id=CANARY_TEAM)
    )


def _flow_versions() -> None:
    op.add_column(
        "flow_versions",
        sa.Column(
            "degraded_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="A canary failed after the promotion (LIVE L10).",
        ),
    )
    op.add_column(
        "flow_versions",
        sa.Column(
            "degraded_canary_run_id",
            sa.Uuid(),
            nullable=True,
            comment="The failing canary run (canary_runs.id); no FK, canary runs reference "
            "versions.",
        ),
    )
    op.add_column(
        "flow_versions",
        sa.Column(
            "restored_by",
            sa.String(length=64),
            nullable=True,
            comment="Who last rolled PROD back to this version.",
        ),
    )
    op.add_column(
        "flow_versions", sa.Column("restored_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.create_foreign_key(
        op.f("fk_flow_versions_restored_by_users"),
        "flow_versions",
        "users",
        ["restored_by"],
        ["id"],
    )
    for name, (_, definition) in FLOW_VERSION_CHECKS.items():
        op.drop_constraint(op.f(f"ck_flow_versions_{name}"), "flow_versions", type_="check")
        op.create_check_constraint(op.f(f"ck_flow_versions_{name}"), "flow_versions", definition)
    for name, definition in FLOW_VERSION_NEW_CHECKS.items():
        op.create_check_constraint(op.f(f"ck_flow_versions_{name}"), "flow_versions", definition)
    op.drop_index("ix_flow_versions_one_in_prod", table_name="flow_versions")
    op.create_index(
        "ix_flow_versions_one_in_prod",
        "flow_versions",
        ["flow_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('in_prod', 'degraded')"),
    )
    op.execute(CLEAN_TEST_RUN)
    op.execute(f"GRANT UPDATE ({', '.join(FLOW_VERSION_COLUMNS)}) ON flow_versions TO app_rw")


def _content_test_runs() -> None:
    commit_hex = "'^[0-9a-f]{40}([0-9a-f]{24})?$'"
    op.create_table(
        "scenario_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("flow_id", sa.String(length=64), nullable=True),
        sa.Column("version", sa.Integer(), nullable=True),
        sa.Column("automation_id", sa.String(length=64), nullable=True),
        sa.Column("commit_sha", sa.String(length=64), nullable=False),
        sa.Column("scenario_id", sa.String(length=64), nullable=False),
        sa.Column("scenario_sha256", sa.String(length=64), nullable=False),
        sa.Column("environment", _enum("scenario_environment", "TEST", "CI"), nullable=False),
        sa.Column(
            "status",
            _enum("scenario_run_status", "running", "passed", "failed", "error"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_by", sa.String(length=64), nullable=True),
        sa.Column(
            "failures",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
            comment="ScenarioFailure: expectation ids and field names, never values.",
        ),
        sa.Column("error_summary", sa.String(length=500), nullable=True),
        sa.CheckConstraint(
            "(flow_id IS NULL) <> (automation_id IS NULL)",
            name=op.f("ck_scenario_runs_one_subject"),
        ),
        sa.CheckConstraint(
            "(flow_id IS NULL) = (version IS NULL)", name=op.f("ck_scenario_runs_flow_has_version")
        ),
        sa.CheckConstraint(
            f"commit_sha ~ {commit_hex}", name=op.f("ck_scenario_runs_commit_sha_hex")
        ),
        sa.CheckConstraint(
            "scenario_sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_scenario_runs_scenario_sha256_hex")
        ),
        *_ended_checks("scenario_runs"),
        sa.CheckConstraint(
            "jsonb_typeof(failures) = 'array' AND jsonb_array_length(failures) <= 100",
            name=op.f("ck_scenario_runs_failures_array"),
        ),
        sa.CheckConstraint(
            "(status = 'failed') = (jsonb_array_length(failures) > 0)",
            name=op.f("ck_scenario_runs_failed_has_failures"),
        ),
        sa.ForeignKeyConstraint(
            ["automation_id"],
            ["automation_rules.id"],
            name=op.f("fk_scenario_runs_automation_id_automation_rules"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["flow_id", "version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            name=op.f("fk_scenario_runs_flow_id_flow_versions"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["started_by"], ["users.id"], name=op.f("fk_scenario_runs_started_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scenario_runs")),
    )
    op.create_index(
        "ix_scenario_runs_flow_commit",
        "scenario_runs",
        ["flow_id", "version", "commit_sha", "scenario_id", "started_at"],
    )
    op.create_index("ix_scenario_runs_automation", "scenario_runs", ["automation_id", "started_at"])

    op.create_table(
        "shadow_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("flow_id", sa.String(length=64), nullable=False),
        sa.Column("candidate_version", sa.Integer(), nullable=False),
        sa.Column("candidate_commit_sha", sa.String(length=64), nullable=False),
        sa.Column("prod_version", sa.Integer(), nullable=False),
        sa.Column(
            "status", _enum("shadow_run_status", "running", "completed", "failed"), nullable=False
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_by", sa.String(length=64), nullable=True),
        sa.Column("batches_planned", sa.Integer(), nullable=False),
        sa.Column("batches", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("same", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("changed", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("new", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("missing", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "changed_fields",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
            comment="ShadowFieldChange: field names and counts, never values.",
        ),
        sa.Column("error_summary", sa.String(length=500), nullable=True),
        sa.CheckConstraint(
            "candidate_version <> prod_version", name=op.f("ck_shadow_runs_other_than_prod")
        ),
        sa.CheckConstraint(
            f"candidate_commit_sha ~ {commit_hex}", name=op.f("ck_shadow_runs_commit_sha_hex")
        ),
        sa.CheckConstraint(
            "batches_planned BETWEEN 1 AND 50 AND batches BETWEEN 0 AND batches_planned",
            name=op.f("ck_shadow_runs_batches_range"),
        ),
        sa.CheckConstraint(
            "same >= 0 AND changed >= 0 AND new >= 0 AND missing >= 0",
            name=op.f("ck_shadow_runs_counts_not_negative"),
        ),
        *_ended_checks("shadow_runs"),
        sa.CheckConstraint(
            "status <> 'completed' OR batches >= 1",
            name=op.f("ck_shadow_runs_completed_has_batches"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(changed_fields) = 'array' AND jsonb_array_length(changed_fields) <= 100",
            name=op.f("ck_shadow_runs_changed_fields_array"),
        ),
        sa.ForeignKeyConstraint(
            ["flow_id", "candidate_version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            name=op.f("fk_shadow_runs_flow_id_flow_versions"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["flow_id", "prod_version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            name="fk_shadow_runs_flow_id_prod_version_flow_versions",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["started_by"], ["users.id"], name=op.f("fk_shadow_runs_started_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_shadow_runs")),
    )
    op.create_index(
        "ix_shadow_runs_candidate", "shadow_runs", ["flow_id", "candidate_version", "started_at"]
    )

    op.create_table(
        "canary_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("flow_id", sa.String(length=64), nullable=True),
        sa.Column("version", sa.Integer(), nullable=True),
        sa.Column("automation_id", sa.String(length=64), nullable=True),
        sa.Column(
            "trigger", _enum("canary_trigger", "schedule", "promotion", "rollback"), nullable=False
        ),
        sa.Column(
            "status",
            _enum("canary_run_status", "running", "passed", "failed", "error"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "steps",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            comment="CanaryStep, in path order.",
        ),
        sa.Column(
            "ticket_id",
            sa.String(length=32),
            nullable=True,
            comment="The canary work item (testing).",
        ),
        sa.Column("error_summary", sa.String(length=500), nullable=True),
        sa.CheckConstraint(
            "(flow_id IS NULL) <> (automation_id IS NULL)", name=op.f("ck_canary_runs_one_subject")
        ),
        sa.CheckConstraint(
            "(flow_id IS NULL) = (version IS NULL)", name=op.f("ck_canary_runs_flow_has_version")
        ),
        *_ended_checks("canary_runs"),
        sa.CheckConstraint(
            "jsonb_typeof(steps) = 'array' AND jsonb_array_length(steps) BETWEEN 1 AND 10",
            name=op.f("ck_canary_runs_steps_array"),
        ),
        sa.ForeignKeyConstraint(
            ["automation_id"],
            ["automation_rules.id"],
            name=op.f("fk_canary_runs_automation_id_automation_rules"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["flow_id", "version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            name=op.f("fk_canary_runs_flow_id_flow_versions"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_canary_runs_ticket_id_tickets"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_canary_runs")),
    )
    op.create_index("ix_canary_runs_flow_started", "canary_runs", ["flow_id", "started_at"])
    op.create_index(
        "ix_canary_runs_automation_started", "canary_runs", ["automation_id", "started_at"]
    )
    for table, columns in APPEND_MOSTLY.items():
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {table} FROM app_rw")
        op.execute(f"GRANT UPDATE ({', '.join(columns)}) ON {table} TO app_rw")


def upgrade() -> None:
    _tags()
    _signals_and_canary_team()
    _flow_versions()
    _content_test_runs()
    op.execute(START_AT)
    op.execute(f"REVOKE ALL ON FUNCTION {START_AT_SIGNATURE} FROM PUBLIC")


def downgrade() -> None:
    op.execute(f"DROP FUNCTION IF EXISTS {START_AT_SIGNATURE}")
    op.drop_table("canary_runs")
    op.drop_table("shadow_runs")
    op.drop_table("scenario_runs")

    for name in FLOW_VERSION_NEW_CHECKS:
        op.drop_constraint(op.f(f"ck_flow_versions_{name}"), "flow_versions", type_="check")
    for name in FLOW_VERSION_CHECKS:
        op.drop_constraint(op.f(f"ck_flow_versions_{name}"), "flow_versions", type_="check")
    op.execute("UPDATE flow_versions SET status = 'in_prod' WHERE status = 'degraded'")
    op.execute(CLEAN_TEST_RUN_0013)
    for name, (definition, _) in FLOW_VERSION_CHECKS.items():
        op.create_check_constraint(op.f(f"ck_flow_versions_{name}"), "flow_versions", definition)
    op.drop_index("ix_flow_versions_one_in_prod", table_name="flow_versions")
    op.create_index(
        "ix_flow_versions_one_in_prod",
        "flow_versions",
        ["flow_id"],
        unique=True,
        postgresql_where=sa.text("status = 'in_prod'"),
    )
    op.drop_constraint(
        op.f("fk_flow_versions_restored_by_users"), "flow_versions", type_="foreignkey"
    )
    for column in reversed(FLOW_VERSION_COLUMNS):
        op.drop_column("flow_versions", column)

    op.execute(SIGNAL_STATS_0012)
    op.drop_index("ix_signals_testing", table_name="signals")
    op.drop_column("signals", "testing")

    op.drop_index("ix_ticket_tags_tag_id_ticket_id", table_name="ticket_tags")
    op.drop_table("ticket_tags")
    op.drop_table("tags")
