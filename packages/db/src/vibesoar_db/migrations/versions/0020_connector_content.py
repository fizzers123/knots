"""CN-001: connectors and actions as versioned content (ADR 0018).

Tables (no business data, so no row level security; the ``/connectors`` routes gate them)
    ``connector_versions``: one version of a connector definition (``connectors/<id>/``):
    its commit, the SHA-256 of the folder's files, the compiled definition (canonical JSON)
    with its SHA-256, the SHA-256 of every script and its test, what changed against PROD
    (reads, actions, owner approval needed) and a status. ``connector_checks``: each
    validation step with its failures (schema paths and test ids). ``connector_test_runs``:
    the guardrail suite, replay tests and script tests (counts and test ids).
    ``connector_scenario_runs``: the generated checks and the author's scenarios in a TEST
    tenant (expectation ids and field names). ``connector_shadow_runs``: the read and plan
    shadow, counts, request names and field names only. ``connector_activations``: the
    switch, the emergency stop and the resume, append-only. ``connector_loads``: what each
    API and worker process loaded.

Integrity (NFR-05, NFR-06, CN-T4, CN-T5, CN-T11, CN-T15, CN-T17)
    ``connector_versions``: the content columns (id, connector, version, origin, commit,
    content hash, author, contributors, commit and sync times) are insert-only, and the
    compiled definition, its hash, the script hashes, the schema version and the three
    change flags are written once (from absent to a value, never changed). ``app_rw`` has
    no UPDATE grant on the content columns at all. A trigger holds the status state machine
    (``vibesoar_contracts.connector_content.CONNECTOR_STATUS_TRANSITIONS``), whoever runs
    it: a retired version returns to PROD only if it was promoted before (a rollback or
    break-glass), ``invalid`` is final, and a promotion, once recorded, never changes.
    CHECKs hold four-eyes (the promoter is not the author, a contributor or the deployer),
    the change work item (an ``SVC-REQ``) from TEST on, at most one version in TEST and one
    in PROD per connector, an action change always needing the owner approval, the baseline
    changing nothing, and no definition for a code-only connector (``cyberark``,
    ``entra-pim``, ``portal``; K3, CG19). Rows are inserted as ``draft``, ``validated`` or
    ``invalid``; only the shipped baseline is inserted ``in_prod``.

    ``connector_checks`` is insert-only for ``app_rw``. Test, scenario and shadow runs take
    their results while running, never after they finished; shadow counts never go down.
    ``connector_activations`` is append-only even for the owner (trigger), so "which
    definition fetched Defender XDR on 2026-11-15 at 10:00" is one query; a resume names
    the stop it ends, and the person who stopped never resumes (K18, trigger).
    ``connector_loads``: only ``last_seen_at`` moves.

People and work items are referenced by value, without foreign keys (as ``config_versions``).

Action runs (CG16)
    ``action_runs.planned_connector_version`` (the version at request and approval),
    ``connector_version``, ``implementation`` (``declarative`` or ``script``) and
    ``content_sha256`` of the version that executed; ``NULL`` means a code connector.
    ``action_runs`` keeps its row level security. ``approvals.subject_type`` gains
    ``connector_version`` (owner approvals, K5).

Value sets are frozen as at this revision: a migration never imports live enums.

``TRIGGERS`` rows are (trigger, timing, table, level, function).

Revision ID: 0020
Revises: 0019 (configuration as versioned content)
"""

from collections.abc import Sequence
from datetime import datetime

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

STATUSES = ("draft", "invalid", "validated", "in_test", "in_prod", "degraded", "retired")
ORIGINS = ("commit", "baseline", "upgrade")
RESTORE = ("allowed", "blocked")
CHECK_KINDS = ("schema", "compile", "kinds", "guardrails", "replay")
TEST_ENVIRONMENTS = ("TEST", "PROD", "CI")
RUN_STATUSES = ("running", "passed", "failed", "error")
SCENARIO_CHECKS = (
    "read_purity",
    "target_confinement",
    "idempotency",
    "error_mapping",
    "author_scenario",
)
SHADOW_KINDS = ("read", "plan")
SHADOW_STATUSES = ("running", "completed", "aborted")
ACTIVATION_KINDS = ("promote", "rollback", "baseline", "upgrade", "break_glass", "stop", "resume")
PROCESS_KINDS = ("api", "worker")
LOAD_STATUSES = ("loaded", "refused")
LOAD_REFUSALS = (
    "hash_mismatch",
    "unreadable",
    "kinds_failed",
    "guardrails_failed",
    "replay_failed",
)
IMPLEMENTATIONS = ("declarative", "script")
CODE_CONNECTORS = ("cyberark", "entra-pim", "portal")
SUBJECT_TYPES_0019 = ("ticket", "action_run", "access_session", "config_version")
SUBJECT_TYPES = (*SUBJECT_TYPES_0019, "connector_version")
TRANSITIONS = {
    "draft": ("validated", "invalid"),
    "invalid": (),
    "validated": ("in_test", "invalid", "retired"),
    "in_test": ("in_prod", "validated", "invalid", "retired"),
    "in_prod": ("degraded", "retired"),
    "degraded": ("retired",),
    "retired": ("in_prod",),
}
"""``CONNECTOR_STATUS_TRANSITIONS`` as at this revision."""

SHA256 = "^[0-9a-f]{64}$"
COMMIT = "^[0-9a-f]{40}([0-9a-f]{24})?$"
CHANGE_ITEM = "^SVC-REQ-[0-9]{4,9}$"
CONNECTOR_ID = "^[a-z][a-z0-9_-]{1,63}$"
PROCESS_INSTANCE = "^[a-z0-9][a-z0-9_.:-]{0,127}$"
COMPILED_STATUSES = ("validated", "in_test", "in_prod", "degraded", "retired")

VERSION_COLUMNS = (
    "status",
    "compiled",
    "compiled_sha256",
    "script_hashes",
    "schema_version",
    "reads_changed",
    "actions_changed",
    "owner_approval_required",
    "deployed_by",
    "deployed_at",
    "change_ticket_id",
    "promoted_by",
    "promoted_at",
    "restored_by",
    "restored_at",
    "degraded_at",
    "restore_previous",
)
"""The only columns of ``connector_versions`` that ``app_rw`` may update."""
TEST_RUN_COLUMNS = (
    "status",
    "finished_at",
    "guardrail_failures",
    "tests_total",
    "tests_passed",
    "tests_failed",
    "failed_test_ids",
    "script_coverage_percent",
)
SCENARIO_RUN_COLUMNS = ("status", "finished_at", "failures")
SHADOW_COLUMNS = (
    "status",
    "ended_at",
    "polls",
    "same_count",
    "changed_count",
    "new_count",
    "missing_count",
    "error_count",
    "changed_fields",
    "plan_runs",
    "plan_same",
    "plan_render_errors",
    "plan_differing",
)
TABLES = (
    "connector_versions",
    "connector_checks",
    "connector_test_runs",
    "connector_scenario_runs",
    "connector_shadow_runs",
    "connector_activations",
    "connector_loads",
)


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=40)


def _transition_sql() -> str:
    pairs = [f"('{a}', '{b}')" for a, targets in TRANSITIONS.items() for b in targets]
    return ", ".join(pairs)


VERSIONS_GUARD = f"""
CREATE FUNCTION connector_versions_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.connector_id IS DISTINCT FROM OLD.connector_id
       OR NEW.version IS DISTINCT FROM OLD.version OR NEW.origin IS DISTINCT FROM OLD.origin
       OR NEW.commit_sha IS DISTINCT FROM OLD.commit_sha
       OR NEW.content_sha256 IS DISTINCT FROM OLD.content_sha256
       OR NEW.author_id IS DISTINCT FROM OLD.author_id
       OR NEW.contributor_ids IS DISTINCT FROM OLD.contributor_ids
       OR NEW.committed_at IS DISTINCT FROM OLD.committed_at
       OR NEW.synced_at IS DISTINCT FROM OLD.synced_at
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'the content of a connector version never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (OLD.compiled IS NOT NULL AND NEW.compiled IS DISTINCT FROM OLD.compiled)
       OR (OLD.compiled_sha256 IS NOT NULL
           AND NEW.compiled_sha256 IS DISTINCT FROM OLD.compiled_sha256)
       OR (OLD.script_hashes IS NOT NULL
           AND NEW.script_hashes IS DISTINCT FROM OLD.script_hashes)
       OR (OLD.schema_version IS NOT NULL
           AND NEW.schema_version IS DISTINCT FROM OLD.schema_version)
       OR (OLD.reads_changed IS NOT NULL
           AND (NEW.reads_changed IS DISTINCT FROM OLD.reads_changed
                OR NEW.actions_changed IS DISTINCT FROM OLD.actions_changed
                OR NEW.owner_approval_required IS DISTINCT FROM OLD.owner_approval_required))
    THEN
        RAISE EXCEPTION 'the compiled definition of a connector version is written once'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.promoted_by IS NOT NULL AND (NEW.promoted_by IS DISTINCT FROM OLD.promoted_by
       OR NEW.promoted_at IS DISTINCT FROM OLD.promoted_at
       OR NEW.restore_previous IS DISTINCT FROM OLD.restore_previous) THEN
        RAISE EXCEPTION 'a recorded promotion never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF (OLD.status::text, NEW.status::text) NOT IN ({_transition_sql()}) THEN
            RAISE EXCEPTION 'a connector version never goes from % to %',
                OLD.status, NEW.status USING ERRCODE = 'check_violation';
        END IF;
        IF OLD.status = 'retired' AND OLD.promoted_at IS NULL
           AND OLD.origin <> 'baseline' THEN
            RAISE EXCEPTION 'only a version that was in PROD returns to PROD'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$
"""

VERSIONS_INSERT = """
CREATE FUNCTION connector_versions_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT (NEW.status IN ('draft', 'validated', 'invalid')
            OR (NEW.origin = 'baseline' AND NEW.status = 'in_prod')) THEN
        RAISE EXCEPTION 'a connector version starts as a draft (or the baseline in PROD)'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.deployed_by IS NOT NULL OR NEW.promoted_by IS NOT NULL
       OR NEW.restored_by IS NOT NULL OR NEW.degraded_at IS NOT NULL
       OR NEW.restore_previous IS NOT NULL THEN
        RAISE EXCEPTION 'a new connector version was never deployed or promoted'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""

TEST_RUN_GUARD = """
CREATE FUNCTION connector_test_runs_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status <> 'running' THEN
        RAISE EXCEPTION 'a finished connector test run never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.version_id IS DISTINCT FROM OLD.version_id
       OR NEW.environment IS DISTINCT FROM OLD.environment
       OR NEW.compiled_sha256 IS DISTINCT FROM OLD.compiled_sha256
       OR NEW.process_instance IS DISTINCT FROM OLD.process_instance
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by
       OR NEW.started_at IS DISTINCT FROM OLD.started_at THEN
        RAISE EXCEPTION 'a connector test run only records its results'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$
"""

SCENARIO_RUN_GUARD = """
CREATE FUNCTION connector_scenario_runs_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status <> 'running' THEN
        RAISE EXCEPTION 'a finished connector scenario run never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.version_id IS DISTINCT FROM OLD.version_id
       OR NEW.commit_sha IS DISTINCT FROM OLD.commit_sha
       OR NEW."check" IS DISTINCT FROM OLD."check"
       OR NEW.scenario_id IS DISTINCT FROM OLD.scenario_id
       OR NEW.scenario_sha256 IS DISTINCT FROM OLD.scenario_sha256
       OR NEW.request_names IS DISTINCT FROM OLD.request_names
       OR NEW.action_ids IS DISTINCT FROM OLD.action_ids
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by
       OR NEW.started_at IS DISTINCT FROM OLD.started_at THEN
        RAISE EXCEPTION 'a connector scenario run only records its results'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$
"""

SHADOW_GUARD = """
CREATE FUNCTION connector_shadow_runs_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status <> 'running' THEN
        RAISE EXCEPTION 'an ended connector shadow run never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.version_id IS DISTINCT FROM OLD.version_id
       OR NEW.prod_version_id IS DISTINCT FROM OLD.prod_version_id
       OR NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.started_at IS DISTINCT FROM OLD.started_at THEN
        RAISE EXCEPTION 'a connector shadow run only records its counts'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.polls < OLD.polls OR NEW.same_count < OLD.same_count
       OR NEW.changed_count < OLD.changed_count OR NEW.new_count < OLD.new_count
       OR NEW.missing_count < OLD.missing_count OR NEW.error_count < OLD.error_count
       OR NEW.plan_runs < OLD.plan_runs OR NEW.plan_same < OLD.plan_same
       OR NEW.plan_render_errors < OLD.plan_render_errors THEN
        RAISE EXCEPTION 'shadow counts never go down' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""

ACTIVATIONS_INSERT = """
CREATE FUNCTION connector_activations_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    stop connector_activations%ROWTYPE;
BEGIN
    IF NEW.kind <> 'resume' THEN
        RETURN NEW;
    END IF;
    SELECT * INTO stop FROM connector_activations WHERE id = NEW.ends_activation_id;
    IF NOT FOUND OR stop.kind <> 'stop' OR stop.connector_id <> NEW.connector_id THEN
        RAISE EXCEPTION 'a resume ends a stop of the same connector'
            USING ERRCODE = 'check_violation';
    END IF;
    IF stop.activated_by = NEW.activated_by THEN
        RAISE EXCEPTION 'who stopped a connector does not resume it'
            USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM connector_activations
               WHERE kind = 'resume' AND ends_activation_id = NEW.ends_activation_id) THEN
        RAISE EXCEPTION 'a stop is resumed once' USING ERRCODE = 'unique_violation';
    END IF;
    RETURN NEW;
END
$$
"""

REJECT_CHANGE = """
CREATE FUNCTION connector_reject_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END
$$
"""

FUNCTIONS = (
    ("connector_versions_guard", VERSIONS_GUARD),
    ("connector_versions_insert", VERSIONS_INSERT),
    ("connector_test_runs_guard", TEST_RUN_GUARD),
    ("connector_scenario_runs_guard", SCENARIO_RUN_GUARD),
    ("connector_shadow_runs_guard", SHADOW_GUARD),
    ("connector_activations_insert", ACTIVATIONS_INSERT),
    ("connector_reject_change", REJECT_CHANGE),
)

TRIGGERS = (
    (
        "connector_versions_guard",
        "BEFORE UPDATE",
        "connector_versions",
        "ROW",
        "connector_versions_guard",
    ),
    (
        "connector_versions_insert",
        "BEFORE INSERT",
        "connector_versions",
        "ROW",
        "connector_versions_insert",
    ),
    (
        "connector_test_runs_guard",
        "BEFORE UPDATE",
        "connector_test_runs",
        "ROW",
        "connector_test_runs_guard",
    ),
    (
        "connector_scenario_runs_guard",
        "BEFORE UPDATE",
        "connector_scenario_runs",
        "ROW",
        "connector_scenario_runs_guard",
    ),
    (
        "connector_shadow_runs_guard",
        "BEFORE UPDATE",
        "connector_shadow_runs",
        "ROW",
        "connector_shadow_runs_guard",
    ),
    (
        "connector_activations_insert",
        "BEFORE INSERT",
        "connector_activations",
        "ROW",
        "connector_activations_insert",
    ),
    (
        "connector_activations_append_only",
        "BEFORE UPDATE OR DELETE",
        "connector_activations",
        "ROW",
        "connector_reject_change",
    ),
    (
        "connector_activations_no_truncate",
        "BEFORE TRUNCATE",
        "connector_activations",
        "STATEMENT",
        "connector_reject_change",
    ),
)


def _version_fk(column: str, table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [column], ["connector_versions.id"], name=op.f(f"fk_{table}_{column}_connector_versions")
    )


def _array(name: str, length: int) -> sa.Column[list[str]]:
    return sa.Column(
        name,
        postgresql.ARRAY(sa.String(length=length)),
        server_default=sa.text("'{}'::varchar[]"),
        nullable=False,
    )


def _count(name: str) -> sa.Column[int]:
    return sa.Column(name, sa.BigInteger(), server_default=sa.text("0"), nullable=False)


def _now(name: str) -> sa.Column[datetime]:
    return sa.Column(
        name, sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def _connector_versions() -> None:
    op.create_table(
        "connector_versions",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("connector_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column(
            "origin",
            _enum("connector_version_origin", *ORIGINS),
            server_default="commit",
            nullable=False,
        ),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("compiled", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("compiled_sha256", sa.String(length=64), nullable=True),
        sa.Column("script_hashes", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("schema_version", sa.Integer(), nullable=True),
        sa.Column("reads_changed", sa.Boolean(), nullable=True),
        sa.Column("actions_changed", sa.Boolean(), nullable=True),
        sa.Column("owner_approval_required", sa.Boolean(), nullable=True),
        sa.Column("status", _enum("connector_version_status", *STATUSES), nullable=False),
        sa.Column("author_id", sa.String(length=64), nullable=False),
        _array("contributor_ids", 64),
        sa.Column("committed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("synced_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("deployed_by", sa.String(length=64), nullable=True),
        sa.Column("deployed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("change_ticket_id", sa.String(length=32), nullable=True),
        sa.Column("promoted_by", sa.String(length=64), nullable=True),
        sa.Column("promoted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("restored_by", sa.String(length=64), nullable=True),
        sa.Column("restored_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("degraded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("restore_previous", _enum("connector_restore_previous", *RESTORE), nullable=True),
        _now("created_at"),
        sa.CheckConstraint(
            f"connector_id ~ '{CONNECTOR_ID}'", name=op.f("ck_connector_versions_connector_id_slug")
        ),
        sa.CheckConstraint(
            f"connector_id NOT IN ({_in(CODE_CONNECTORS)})",
            name=op.f("ck_connector_versions_not_a_code_connector"),
        ),
        sa.CheckConstraint("version >= 1", name=op.f("ck_connector_versions_version_positive")),
        sa.CheckConstraint(
            f"commit_sha ~ '{COMMIT}'", name=op.f("ck_connector_versions_commit_sha_hex")
        ),
        sa.CheckConstraint(
            "(origin = 'baseline') = (commit_sha IS NULL)",
            name=op.f("ck_connector_versions_commit_unless_baseline"),
        ),
        sa.CheckConstraint(
            f"content_sha256 ~ '{SHA256}'", name=op.f("ck_connector_versions_content_sha256_hex")
        ),
        sa.CheckConstraint(
            f"compiled_sha256 ~ '{SHA256}'",
            name=op.f("ck_connector_versions_compiled_sha256_hex"),
        ),
        sa.CheckConstraint(
            "(compiled IS NULL) = (compiled_sha256 IS NULL) "
            "AND (compiled IS NULL) = (schema_version IS NULL) "
            "AND (compiled IS NULL) = (script_hashes IS NULL)",
            name=op.f("ck_connector_versions_compiled_together"),
        ),
        sa.CheckConstraint(
            "script_hashes IS NULL OR jsonb_typeof(script_hashes) = 'array'",
            name=op.f("ck_connector_versions_script_hashes_list"),
        ),
        sa.CheckConstraint(
            f"status NOT IN ({_in(COMPILED_STATUSES)}) OR compiled IS NOT NULL",
            name=op.f("ck_connector_versions_compiled_when_valid"),
        ),
        sa.CheckConstraint(
            "status <> 'draft' OR compiled IS NULL",
            name=op.f("ck_connector_versions_draft_not_compiled"),
        ),
        sa.CheckConstraint(
            "schema_version IS NULL OR schema_version >= 1",
            name=op.f("ck_connector_versions_schema_version_positive"),
        ),
        sa.CheckConstraint(
            "(reads_changed IS NULL) = (actions_changed IS NULL) "
            "AND (reads_changed IS NULL) = (owner_approval_required IS NULL)",
            name=op.f("ck_connector_versions_changes_together"),
        ),
        sa.CheckConstraint(
            "reads_changed IS NULL OR compiled IS NOT NULL",
            name=op.f("ck_connector_versions_changes_after_compile"),
        ),
        sa.CheckConstraint(
            "actions_changed IS NOT TRUE OR owner_approval_required",
            name=op.f("ck_connector_versions_action_change_needs_owner"),
        ),
        sa.CheckConstraint(
            "origin <> 'baseline' OR (reads_changed IS NOT TRUE AND actions_changed IS NOT TRUE "
            "AND owner_approval_required IS NOT TRUE)",
            name=op.f("ck_connector_versions_baseline_changes_nothing"),
        ),
        sa.CheckConstraint(
            f"change_ticket_id ~ '{CHANGE_ITEM}'",
            name=op.f("ck_connector_versions_change_item_is_service_request"),
        ),
        sa.CheckConstraint(
            "(deployed_by IS NULL) = (deployed_at IS NULL)",
            name=op.f("ck_connector_versions_deployed_together"),
        ),
        sa.CheckConstraint(
            "(promoted_by IS NULL) = (promoted_at IS NULL)",
            name=op.f("ck_connector_versions_promoted_together"),
        ),
        sa.CheckConstraint(
            "(restored_by IS NULL) = (restored_at IS NULL)",
            name=op.f("ck_connector_versions_restored_together"),
        ),
        sa.CheckConstraint(
            "promoted_by IS NULL OR (promoted_by <> author_id "
            "AND promoted_by IS DISTINCT FROM deployed_by "
            "AND NOT (promoted_by = ANY (contributor_ids)))",
            name=op.f("ck_connector_versions_four_eyes"),
        ),
        sa.CheckConstraint(
            "origin = 'baseline' OR status NOT IN ('in_test', 'in_prod', 'degraded') "
            "OR (deployed_by IS NOT NULL AND change_ticket_id IS NOT NULL)",
            name=op.f("ck_connector_versions_deployed_with_change_item"),
        ),
        sa.CheckConstraint(
            "origin = 'baseline' OR status NOT IN ('in_prod', 'degraded') "
            "OR promoted_by IS NOT NULL",
            name=op.f("ck_connector_versions_prod_names_promoter"),
        ),
        sa.CheckConstraint(
            "origin <> 'baseline' OR (promoted_by IS NULL AND deployed_by IS NULL)",
            name=op.f("ck_connector_versions_baseline_activated_by_knots"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('draft', 'invalid', 'validated', 'in_test') "
            "OR (promoted_by IS NULL AND restore_previous IS NULL)",
            name=op.f("ck_connector_versions_promoted_only_to_prod"),
        ),
        sa.CheckConstraint(
            "restore_previous IS NULL OR promoted_by IS NOT NULL",
            name=op.f("ck_connector_versions_restore_recorded_at_promotion"),
        ),
        sa.CheckConstraint(
            "status <> 'degraded' OR degraded_at IS NOT NULL",
            name=op.f("ck_connector_versions_degraded_names_time"),
        ),
        sa.CheckConstraint(
            "degraded_at IS NULL OR status IN ('degraded', 'retired')",
            name=op.f("ck_connector_versions_degraded_only_after"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_connector_versions")),
        sa.UniqueConstraint(
            "connector_id", "version", name=op.f("uq_connector_versions_connector_id_version")
        ),
        sa.UniqueConstraint(
            "connector_id",
            "commit_sha",
            name=op.f("uq_connector_versions_connector_id_commit_sha"),
        ),
    )
    op.create_index(
        "ix_connector_versions_one_in_test",
        "connector_versions",
        ["connector_id"],
        unique=True,
        postgresql_where=sa.text("status = 'in_test'"),
    )
    op.create_index(
        "ix_connector_versions_one_in_prod",
        "connector_versions",
        ["connector_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('in_prod', 'degraded')"),
    )
    op.create_index(
        "ix_connector_versions_connector_status", "connector_versions", ["connector_id", "status"]
    )


def _checks_and_tests() -> None:
    op.create_table(
        "connector_checks",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("kind", _enum("connector_check_kind", *CHECK_KINDS), nullable=False),
        sa.Column("passed", sa.Boolean(), nullable=False),
        sa.Column("compiled_sha256", sa.String(length=64), nullable=True),
        sa.Column(
            "failures",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("failure_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        _now("checked_at"),
        sa.CheckConstraint(
            "passed = (failure_count = 0)",
            name=op.f("ck_connector_checks_passed_without_failures"),
        ),
        sa.CheckConstraint(
            "failure_count >= 0", name=op.f("ck_connector_checks_failure_count_positive")
        ),
        sa.CheckConstraint(
            f"compiled_sha256 ~ '{SHA256}'", name=op.f("ck_connector_checks_compiled_sha256_hex")
        ),
        sa.CheckConstraint(
            "kind IN ('schema', 'compile') OR compiled_sha256 IS NOT NULL",
            name=op.f("ck_connector_checks_names_compiled"),
        ),
        _version_fk("version_id", "connector_checks"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_connector_checks")),
    )
    op.create_index("ix_connector_checks_version", "connector_checks", ["version_id", "checked_at"])

    op.create_table(
        "connector_test_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column(
            "environment",
            _enum("connector_test_environment", *TEST_ENVIRONMENTS),
            nullable=False,
        ),
        sa.Column("status", _enum("connector_test_run_status", *RUN_STATUSES), nullable=False),
        sa.Column("compiled_sha256", sa.String(length=64), nullable=False),
        sa.Column("process_instance", sa.String(length=128), nullable=True),
        sa.Column("requested_by", sa.String(length=64), nullable=True),
        sa.Column("guardrail_failures", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("tests_total", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("tests_passed", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("tests_failed", sa.Integer(), server_default=sa.text("0"), nullable=False),
        _array("failed_test_ids", 128),
        sa.Column("script_coverage_percent", sa.Float(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(status = 'running') = (finished_at IS NULL)",
            name=op.f("ck_connector_test_runs_finished_when_done"),
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at",
            name=op.f("ck_connector_test_runs_finished_after_start"),
        ),
        sa.CheckConstraint(
            "guardrail_failures >= 0 AND tests_passed >= 0 AND tests_failed >= 0 "
            "AND tests_passed + tests_failed <= tests_total",
            name=op.f("ck_connector_test_runs_counts"),
        ),
        sa.CheckConstraint(
            "script_coverage_percent IS NULL "
            "OR (script_coverage_percent >= 0 AND script_coverage_percent <= 100)",
            name=op.f("ck_connector_test_runs_coverage_percent"),
        ),
        sa.CheckConstraint(
            "status <> 'passed' OR (guardrail_failures = 0 AND tests_failed = 0 "
            "AND (script_coverage_percent IS NULL OR script_coverage_percent = 100))",
            name=op.f("ck_connector_test_runs_passed_is_clean"),
        ),
        sa.CheckConstraint(
            "(environment = 'PROD') = (process_instance IS NOT NULL)",
            name=op.f("ck_connector_test_runs_load_names_process"),
        ),
        sa.CheckConstraint(
            f"compiled_sha256 ~ '{SHA256}'",
            name=op.f("ck_connector_test_runs_compiled_sha256_hex"),
        ),
        _version_fk("version_id", "connector_test_runs"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_connector_test_runs")),
    )
    op.create_index(
        "ix_connector_test_runs_version", "connector_test_runs", ["version_id", "started_at"]
    )

    op.create_table(
        "connector_scenario_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("commit_sha", sa.String(length=64), nullable=False),
        sa.Column("check", _enum("connector_scenario_check", *SCENARIO_CHECKS), nullable=False),
        sa.Column("scenario_id", sa.String(length=100), nullable=True),
        sa.Column("scenario_sha256", sa.String(length=64), nullable=True),
        _array("request_names", 64),
        _array("action_ids", 64),
        sa.Column("status", _enum("connector_scenario_run_status", *RUN_STATUSES), nullable=False),
        sa.Column(
            "failures",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(status = 'running') = (finished_at IS NULL)",
            name=op.f("ck_connector_scenario_runs_finished_when_done"),
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at",
            name=op.f("ck_connector_scenario_runs_finished_after_start"),
        ),
        sa.CheckConstraint(
            "(\"check\" = 'author_scenario') = (scenario_id IS NOT NULL) "
            "AND (scenario_id IS NULL) = (scenario_sha256 IS NULL)",
            name=op.f("ck_connector_scenario_runs_author_names_scenario"),
        ),
        sa.CheckConstraint(
            f"commit_sha ~ '{COMMIT}' AND scenario_sha256 ~ '{SHA256}'",
            name=op.f("ck_connector_scenario_runs_hashes_hex"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(failures) = 'array' AND (status <> 'passed' OR failures = '[]'::jsonb) "
            "AND (status <> 'failed' OR failures <> '[]'::jsonb)",
            name=op.f("ck_connector_scenario_runs_failures_match_status"),
        ),
        _version_fk("version_id", "connector_scenario_runs"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_connector_scenario_runs")),
    )
    op.create_index(
        "ix_connector_scenario_runs_version",
        "connector_scenario_runs",
        ["version_id", "started_at"],
    )


def _shadow() -> None:
    op.create_table(
        "connector_shadow_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("prod_version_id", sa.Uuid(), nullable=False),
        sa.Column("kind", _enum("connector_shadow_kind", *SHADOW_KINDS), nullable=False),
        sa.Column("status", _enum("connector_shadow_status", *SHADOW_STATUSES), nullable=False),
        _count("polls"),
        _count("same_count"),
        _count("changed_count"),
        _count("new_count"),
        _count("missing_count"),
        _count("error_count"),
        _array("changed_fields", 64),
        _count("plan_runs"),
        _count("plan_same"),
        _count("plan_render_errors"),
        sa.Column(
            "plan_differing",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(status = 'running') = (ended_at IS NULL)",
            name=op.f("ck_connector_shadow_runs_ended_when_done"),
        ),
        sa.CheckConstraint(
            "ended_at IS NULL OR ended_at >= started_at",
            name=op.f("ck_connector_shadow_runs_ended_after_start"),
        ),
        sa.CheckConstraint(
            "version_id <> prod_version_id",
            name=op.f("ck_connector_shadow_runs_against_another_version"),
        ),
        sa.CheckConstraint(
            "polls >= 0 AND same_count >= 0 AND changed_count >= 0 AND new_count >= 0 "
            "AND missing_count >= 0 AND error_count >= 0 AND plan_runs >= 0 AND plan_same >= 0 "
            "AND plan_render_errors >= 0 AND plan_same + plan_render_errors <= plan_runs",
            name=op.f("ck_connector_shadow_runs_counts"),
        ),
        sa.CheckConstraint(
            "kind = 'read' OR (polls = 0 AND same_count = 0 AND changed_count = 0 "
            "AND new_count = 0 AND missing_count = 0 AND error_count = 0 "
            "AND changed_fields = '{}')",
            name=op.f("ck_connector_shadow_runs_read_counts_for_read"),
        ),
        sa.CheckConstraint(
            "kind = 'plan' OR (plan_runs = 0 AND plan_same = 0 AND plan_render_errors = 0 "
            "AND plan_differing = '[]'::jsonb)",
            name=op.f("ck_connector_shadow_runs_plan_counts_for_plan"),
        ),
        _version_fk("version_id", "connector_shadow_runs"),
        sa.ForeignKeyConstraint(
            ["prod_version_id"],
            ["connector_versions.id"],
            name="fk_connector_shadow_runs_prod_version_id",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_connector_shadow_runs")),
    )
    op.create_index(
        "ix_connector_shadow_runs_version", "connector_shadow_runs", ["version_id", "started_at"]
    )


def _switch() -> None:
    op.create_table(
        "connector_activations",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("connector_id", sa.String(length=64), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("from_version_id", sa.Uuid(), nullable=True),
        sa.Column("kind", _enum("connector_activation_kind", *ACTIVATION_KINDS), nullable=False),
        sa.Column("ends_activation_id", sa.Uuid(), nullable=True),
        sa.Column("activated_by", sa.String(length=64), nullable=False),
        _now("activated_at"),
        sa.Column("reason", sa.String(length=2000), nullable=True),
        sa.CheckConstraint(
            f"connector_id ~ '{CONNECTOR_ID}'",
            name=op.f("ck_connector_activations_connector_id_slug"),
        ),
        sa.CheckConstraint(
            "(kind IN ('baseline', 'stop', 'resume')) = (from_version_id IS NULL)",
            name=op.f("ck_connector_activations_switch_names_previous"),
        ),
        sa.CheckConstraint(
            "from_version_id IS NULL OR from_version_id <> version_id",
            name=op.f("ck_connector_activations_switches"),
        ),
        sa.CheckConstraint(
            "(kind = 'resume') = (ends_activation_id IS NOT NULL)",
            name=op.f("ck_connector_activations_resume_ends_a_stop"),
        ),
        sa.CheckConstraint(
            "kind NOT IN ('stop', 'resume', 'break_glass') OR coalesce(length(reason), 0) > 0",
            name=op.f("ck_connector_activations_reason_when_required"),
        ),
        _version_fk("version_id", "connector_activations"),
        sa.ForeignKeyConstraint(
            ["from_version_id"],
            ["connector_versions.id"],
            name="fk_connector_activations_from_version_id",
        ),
        sa.ForeignKeyConstraint(
            ["ends_activation_id"],
            ["connector_activations.id"],
            name="fk_connector_activations_ends_activation_id",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_connector_activations")),
    )
    op.create_index(
        "ix_connector_activations_connector_activated_at",
        "connector_activations",
        ["connector_id", "activated_at"],
    )

    op.create_table(
        "connector_loads",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("process_instance", sa.String(length=128), nullable=False),
        sa.Column("process_kind", _enum("connector_process_kind", *PROCESS_KINDS), nullable=False),
        sa.Column("connector_id", sa.String(length=64), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("status", _enum("connector_load_status", *LOAD_STATUSES), nullable=False),
        sa.Column("refusal", _enum("connector_load_refusal", *LOAD_REFUSALS), nullable=True),
        sa.Column("loaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "(status = 'refused') = (refusal IS NOT NULL)",
            name=op.f("ck_connector_loads_refusal_when_refused"),
        ),
        sa.CheckConstraint(
            "last_seen_at >= loaded_at", name=op.f("ck_connector_loads_seen_after_load")
        ),
        sa.CheckConstraint(
            f"process_instance ~ '{PROCESS_INSTANCE}'",
            name=op.f("ck_connector_loads_process_instance_format"),
        ),
        _version_fk("version_id", "connector_loads"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_connector_loads")),
        sa.UniqueConstraint(
            "process_instance",
            "connector_id",
            "version_id",
            name=op.f("uq_connector_loads_process_instance_connector_id_version_id"),
        ),
    )
    op.create_index(
        "ix_connector_loads_connector_version", "connector_loads", ["connector_id", "version_id"]
    )


def _columns() -> None:
    op.add_column(
        "action_runs", sa.Column("planned_connector_version", sa.Integer(), nullable=True)
    )
    op.add_column("action_runs", sa.Column("connector_version", sa.Integer(), nullable=True))
    op.add_column(
        "action_runs",
        sa.Column(
            "implementation", _enum("connector_implementation", *IMPLEMENTATIONS), nullable=True
        ),
    )
    op.add_column("action_runs", sa.Column("content_sha256", sa.String(length=64), nullable=True))
    op.create_check_constraint(
        op.f("ck_action_runs_connector_versions_positive"),
        "action_runs",
        "(planned_connector_version IS NULL OR planned_connector_version >= 1) "
        "AND (connector_version IS NULL OR connector_version >= 1)",
    )
    op.create_check_constraint(
        op.f("ck_action_runs_content_sha256_hex"),
        "action_runs",
        f"content_sha256 ~ '{SHA256}'",
    )
    op.create_check_constraint(
        op.f("ck_action_runs_executed_version_recorded"),
        "action_runs",
        "(connector_version IS NULL) = (content_sha256 IS NULL) "
        "AND (connector_version IS NULL OR implementation IS NOT NULL)",
    )
    op.drop_constraint(op.f("ck_approvals_approval_subject_type"), "approvals", type_="check")
    op.create_check_constraint(
        op.f("ck_approvals_approval_subject_type"),
        "approvals",
        f"subject_type IN ({_in(SUBJECT_TYPES)})",
    )


def upgrade() -> None:
    _connector_versions()
    _checks_and_tests()
    _shadow()
    _switch()
    _columns()
    for _name, function in FUNCTIONS:
        op.execute(function)
    for trigger, when, table, level, function in TRIGGERS:
        op.execute(
            f"CREATE TRIGGER {trigger} {when} ON {table} "
            f"FOR EACH {level} EXECUTE FUNCTION {function}()"
        )

    for table in TABLES:
        op.execute(f"GRANT SELECT, INSERT ON {table} TO app_rw")
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {table} FROM app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(VERSION_COLUMNS)}) ON connector_versions TO app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(TEST_RUN_COLUMNS)}) ON connector_test_runs TO app_rw")
    op.execute(
        f"GRANT UPDATE ({', '.join(SCENARIO_RUN_COLUMNS)}) ON connector_scenario_runs TO app_rw"
    )
    op.execute(f"GRANT UPDATE ({', '.join(SHADOW_COLUMNS)}) ON connector_shadow_runs TO app_rw")
    op.execute("GRANT UPDATE (last_seen_at) ON connector_loads TO app_rw")


def downgrade() -> None:
    op.execute("DELETE FROM approvals WHERE subject_type = 'connector_version'")
    op.drop_constraint(op.f("ck_approvals_approval_subject_type"), "approvals", type_="check")
    op.create_check_constraint(
        op.f("ck_approvals_approval_subject_type"),
        "approvals",
        f"subject_type IN ({_in(SUBJECT_TYPES_0019)})",
    )
    for constraint in (
        "ck_action_runs_executed_version_recorded",
        "ck_action_runs_content_sha256_hex",
        "ck_action_runs_connector_versions_positive",
    ):
        op.drop_constraint(op.f(constraint), "action_runs", type_="check")
    for column in ("content_sha256", "implementation", "connector_version"):
        op.drop_column("action_runs", column)
    op.drop_column("action_runs", "planned_connector_version")
    for table in reversed(TABLES):
        op.drop_table(table)
    for name, _function in reversed(FUNCTIONS):
        op.execute(f"DROP FUNCTION IF EXISTS {name}()")
