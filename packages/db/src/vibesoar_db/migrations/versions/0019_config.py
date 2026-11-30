"""CF-001: configuration as versioned content, RBAC first (ADR 0017).

Tables (no business data, so no row level security; the ``/config`` routes gate them)
    ``config_versions``: one version of a domain (``rbac`` first): its commit, the SHA-256
    of the domain's files, the compiled value (canonical JSON) with its SHA-256, and a
    status. ``config_checks``: each validation step with its failures (schema paths and
    case ids). ``access_test_runs``: runs of the guardrail suite and the access suite
    (counts and case ids). ``config_shadow_evaluations``: the candidate next to PROD,
    counts only. ``access_impacts``: what changes for whom, with its SHA-256.
    ``config_activations``: the switch, append-only. ``config_loads``: what each API and
    worker process loaded.

Integrity (NFR-05, NFR-06, CF-T7)
    ``config_versions``: the content columns (id, domain, version, origin, commit, content
    hash, author, contributors, commit and sync times) are insert-only, and the compiled
    value, its hash and its schema version are written once (from absent to a value, never
    changed). ``app_rw`` has no UPDATE grant on the content columns at all. A trigger
    holds the status state machine (``vibesoar_contracts.config.CONFIG_STATUS_TRANSITIONS``),
    whoever runs it: a retired version returns to PROD only if it was promoted before (a
    rollback or break-glass), ``invalid`` is final, and a promotion, once recorded, never
    changes. CHECKs hold four-eyes (the promoter is not the author, a contributor or the
    deployer), the change work item (an ``SVC-REQ``) from TEST on, and at most one version
    in TEST and one in PROD per domain. Rows are inserted as ``draft``, ``validated`` or
    ``invalid``; only the shipped baseline is inserted ``in_prod``.

    ``config_checks`` and ``access_impacts`` are insert-only for ``app_rw``.
    ``access_test_runs`` and ``config_shadow_evaluations`` take their results while
    running, never after they finished; shadow counts never go down.
    ``config_activations`` is append-only even for the owner (trigger), so "which rules
    were in force at 10:00" is one query. ``config_loads``: only ``last_seen_at`` moves.

People and work items are referenced by value, without foreign keys (as ``decisions``):
the baseline's author is KNOTS itself, and a version is an audit fact that outlives any
directory cleanup.

Directory facts (C12, impact report)
    ``users.clearance``, ``users.group_ids`` and ``users.groups_synced_at``, written from
    validated ID tokens like ``users.roles`` (RA-15). ``NULL`` / empty: never synced.

Approvals in flight (CF-T13)
    ``tickets.policy_version`` and ``action_runs.policy_version``: the RBAC version in force
    when the item entered ``waiting_for_approval``. ``approvals.subject_type`` gains
    ``config_version`` (owner approvals, C1).

Value sets are frozen as at this revision: a migration never imports live enums.

``TRIGGERS`` rows are (trigger, timing, table, level, function).

Revision ID: 0019
Revises: 0018 (topology counts)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DOMAINS = ("rbac",)
STATUSES = ("draft", "invalid", "validated", "in_test", "in_prod", "degraded", "retired")
ORIGINS = ("commit", "baseline", "upgrade")
RESTORE = ("allowed", "blocked")
CHECK_KINDS = ("schema", "compile", "guardrails", "access_suite")
TEST_ENVIRONMENTS = ("TEST", "PROD", "CI")
TEST_STATUSES = ("running", "passed", "failed", "error")
SHADOW_STATUSES = ("running", "completed", "aborted")
ACTIVATION_KINDS = ("promote", "rollback", "baseline", "upgrade", "break_glass")
PROCESS_KINDS = ("api", "worker")
LOAD_STATUSES = ("loaded", "refused")
LOAD_REFUSALS = ("hash_mismatch", "unreadable", "guardrails_failed", "access_suite_failed")
CLASSIFICATIONS = ("internal", "confidential", "cid")
SUBJECT_TYPES_0001 = ("ticket", "action_run", "access_session")
SUBJECT_TYPES = (*SUBJECT_TYPES_0001, "config_version")
TRANSITIONS = {
    "draft": ("validated", "invalid"),
    "invalid": (),
    "validated": ("in_test", "invalid", "retired"),
    "in_test": ("in_prod", "validated", "invalid", "retired"),
    "in_prod": ("degraded", "retired"),
    "degraded": ("retired",),
    "retired": ("in_prod",),
}
"""``CONFIG_STATUS_TRANSITIONS`` as at this revision."""

SHA256 = "^[0-9a-f]{64}$"
COMMIT = "^[0-9a-f]{40}([0-9a-f]{24})?$"
CHANGE_ITEM = "^SVC-REQ-[0-9]{4,9}$"
POLICY_VERSION = "^[a-z0-9][a-z0-9:@._-]{0,63}$"
COMPILED_STATUSES = ("validated", "in_test", "in_prod", "degraded", "retired")

VERSION_COLUMNS = (
    "status",
    "compiled",
    "compiled_sha256",
    "schema_version",
    "deployed_by",
    "deployed_at",
    "change_ticket_id",
    "promoted_by",
    "promoted_at",
    "restored_by",
    "restored_at",
    "degraded_at",
    "wider",
    "narrower",
    "emergency",
    "restore_previous",
)
"""The only columns of ``config_versions`` that ``app_rw`` may update."""
TEST_RUN_COLUMNS = (
    "status",
    "finished_at",
    "guardrail_decisions",
    "guardrail_failures",
    "cases_total",
    "cases_passed",
    "cases_failed",
    "failed_case_ids",
    "removed_case_ids",
    "changed_case_ids",
)
SHADOW_COLUMNS = ("status", "ended_at", "same", "newly_allowed", "newly_denied", "breakdown")
APPEND_ONLY = ("config_checks", "access_impacts", "config_activations")


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=40)


def _transition_sql() -> str:
    pairs = [f"('{a}', '{b}')" for a, targets in TRANSITIONS.items() for b in targets]
    return ", ".join(pairs)


VERSIONS_GUARD = f"""
CREATE FUNCTION config_versions_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.domain IS DISTINCT FROM OLD.domain
       OR NEW.version IS DISTINCT FROM OLD.version OR NEW.origin IS DISTINCT FROM OLD.origin
       OR NEW.commit_sha IS DISTINCT FROM OLD.commit_sha
       OR NEW.content_sha256 IS DISTINCT FROM OLD.content_sha256
       OR NEW.author_id IS DISTINCT FROM OLD.author_id
       OR NEW.contributor_ids IS DISTINCT FROM OLD.contributor_ids
       OR NEW.committed_at IS DISTINCT FROM OLD.committed_at
       OR NEW.synced_at IS DISTINCT FROM OLD.synced_at
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'the content of a configuration version never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (OLD.compiled IS NOT NULL AND NEW.compiled IS DISTINCT FROM OLD.compiled)
       OR (OLD.compiled_sha256 IS NOT NULL
           AND NEW.compiled_sha256 IS DISTINCT FROM OLD.compiled_sha256)
       OR (OLD.schema_version IS NOT NULL
           AND NEW.schema_version IS DISTINCT FROM OLD.schema_version) THEN
        RAISE EXCEPTION 'the compiled value of a configuration version is written once'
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
            RAISE EXCEPTION 'a configuration version never goes from % to %',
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
CREATE FUNCTION config_versions_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT (NEW.status IN ('draft', 'validated', 'invalid')
            OR (NEW.origin = 'baseline' AND NEW.status = 'in_prod')) THEN
        RAISE EXCEPTION 'a configuration version starts as a draft (or the baseline in PROD)'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.deployed_by IS NOT NULL OR NEW.promoted_by IS NOT NULL
       OR NEW.restored_by IS NOT NULL OR NEW.degraded_at IS NOT NULL
       OR NEW.restore_previous IS NOT NULL OR NEW.emergency THEN
        RAISE EXCEPTION 'a new configuration version was never deployed or promoted'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""

TEST_RUN_GUARD = """
CREATE FUNCTION access_test_runs_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status <> 'running' THEN
        RAISE EXCEPTION 'a finished access test run never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.version_id IS DISTINCT FROM OLD.version_id
       OR NEW.environment IS DISTINCT FROM OLD.environment
       OR NEW.compiled_sha256 IS DISTINCT FROM OLD.compiled_sha256
       OR NEW.suite_sha256 IS DISTINCT FROM OLD.suite_sha256
       OR NEW.process_instance IS DISTINCT FROM OLD.process_instance
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by
       OR NEW.started_at IS DISTINCT FROM OLD.started_at THEN
        RAISE EXCEPTION 'an access test run only records its results'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$
"""

SHADOW_GUARD = """
CREATE FUNCTION config_shadow_evaluations_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status <> 'running' THEN
        RAISE EXCEPTION 'an ended shadow evaluation never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.version_id IS DISTINCT FROM OLD.version_id
       OR NEW.prod_version_id IS DISTINCT FROM OLD.prod_version_id
       OR NEW.started_at IS DISTINCT FROM OLD.started_at THEN
        RAISE EXCEPTION 'a shadow evaluation only records its counts'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.same < OLD.same OR NEW.newly_allowed < OLD.newly_allowed
       OR NEW.newly_denied < OLD.newly_denied THEN
        RAISE EXCEPTION 'shadow counts never go down' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""

REJECT_CHANGE = """
CREATE FUNCTION config_reject_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END
$$
"""

TRIGGERS = (
    ("config_versions_guard", "BEFORE UPDATE", "config_versions", "ROW", "config_versions_guard"),
    (
        "config_versions_insert",
        "BEFORE INSERT",
        "config_versions",
        "ROW",
        "config_versions_insert",
    ),
    (
        "access_test_runs_guard",
        "BEFORE UPDATE",
        "access_test_runs",
        "ROW",
        "access_test_runs_guard",
    ),
    (
        "config_shadow_evaluations_guard",
        "BEFORE UPDATE",
        "config_shadow_evaluations",
        "ROW",
        "config_shadow_evaluations_guard",
    ),
    (
        "config_activations_append_only",
        "BEFORE UPDATE OR DELETE",
        "config_activations",
        "ROW",
        "config_reject_change",
    ),
    (
        "config_activations_no_truncate",
        "BEFORE TRUNCATE",
        "config_activations",
        "STATEMENT",
        "config_reject_change",
    ),
)


def _version_fk(column: str, table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [column], ["config_versions.id"], name=op.f(f"fk_{table}_{column}_config_versions")
    )


def _config_versions() -> None:
    op.create_table(
        "config_versions",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("domain", _enum("config_domain", *DOMAINS), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column(
            "origin",
            _enum("config_version_origin", *ORIGINS),
            server_default="commit",
            nullable=False,
        ),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("compiled", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("compiled_sha256", sa.String(length=64), nullable=True),
        sa.Column("schema_version", sa.Integer(), nullable=True),
        sa.Column("status", _enum("config_version_status", *STATUSES), nullable=False),
        sa.Column("author_id", sa.String(length=64), nullable=False),
        sa.Column(
            "contributor_ids",
            postgresql.ARRAY(sa.String(length=64)),
            server_default=sa.text("'{}'::varchar[]"),
            nullable=False,
        ),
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
        sa.Column("wider", sa.Boolean(), nullable=True),
        sa.Column("narrower", sa.Boolean(), nullable=True),
        sa.Column("emergency", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("restore_previous", _enum("config_restore_previous", *RESTORE), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("version >= 1", name=op.f("ck_config_versions_version_positive")),
        sa.CheckConstraint(
            f"commit_sha ~ '{COMMIT}'", name=op.f("ck_config_versions_commit_sha_hex")
        ),
        sa.CheckConstraint(
            "(origin = 'baseline') = (commit_sha IS NULL)",
            name=op.f("ck_config_versions_commit_unless_baseline"),
        ),
        sa.CheckConstraint(
            f"content_sha256 ~ '{SHA256}'", name=op.f("ck_config_versions_content_sha256_hex")
        ),
        sa.CheckConstraint(
            f"compiled_sha256 ~ '{SHA256}'", name=op.f("ck_config_versions_compiled_sha256_hex")
        ),
        sa.CheckConstraint(
            "(compiled IS NULL) = (compiled_sha256 IS NULL) "
            "AND (compiled IS NULL) = (schema_version IS NULL)",
            name=op.f("ck_config_versions_compiled_together"),
        ),
        sa.CheckConstraint(
            f"status NOT IN ({_in(COMPILED_STATUSES)}) OR compiled IS NOT NULL",
            name=op.f("ck_config_versions_compiled_when_valid"),
        ),
        sa.CheckConstraint(
            "status <> 'draft' OR compiled IS NULL",
            name=op.f("ck_config_versions_draft_not_compiled"),
        ),
        sa.CheckConstraint(
            "schema_version IS NULL OR schema_version >= 1",
            name=op.f("ck_config_versions_schema_version_positive"),
        ),
        sa.CheckConstraint(
            f"change_ticket_id ~ '{CHANGE_ITEM}'",
            name=op.f("ck_config_versions_change_item_is_service_request"),
        ),
        sa.CheckConstraint(
            "(deployed_by IS NULL) = (deployed_at IS NULL)",
            name=op.f("ck_config_versions_deployed_together"),
        ),
        sa.CheckConstraint(
            "(promoted_by IS NULL) = (promoted_at IS NULL)",
            name=op.f("ck_config_versions_promoted_together"),
        ),
        sa.CheckConstraint(
            "(restored_by IS NULL) = (restored_at IS NULL)",
            name=op.f("ck_config_versions_restored_together"),
        ),
        sa.CheckConstraint(
            "(wider IS NULL) = (narrower IS NULL)", name=op.f("ck_config_versions_impact_together")
        ),
        sa.CheckConstraint(
            "promoted_by IS NULL OR (promoted_by <> author_id "
            "AND promoted_by IS DISTINCT FROM deployed_by "
            "AND NOT (promoted_by = ANY (contributor_ids)))",
            name=op.f("ck_config_versions_four_eyes"),
        ),
        sa.CheckConstraint(
            "origin = 'baseline' OR status NOT IN ('in_test', 'in_prod', 'degraded') "
            "OR (deployed_by IS NOT NULL AND change_ticket_id IS NOT NULL)",
            name=op.f("ck_config_versions_deployed_with_change_item"),
        ),
        sa.CheckConstraint(
            "origin = 'baseline' OR status NOT IN ('in_prod', 'degraded') "
            "OR promoted_by IS NOT NULL",
            name=op.f("ck_config_versions_prod_names_promoter"),
        ),
        sa.CheckConstraint(
            "origin <> 'baseline' OR (promoted_by IS NULL AND deployed_by IS NULL)",
            name=op.f("ck_config_versions_baseline_activated_by_knots"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('draft', 'invalid', 'validated', 'in_test') "
            "OR (promoted_by IS NULL AND restore_previous IS NULL)",
            name=op.f("ck_config_versions_promoted_only_to_prod"),
        ),
        sa.CheckConstraint(
            "restore_previous IS NULL OR promoted_by IS NOT NULL",
            name=op.f("ck_config_versions_restore_recorded_at_promotion"),
        ),
        sa.CheckConstraint(
            "status <> 'degraded' OR degraded_at IS NOT NULL",
            name=op.f("ck_config_versions_degraded_names_time"),
        ),
        sa.CheckConstraint(
            "degraded_at IS NULL OR status IN ('degraded', 'retired')",
            name=op.f("ck_config_versions_degraded_only_after"),
        ),
        sa.CheckConstraint(
            "NOT emergency OR (narrower AND NOT wider)",
            name=op.f("ck_config_versions_emergency_only_narrows"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_config_versions")),
        sa.UniqueConstraint("domain", "version", name=op.f("uq_config_versions_domain_version")),
        sa.UniqueConstraint(
            "domain", "commit_sha", name=op.f("uq_config_versions_domain_commit_sha")
        ),
    )
    op.create_index(
        "ix_config_versions_one_in_test",
        "config_versions",
        ["domain"],
        unique=True,
        postgresql_where=sa.text("status = 'in_test'"),
    )
    op.create_index(
        "ix_config_versions_one_in_prod",
        "config_versions",
        ["domain"],
        unique=True,
        postgresql_where=sa.text("status IN ('in_prod', 'degraded')"),
    )
    op.create_index("ix_config_versions_domain_status", "config_versions", ["domain", "status"])


def _results() -> None:
    op.create_table(
        "config_checks",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("kind", _enum("config_check_kind", *CHECK_KINDS), nullable=False),
        sa.Column("passed", sa.Boolean(), nullable=False),
        sa.Column("compiled_sha256", sa.String(length=64), nullable=True),
        sa.Column(
            "failures",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("failure_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "checked_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "passed = (failure_count = 0)", name=op.f("ck_config_checks_passed_without_failures")
        ),
        sa.CheckConstraint(
            "failure_count >= 0", name=op.f("ck_config_checks_failure_count_positive")
        ),
        sa.CheckConstraint(
            f"compiled_sha256 ~ '{SHA256}'", name=op.f("ck_config_checks_compiled_sha256_hex")
        ),
        _version_fk("version_id", "config_checks"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_config_checks")),
    )
    op.create_index("ix_config_checks_version", "config_checks", ["version_id", "checked_at"])

    op.create_table(
        "access_test_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column(
            "environment", _enum("access_test_environment", *TEST_ENVIRONMENTS), nullable=False
        ),
        sa.Column("status", _enum("access_test_run_status", *TEST_STATUSES), nullable=False),
        sa.Column("compiled_sha256", sa.String(length=64), nullable=False),
        sa.Column("suite_sha256", sa.String(length=64), nullable=False),
        sa.Column("process_instance", sa.String(length=128), nullable=True),
        sa.Column("requested_by", sa.String(length=64), nullable=True),
        sa.Column(
            "guardrail_decisions", sa.BigInteger(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column("guardrail_failures", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("cases_total", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("cases_passed", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("cases_failed", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "failed_case_ids",
            postgresql.ARRAY(sa.String(length=100)),
            server_default=sa.text("'{}'::varchar[]"),
            nullable=False,
        ),
        sa.Column(
            "removed_case_ids",
            postgresql.ARRAY(sa.String(length=100)),
            server_default=sa.text("'{}'::varchar[]"),
            nullable=False,
        ),
        sa.Column(
            "changed_case_ids",
            postgresql.ARRAY(sa.String(length=100)),
            server_default=sa.text("'{}'::varchar[]"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(status = 'running') = (finished_at IS NULL)",
            name=op.f("ck_access_test_runs_finished_when_done"),
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at",
            name=op.f("ck_access_test_runs_finished_after_start"),
        ),
        sa.CheckConstraint(
            "guardrail_decisions >= 0 AND guardrail_failures >= 0 AND cases_passed >= 0 "
            "AND cases_failed >= 0 AND cases_passed + cases_failed <= cases_total",
            name=op.f("ck_access_test_runs_counts"),
        ),
        sa.CheckConstraint(
            "(environment = 'PROD') = (process_instance IS NOT NULL)",
            name=op.f("ck_access_test_runs_load_names_process"),
        ),
        sa.CheckConstraint(
            f"compiled_sha256 ~ '{SHA256}' AND suite_sha256 ~ '{SHA256}'",
            name=op.f("ck_access_test_runs_hashes_hex"),
        ),
        _version_fk("version_id", "access_test_runs"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_access_test_runs")),
    )
    op.create_index("ix_access_test_runs_version", "access_test_runs", ["version_id", "started_at"])

    op.create_table(
        "config_shadow_evaluations",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("prod_version_id", sa.Uuid(), nullable=False),
        sa.Column(
            "status", _enum("config_shadow_evaluation_status", *SHADOW_STATUSES), nullable=False
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("same", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("newly_allowed", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("newly_denied", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "breakdown",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(status = 'running') = (ended_at IS NULL)",
            name=op.f("ck_config_shadow_evaluations_ended_when_done"),
        ),
        sa.CheckConstraint(
            "ended_at IS NULL OR ended_at >= started_at",
            name=op.f("ck_config_shadow_evaluations_ended_after_start"),
        ),
        sa.CheckConstraint(
            "version_id <> prod_version_id",
            name=op.f("ck_config_shadow_evaluations_against_another_version"),
        ),
        sa.CheckConstraint(
            "same >= 0 AND newly_allowed >= 0 AND newly_denied >= 0",
            name=op.f("ck_config_shadow_evaluations_counts"),
        ),
        _version_fk("version_id", "config_shadow_evaluations"),
        sa.ForeignKeyConstraint(
            ["prod_version_id"],
            ["config_versions.id"],
            name="fk_config_shadow_evaluations_prod_version_id_config_versions",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_config_shadow_evaluations")),
    )
    op.create_index(
        "ix_config_shadow_evaluations_version",
        "config_shadow_evaluations",
        ["version_id", "started_at"],
    )

    op.create_table(
        "access_impacts",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("against_version_id", sa.Uuid(), nullable=False),
        sa.Column("directory_synced_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "computed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("report", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("report_sha256", sa.String(length=64), nullable=False),
        sa.Column("people_gaining", sa.Integer(), nullable=False),
        sa.Column("people_losing", sa.Integer(), nullable=False),
        sa.Column("wider", sa.Boolean(), nullable=False),
        sa.Column("narrower", sa.Boolean(), nullable=False),
        sa.CheckConstraint(
            f"report_sha256 ~ '{SHA256}'", name=op.f("ck_access_impacts_report_sha256_hex")
        ),
        sa.CheckConstraint(
            "people_gaining >= 0 AND people_losing >= 0", name=op.f("ck_access_impacts_counts")
        ),
        sa.CheckConstraint(
            "version_id <> against_version_id",
            name=op.f("ck_access_impacts_against_another_version"),
        ),
        _version_fk("version_id", "access_impacts"),
        sa.ForeignKeyConstraint(
            ["against_version_id"],
            ["config_versions.id"],
            name="fk_access_impacts_against_version_id_config_versions",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_access_impacts")),
    )
    op.create_index("ix_access_impacts_version", "access_impacts", ["version_id", "computed_at"])


def _switch() -> None:
    op.create_table(
        "config_activations",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("domain", _enum("config_domain", *DOMAINS), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("from_version_id", sa.Uuid(), nullable=True),
        sa.Column("kind", _enum("config_activation_kind", *ACTIVATION_KINDS), nullable=False),
        sa.Column("activated_by", sa.String(length=64), nullable=False),
        sa.Column(
            "activated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(kind = 'baseline') = (from_version_id IS NULL)",
            name=op.f("ck_config_activations_baseline_is_first"),
        ),
        sa.CheckConstraint(
            "from_version_id IS NULL OR from_version_id <> version_id",
            name=op.f("ck_config_activations_switches"),
        ),
        _version_fk("version_id", "config_activations"),
        sa.ForeignKeyConstraint(
            ["from_version_id"],
            ["config_versions.id"],
            name="fk_config_activations_from_version_id_config_versions",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_config_activations")),
    )
    op.create_index(
        "ix_config_activations_domain_activated_at",
        "config_activations",
        ["domain", "activated_at"],
    )

    op.create_table(
        "config_loads",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("process_instance", sa.String(length=128), nullable=False),
        sa.Column("process_kind", _enum("config_process_kind", *PROCESS_KINDS), nullable=False),
        sa.Column("domain", _enum("config_domain", *DOMAINS), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("status", _enum("config_load_status", *LOAD_STATUSES), nullable=False),
        sa.Column("refusal", _enum("config_load_refusal", *LOAD_REFUSALS), nullable=True),
        sa.Column("loaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "(status = 'refused') = (refusal IS NOT NULL)",
            name=op.f("ck_config_loads_refusal_when_refused"),
        ),
        sa.CheckConstraint(
            "last_seen_at >= loaded_at", name=op.f("ck_config_loads_seen_after_load")
        ),
        sa.CheckConstraint(
            "process_instance ~ '^[a-z0-9][a-z0-9_.:-]{0,127}$'",
            name=op.f("ck_config_loads_process_instance_format"),
        ),
        _version_fk("version_id", "config_loads"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_config_loads")),
        sa.UniqueConstraint(
            "process_instance",
            "domain",
            "version_id",
            name=op.f("uq_config_loads_process_instance_domain_version_id"),
        ),
    )
    op.create_index("ix_config_loads_domain_version", "config_loads", ["domain", "version_id"])


def _columns() -> None:
    op.add_column(
        "users",
        sa.Column("clearance", _enum("user_clearance", *CLASSIFICATIONS), nullable=True),
    )
    op.add_column(
        "users",
        sa.Column(
            "group_ids",
            postgresql.ARRAY(sa.String(length=64)),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
    )
    op.add_column("users", sa.Column("groups_synced_at", sa.DateTime(timezone=True), nullable=True))
    for table in ("tickets", "action_runs"):
        op.add_column(table, sa.Column("policy_version", sa.String(length=64), nullable=True))
        op.create_check_constraint(
            op.f(f"ck_{table}_policy_version_format"),
            table,
            f"policy_version ~ '{POLICY_VERSION}'",
        )
    op.drop_constraint(op.f("ck_approvals_approval_subject_type"), "approvals", type_="check")
    op.create_check_constraint(
        op.f("ck_approvals_approval_subject_type"),
        "approvals",
        f"subject_type IN ({_in(SUBJECT_TYPES)})",
    )


def upgrade() -> None:
    _config_versions()
    _results()
    _switch()
    _columns()
    for function in (VERSIONS_GUARD, VERSIONS_INSERT, TEST_RUN_GUARD, SHADOW_GUARD, REJECT_CHANGE):
        op.execute(function)
    for trigger, when, table, level, function in TRIGGERS:
        op.execute(
            f"CREATE TRIGGER {trigger} {when} ON {table} "
            f"FOR EACH {level} EXECUTE FUNCTION {function}()"
        )

    for table in (
        "config_versions",
        "config_checks",
        "access_test_runs",
        "config_shadow_evaluations",
        "access_impacts",
        "config_activations",
        "config_loads",
    ):
        op.execute(f"GRANT SELECT, INSERT ON {table} TO app_rw")
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {table} FROM app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(VERSION_COLUMNS)}) ON config_versions TO app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(TEST_RUN_COLUMNS)}) ON access_test_runs TO app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(SHADOW_COLUMNS)}) ON config_shadow_evaluations TO app_rw")
    op.execute("GRANT UPDATE (last_seen_at) ON config_loads TO app_rw")


def downgrade() -> None:
    op.execute("DELETE FROM approvals WHERE subject_type = 'config_version'")
    op.drop_constraint(op.f("ck_approvals_approval_subject_type"), "approvals", type_="check")
    op.create_check_constraint(
        op.f("ck_approvals_approval_subject_type"),
        "approvals",
        f"subject_type IN ({_in(SUBJECT_TYPES_0001)})",
    )
    for table in ("action_runs", "tickets"):
        op.drop_constraint(op.f(f"ck_{table}_policy_version_format"), table, type_="check")
        op.drop_column(table, "policy_version")
    op.drop_column("users", "groups_synced_at")
    op.drop_column("users", "group_ids")
    op.drop_column("users", "clearance")
    for table in (
        "config_loads",
        "config_activations",
        "access_impacts",
        "config_shadow_evaluations",
        "access_test_runs",
        "config_checks",
        "config_versions",
    ):
        op.drop_table(table)
    for function in (
        "config_reject_change",
        "config_shadow_evaluations_guard",
        "access_test_runs_guard",
        "config_versions_insert",
        "config_versions_guard",
    ):
        op.execute(f"DROP FUNCTION IF EXISTS {function}()")
