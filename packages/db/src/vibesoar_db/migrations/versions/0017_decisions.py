"""SIMPLE (SM-001): decision flows and their decisions (ADR 0016).

Decision flows
    ``flows.stage`` gains the decision stages ``detect``, ``score``, ``assess`` and
    ``triage``. ``flows.decision_point`` names the decision a decision flow makes; it is
    set exactly for decision flows, and a decision flow reads no source. One flow per
    decision point is the API's rule (LR-3), like one flow per source.

Decisions
    ``decisions``: one decision of a KNOTS Simple capability about one subject. Pending
    until the worker decides it, then ``decided`` (by the PROD flow version named in
    ``flow_id``, ``flow_version``, ``commit_sha``), ``fallback`` (by the KNOTS default,
    with ``fallback_reason``) or ``failed`` (nothing could decide). The ``input`` KNOTS
    built is kept only while pending (data minimisation); at most one pending decision
    per point, subject and ``testing``. Canary decisions are ``testing`` and name their
    canary run. No RLS (the capability modules read decisions only for subjects their
    caller may see); ``app_rw`` inserts and reads, updates only the columns the worker
    fills in, and never deletes a decision. The flow version and the canary run are
    referenced by value, without foreign keys (both are append-only; a decision is an
    audit fact that must outlive any cleanup of runs).

Revision ID: 0017
Revises: 0016 (role activations)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DATA_STAGES = ("ingest", "normalise", "enrich", "correlate", "route")
DECISION_STAGES = ("detect", "score", "assess", "triage")
POINTS = (
    "ueba_user_risk",
    "firewall_change_risk",
    "firewall_recertification",
    "identity_sod",
    "identity_jml",
    "detection_rules",
    "phishing_triage",
    "vulnerability_priority",
    "sample_score",
)
STATUSES = ("pending", "decided", "fallback", "failed")
REASONS = ("no_flow", "ambiguous_flows", "run_failed", "no_record", "record_rejected", "skipped")
SUBJECT = "^(user|device|firewall_rule|mail|ticket|signal):[^\\s/]{1,250}$"
WORKER_COLUMNS = (
    "status",
    "decided_at",
    "flow_id",
    "flow_version",
    "commit_sha",
    "fallback_reason",
    "record",
    "input",
    "attempts",
    "not_before",
)
"""The only columns ``app_rw`` may update."""


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=40)


def upgrade() -> None:
    op.drop_constraint(op.f("ck_flows_flow_stage"), "flows", type_="check")
    op.create_check_constraint(
        op.f("ck_flows_flow_stage"), "flows", f"stage IN ({_in(DATA_STAGES + DECISION_STAGES)})"
    )
    op.add_column("flows", sa.Column("decision_point", sa.String(length=40), nullable=True))
    op.create_check_constraint(
        op.f("ck_flows_decision_point"), "flows", f"decision_point IN ({_in(POINTS)})"
    )
    op.create_check_constraint(
        op.f("ck_flows_decision_point_of_decision_flows"),
        "flows",
        f"(stage IN ({_in(DECISION_STAGES)})) = (decision_point IS NOT NULL)"
        " AND (decision_point IS NULL OR source_id IS NULL)",
    )

    op.create_table(
        "decisions",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("point", _enum("decision_point", *POINTS), nullable=False),
        sa.Column("subject", sa.String(length=260), nullable=False),
        sa.Column("status", _enum("decision_status", *STATUSES), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("flow_id", sa.String(length=64), nullable=True),
        sa.Column("flow_version", sa.Integer(), nullable=True),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column("fallback_reason", _enum("fallback_reason", *REASONS), nullable=True),
        sa.Column("record", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("input", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=True),
        sa.Column("testing", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("canary_run_id", sa.Uuid(), nullable=True),
        sa.CheckConstraint(f"subject ~ '{SUBJECT}'", name=op.f("ck_decisions_subject_ref")),
        sa.CheckConstraint(
            "(status = 'pending') = (decided_at IS NULL)",
            name=op.f("ck_decisions_decided_when_done"),
        ),
        sa.CheckConstraint(
            "decided_at IS NULL OR decided_at >= requested_at",
            name=op.f("ck_decisions_decided_after_request"),
        ),
        sa.CheckConstraint(
            "(flow_id IS NULL) = (flow_version IS NULL)"
            " AND (flow_id IS NULL) = (commit_sha IS NULL)"
            " AND (status = 'decided') = (flow_id IS NOT NULL)",
            name=op.f("ck_decisions_decided_by_a_flow"),
        ),
        sa.CheckConstraint(
            "(status IN ('fallback', 'failed')) = (fallback_reason IS NOT NULL)",
            name=op.f("ck_decisions_fallback_has_reason"),
        ),
        sa.CheckConstraint(
            "(status IN ('pending', 'failed')) = (record IS NULL)",
            name=op.f("ck_decisions_record_when_decided"),
        ),
        sa.CheckConstraint(
            "status = 'pending' OR input IS NULL",
            name=op.f("ck_decisions_input_only_while_pending"),
        ),
        sa.CheckConstraint(
            "testing = (canary_run_id IS NOT NULL)", name=op.f("ck_decisions_testing_is_a_canary")
        ),
        sa.CheckConstraint(
            "attempts >= 0 AND attempts <= 100", name=op.f("ck_decisions_attempts_bounded")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_decisions")),
    )
    op.create_index("ix_decisions_point_status", "decisions", ["point", "status", "requested_at"])
    op.create_index("ix_decisions_subject_point", "decisions", ["subject", "point", "requested_at"])
    op.create_index(
        "ix_decisions_one_pending",
        "decisions",
        ["point", "subject", "testing"],
        unique=True,
        postgresql_where=sa.text("status = 'pending'"),
    )
    op.execute("GRANT SELECT, INSERT ON decisions TO app_rw")
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON decisions FROM app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(WORKER_COLUMNS)}) ON decisions TO app_rw")


def downgrade() -> None:
    op.drop_table("decisions")
    op.execute("DELETE FROM flows WHERE decision_point IS NOT NULL")
    op.drop_constraint(op.f("ck_flows_decision_point_of_decision_flows"), "flows", type_="check")
    op.drop_constraint(op.f("ck_flows_decision_point"), "flows", type_="check")
    op.drop_column("flows", "decision_point")
    op.drop_constraint(op.f("ck_flows_flow_stage"), "flows", type_="check")
    op.create_check_constraint(
        op.f("ck_flows_flow_stage"), "flows", f"stage IN ({_in(DATA_STAGES)})"
    )
