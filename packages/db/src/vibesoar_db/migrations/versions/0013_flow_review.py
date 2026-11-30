"""Flows and automations: the KN-014 security review.

- ``flow_versions.contributor_ids``: the authors of every commit that changed the flow
  since the version in PROD (H1). Nobody among them, and not who deployed the version to
  TEST, promotes it (CHECKs). Set when the version is registered; ``app_rw`` cannot
  update it.
- A version enters PROD only after its last TEST pipeline run succeeded without a
  rejected record (M3, constraint trigger ``flow_versions_clean_test_run``, after the
  row's CHECKs). A version is therefore never inserted directly in PROD.
- ``signal_flow_origins``: which flow version produced a signal (M4). Ids only, no
  business data, no RLS; ``app_rw`` inserts and reads, never updates or deletes.
- ``automation_rules.input_bindings``: which entity kind fills which playbook input (L1);
  ``requires_approval`` follows ``max_risk_class`` exactly (L5).

Revision ID: 0013
Revises: 0012
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CLEAN_TEST_RUN = """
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


def upgrade() -> None:
    op.add_column(
        "flow_versions",
        sa.Column(
            "contributor_ids",
            postgresql.ARRAY(sa.String(length=64)),
            server_default=sa.text("'{}'::varchar[]"),
            nullable=False,
            comment="Commit authors since the version in PROD; none of them promotes it.",
        ),
    )
    op.create_check_constraint(
        op.f("ck_flow_versions_promoter_not_contributor"),
        "flow_versions",
        "promoted_by IS NULL OR NOT (promoted_by = ANY (contributor_ids))",
    )
    op.create_check_constraint(
        op.f("ck_flow_versions_promoter_not_deployer"),
        "flow_versions",
        "promoted_by IS NULL OR deployed_by IS NULL OR promoted_by <> deployed_by",
    )
    op.execute(CLEAN_TEST_RUN)
    op.execute(
        "CREATE CONSTRAINT TRIGGER flow_versions_clean_test_run "
        "AFTER INSERT OR UPDATE ON flow_versions "
        "FOR EACH ROW EXECUTE FUNCTION flow_versions_clean_test_run()"
    )

    op.create_table(
        "signal_flow_origins",
        sa.Column("signal_id", sa.Uuid(), nullable=False),
        sa.Column("flow_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["flow_id", "version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            name=op.f("fk_signal_flow_origins_flow_id_flow_versions"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("signal_id", name=op.f("pk_signal_flow_origins")),
    )
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON signal_flow_origins FROM app_rw")

    op.add_column(
        "automation_rules",
        sa.Column(
            "input_bindings",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
            comment="Playbook input name to the entity kind that fills it.",
        ),
    )
    op.create_check_constraint(
        op.f("ck_automation_rules_input_bindings_object"),
        "automation_rules",
        "jsonb_typeof(input_bindings) = 'object'",
    )
    op.create_check_constraint(
        op.f("ck_automation_rules_tie_approval_to_risk"),
        "automation_rules",
        "requires_approval = (max_risk_class IS NOT NULL AND max_risk_class <> 'low')",
    )


def downgrade() -> None:
    op.drop_constraint(
        op.f("ck_automation_rules_tie_approval_to_risk"), "automation_rules", type_="check"
    )
    op.drop_constraint(
        op.f("ck_automation_rules_input_bindings_object"), "automation_rules", type_="check"
    )
    op.drop_column("automation_rules", "input_bindings")
    op.drop_table("signal_flow_origins")
    op.execute("DROP TRIGGER IF EXISTS flow_versions_clean_test_run ON flow_versions")
    op.execute("DROP FUNCTION IF EXISTS flow_versions_clean_test_run()")
    op.drop_constraint(
        op.f("ck_flow_versions_promoter_not_deployer"), "flow_versions", type_="check"
    )
    op.drop_constraint(
        op.f("ck_flow_versions_promoter_not_contributor"), "flow_versions", type_="check"
    )
    op.drop_column("flow_versions", "contributor_ids")
