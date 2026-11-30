"""Core schema: every table from section 4, outbox, audit log and secret references.

Revision ID: 0001
Revises:
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    op.execute(sa.schema.CreateSequence(sa.Sequence("ticket_number_seq", start=50000)))
    op.create_table(
        "assignment_groups",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column(
            "capability",
            sa.Enum(
                "detection",
                "orchestration",
                "firewall_policy",
                "identity",
                "ueba",
                "sandbox",
                "ticketing",
                name="capability",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assignment_groups")),
    )
    op.create_table(
        "audit_log",
        sa.Column("seq", sa.BigInteger(), autoincrement=False, nullable=False),
        sa.Column(
            "at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("actor_id", sa.String(length=64), nullable=True),
        sa.Column("action", sa.String(length=100), nullable=False),
        sa.Column("resource", sa.String(length=256), nullable=False),
        sa.Column("outcome", sa.String(length=10), nullable=False),
        sa.Column("source_ip", postgresql.INET(), nullable=True),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("hash", sa.String(length=64), nullable=False),
        sa.CheckConstraint("hash ~ '^[0-9a-f]{64}$'", name=op.f("ck_audit_log_hash_hex")),
        sa.CheckConstraint(
            "outcome IN ('success', 'denied', 'failure')", name=op.f("ck_audit_log_outcome")
        ),
        sa.CheckConstraint("prev_hash ~ '^[0-9a-f]{64}$'", name=op.f("ck_audit_log_prev_hash_hex")),
        sa.PrimaryKeyConstraint("seq", name=op.f("pk_audit_log")),
        sa.UniqueConstraint("hash", name=op.f("uq_audit_log_hash")),
    )
    op.create_index("ix_audit_log_actor_time", "audit_log", ["actor_id", "at"], unique=False)
    op.create_index("ix_audit_log_resource", "audit_log", ["resource"], unique=False)
    op.create_table(
        "entities",
        sa.Column("id", sa.String(length=256), nullable=False),
        sa.Column(
            "kind",
            sa.Enum(
                "user",
                "device",
                "ip",
                "domain",
                "file",
                "process",
                "mail",
                "firewall_rule",
                "zone",
                "vulnerability",
                "share",
                "group",
                "application",
                name="entity_kind",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("display_name", sa.String(length=300), nullable=False),
        sa.Column(
            "attributes",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "sources",
            postgresql.ARRAY(sa.String(length=64)),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_entities")),
    )
    op.create_index(
        "ix_entities_display_name_trgm",
        "entities",
        ["display_name"],
        unique=False,
        postgresql_using="gin",
        postgresql_ops={"display_name": "gin_trgm_ops"},
    )
    op.create_index(op.f("ix_entities_kind"), "entities", ["kind"], unique=False)
    op.create_table(
        "outbox",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column(
            "event_id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("event_type", sa.String(length=100), nullable=False),
        sa.Column("aggregate_type", sa.String(length=40), nullable=False),
        sa.Column("aggregate_id", sa.String(length=256), nullable=False),
        sa.Column("actor_id", sa.String(length=64), nullable=True),
        sa.Column(
            "payload",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("activity_processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("audit_processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_outbox")),
        sa.UniqueConstraint("event_id", name=op.f("uq_outbox_event_id")),
    )
    op.create_index(
        "ix_outbox_pending_activity",
        "outbox",
        ["id"],
        unique=False,
        postgresql_where=sa.text("activity_processed_at IS NULL"),
    )
    op.create_index(
        "ix_outbox_pending_audit",
        "outbox",
        ["id"],
        unique=False,
        postgresql_where=sa.text("audit_processed_at IS NULL"),
    )
    op.create_table(
        "secrets_ref",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("connector_id", sa.String(length=64), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("reference", sa.String(length=512), nullable=False),
        sa.Column("description", sa.String(length=500), server_default="", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "provider IN ('dev_file', 'hashicorp_vault', 'cyberark')",
            name=op.f("ck_secrets_ref_provider"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_secrets_ref")),
        comment="References to secrets in a secrets provider. Values are never stored.",
    )
    op.create_index(
        op.f("ix_secrets_ref_connector_id"), "secrets_ref", ["connector_id"], unique=False
    )
    op.create_table(
        "sla_policies",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column(
            "priority",
            sa.Enum(
                "low",
                "medium",
                "high",
                "critical",
                name="priority",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column(
            "targets",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sla_policies")),
    )
    op.create_table(
        "step_providers",
        sa.Column(
            "capability",
            sa.Enum(
                "detection",
                "orchestration",
                "firewall_policy",
                "identity",
                "ueba",
                "sandbox",
                "ticketing",
                name="capability",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column(
            "step",
            sa.Enum(
                "detect",
                "investigate",
                "act",
                name="step",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint("capability", "step", name=op.f("pk_step_providers")),
    )
    op.create_table(
        "users",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("display_name", sa.String(length=200), nullable=False),
        sa.Column(
            "roles",
            postgresql.ARRAY(sa.String(length=40)),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "roles <@ ARRAY['analyst_l1', 'analyst_l2', 'incident_responder', 'approver', "
            "'auditor', 'platform_admin']::varchar[]",
            name=op.f("ck_users_roles_known"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
    )
    op.create_table(
        "approvals",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column(
            "subject_type",
            sa.Enum(
                "ticket",
                "action_run",
                "access_session",
                name="approval_subject_type",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("subject_id", sa.String(length=64), nullable=False),
        sa.Column("step", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column("approver_group_id", sa.String(length=64), nullable=True),
        sa.Column("approver_id", sa.String(length=64), nullable=True),
        sa.Column(
            "decision",
            sa.Enum(
                "approve",
                "reject",
                name="approval_decision",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=True,
        ),
        sa.Column("note", sa.String(length=2000), server_default="", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(decision IS NULL) = (approver_id IS NULL) "
            "AND (decision IS NULL) = (decided_at IS NULL)",
            name=op.f("ck_approvals_decided_together"),
        ),
        sa.CheckConstraint(
            "approver_id IS NULL OR approver_id <> requested_by",
            name=op.f("ck_approvals_four_eyes"),
        ),
        sa.CheckConstraint("step >= 1", name=op.f("ck_approvals_step_positive")),
        sa.ForeignKeyConstraint(
            ["approver_group_id"],
            ["assignment_groups.id"],
            name=op.f("fk_approvals_approver_group_id_assignment_groups"),
        ),
        sa.ForeignKeyConstraint(
            ["approver_id"], ["users.id"], name=op.f("fk_approvals_approver_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name=op.f("fk_approvals_requested_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_approvals")),
    )
    op.create_index(
        "ix_approvals_pending",
        "approvals",
        ["approver_group_id"],
        unique=False,
        postgresql_where=sa.text("decision IS NULL"),
    )
    op.create_index(
        "ix_approvals_subject", "approvals", ["subject_type", "subject_id"], unique=False
    )
    op.create_table(
        "edges",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("from_id", sa.String(length=256), nullable=False),
        sa.Column("to_id", sa.String(length=256), nullable=False),
        sa.Column(
            "kind",
            sa.Enum(
                "owns",
                "member_of",
                "runs_on",
                "allowed_by",
                "created_by_request",
                "communicates_with",
                "executed",
                "received",
                "located_in",
                "has_vulnerability",
                "grants_access_to",
                "resolves_to",
                "logged_on_to",
                name="edge_kind",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column(
            "sources",
            postgresql.ARRAY(sa.String(length=64)),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["from_id"], ["entities.id"], name=op.f("fk_edges_from_id_entities"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["to_id"], ["entities.id"], name=op.f("fk_edges_to_id_entities"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_edges")),
        sa.UniqueConstraint("from_id", "to_id", "kind", name=op.f("uq_edges_from_id_to_id_kind")),
    )
    op.create_index("ix_edges_from_kind", "edges", ["from_id", "kind"], unique=False)
    op.create_index("ix_edges_to_kind", "edges", ["to_id", "kind"], unique=False)
    op.create_table(
        "entity_aliases",
        sa.Column("alias", sa.String(length=256), nullable=False),
        sa.Column("entity_id", sa.String(length=256), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(
            ["entity_id"],
            ["entities.id"],
            name=op.f("fk_entity_aliases_entity_id_entities"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("alias", name=op.f("pk_entity_aliases")),
    )
    op.create_index(
        op.f("ix_entity_aliases_entity_id"), "entity_aliases", ["entity_id"], unique=False
    )
    op.create_table(
        "group_members",
        sa.Column("group_id", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(
            ["group_id"],
            ["assignment_groups.id"],
            name=op.f("fk_group_members_group_id_assignment_groups"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_group_members_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("group_id", "user_id", name=op.f("pk_group_members")),
    )
    op.create_index(op.f("ix_group_members_user_id"), "group_members", ["user_id"], unique=False)
    op.create_table(
        "tickets",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column(
            "type",
            sa.Enum(
                "incident",
                "threat_hunt",
                "problem",
                "firewall_change",
                "firewall_request",
                "access_request",
                "joiner",
                "mover",
                "leaver",
                "access_review",
                "rule_recertification",
                "vulnerability",
                "service_request",
                name="ticket_type",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description_md", sa.Text(), server_default="", nullable=False),
        sa.Column("state", sa.String(length=64), nullable=False),
        sa.Column(
            "priority",
            sa.Enum(
                "low",
                "medium",
                "high",
                "critical",
                name="priority",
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
            nullable=False,
        ),
        sa.Column(
            "cid_fields",
            postgresql.ARRAY(sa.String(length=64)),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("assignment_group_id", sa.String(length=64), nullable=False),
        sa.Column("assignee_id", sa.String(length=64), nullable=True),
        sa.Column("requester_id", sa.String(length=64), nullable=True),
        sa.Column("parent_id", sa.String(length=32), nullable=True),
        sa.Column("sla_policy_id", sa.String(length=64), nullable=True),
        sa.Column(
            "discovered_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="Anchor for reporting clocks (NFR-13).",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "cardinality(cid_fields) = 0 OR classification = 'cid'",
            name=op.f("ck_tickets_cid_fields_need_cid"),
        ),
        sa.CheckConstraint(
            "parent_id IS NULL OR parent_id <> id", name=op.f("ck_tickets_not_own_parent")
        ),
        sa.ForeignKeyConstraint(
            ["assignee_id"], ["users.id"], name=op.f("fk_tickets_assignee_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["assignment_group_id"],
            ["assignment_groups.id"],
            name=op.f("fk_tickets_assignment_group_id_assignment_groups"),
        ),
        sa.ForeignKeyConstraint(
            ["parent_id"], ["tickets.id"], name=op.f("fk_tickets_parent_id_tickets")
        ),
        sa.ForeignKeyConstraint(
            ["requester_id"], ["users.id"], name=op.f("fk_tickets_requester_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["sla_policy_id"],
            ["sla_policies.id"],
            name=op.f("fk_tickets_sla_policy_id_sla_policies"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tickets")),
    )
    op.create_index("ix_tickets_assignee_state", "tickets", ["assignee_id", "state"], unique=False)
    op.create_index(op.f("ix_tickets_parent_id"), "tickets", ["parent_id"], unique=False)
    op.create_index(
        "ix_tickets_queue",
        "tickets",
        ["assignment_group_id", "state", "priority", "created_at"],
        unique=False,
    )
    op.create_table(
        "access_sessions",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("target_entity_id", sa.String(length=256), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column("role", sa.String(length=64), nullable=False),
        sa.Column("pam_provider", sa.String(length=64), nullable=False),
        sa.Column("account", sa.String(length=128), nullable=False),
        sa.Column(
            "method",
            sa.Enum(
                "edr_live_response",
                "rdp_via_pam",
                "ssh_via_pam",
                name="access_method",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.Enum(
                "waiting_for_approval",
                "activating",
                "active",
                "ended",
                "rejected",
                name="access_session_status",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "end_reason",
            sa.Enum(
                "user_ended",
                "expired",
                "ticket_resolved",
                "revoked",
                "failed",
                name="access_end_reason",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=True,
        ),
        sa.Column("recording_ref", sa.String(length=256), nullable=True),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name=op.f("fk_access_sessions_requested_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["target_entity_id"],
            ["entities.id"],
            name=op.f("fk_access_sessions_target_entity_id_entities"),
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f("fk_access_sessions_ticket_id_tickets")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_access_sessions")),
    )
    op.create_index(
        "ix_access_sessions_expiry",
        "access_sessions",
        ["expires_at"],
        unique=False,
        postgresql_where=sa.text("ended_at IS NULL"),
    )
    op.create_index(
        "ix_access_sessions_open",
        "access_sessions",
        ["ticket_id"],
        unique=False,
        postgresql_where=sa.text("ended_at IS NULL"),
    )
    op.create_table(
        "action_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("action_id", sa.String(length=64), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column(
            "params",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("dry_run", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "targets",
            postgresql.ARRAY(sa.String(length=256)),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.Enum(
                "pending",
                "waiting_for_approval",
                "queued",
                "running",
                "succeeded",
                "failed",
                "rejected",
                "cancelled",
                name="action_run_status",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column("approved_by", sa.String(length=64), nullable=True),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "approved_by IS NULL OR approved_by <> requested_by",
            name=op.f("ck_action_runs_four_eyes"),
        ),
        sa.ForeignKeyConstraint(
            ["approved_by"], ["users.id"], name=op.f("fk_action_runs_approved_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name=op.f("fk_action_runs_requested_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f("fk_action_runs_ticket_id_tickets")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_action_runs")),
        sa.UniqueConstraint("idempotency_key", name=op.f("uq_action_runs_idempotency_key")),
    )
    op.create_index(
        "ix_action_runs_ticket_time", "action_runs", ["ticket_id", "created_at"], unique=False
    )
    op.create_table(
        "activity_entries",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column(
            "kind",
            sa.Enum(
                "system",
                "comment",
                name="activity_kind",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("actor_id", sa.String(length=64), nullable=True),
        sa.Column("via", sa.String(length=64), nullable=True),
        sa.Column("text_md", sa.Text(), nullable=False),
        sa.Column("entity_ref", sa.String(length=256), nullable=True),
        sa.Column("event_ref", sa.String(length=128), nullable=True),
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
        sa.Column("contains_cid", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("edited_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["actor_id"], ["users.id"], name=op.f("fk_activity_entries_actor_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_activity_entries_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_activity_entries")),
    )
    op.create_index(
        "ix_activity_entries_ticket_time",
        "activity_entries",
        ["ticket_id", "created_at"],
        unique=False,
    )
    op.create_table(
        "context_sections",
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column(
            "kind",
            sa.Enum(
                "endpoint",
                "network",
                "email",
                "sandbox",
                "identity_risk",
                "vulnerabilities",
                "access",
                name="context_section_kind",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.Enum(
                "pending",
                "ok",
                "degraded",
                "unavailable",
                name="context_status",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("source", sa.String(length=64), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("message", sa.String(length=500), nullable=True),
        sa.Column(
            "data",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_context_sections_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("ticket_id", "kind", name=op.f("pk_context_sections")),
    )
    op.create_table(
        "notifications",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=40), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=True),
        sa.Column("actor_id", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["actor_id"], ["users.id"], name=op.f("fk_notifications_actor_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_notifications_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_notifications_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notifications")),
    )
    op.create_index(
        "ix_notifications_unread",
        "notifications",
        ["user_id"],
        unique=False,
        postgresql_where=sa.text("read_at IS NULL"),
    )
    op.create_table(
        "provenance",
        sa.Column("object_id", sa.String(length=256), nullable=False),
        sa.Column("request_ticket_id", sa.String(length=32), nullable=True),
        sa.Column("business_owner_id", sa.String(length=64), nullable=True),
        sa.Column("technical_owner_group_id", sa.String(length=64), nullable=True),
        sa.Column("reason", sa.String(length=2000), server_default="", nullable=False),
        sa.Column("next_review_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["business_owner_id"], ["users.id"], name=op.f("fk_provenance_business_owner_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["object_id"],
            ["entities.id"],
            name=op.f("fk_provenance_object_id_entities"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["request_ticket_id"],
            ["tickets.id"],
            name=op.f("fk_provenance_request_ticket_id_tickets"),
        ),
        sa.ForeignKeyConstraint(
            ["technical_owner_group_id"],
            ["assignment_groups.id"],
            name=op.f("fk_provenance_technical_owner_group_id_assignment_groups"),
        ),
        sa.PrimaryKeyConstraint("object_id", name=op.f("pk_provenance")),
    )
    op.create_index(
        op.f("ix_provenance_next_review_at"), "provenance", ["next_review_at"], unique=False
    )
    op.create_index(
        op.f("ix_provenance_request_ticket_id"), "provenance", ["request_ticket_id"], unique=False
    )
    op.create_table(
        "report_submissions",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("regime_id", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("submitted_by", sa.String(length=64), nullable=False),
        sa.Column("authority_reference", sa.String(length=200), nullable=False),
        sa.ForeignKeyConstraint(
            ["submitted_by"], ["users.id"], name=op.f("fk_report_submissions_submitted_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_report_submissions_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_report_submissions")),
    )
    op.create_index(
        "ix_report_submissions_obligation",
        "report_submissions",
        ["ticket_id", "regime_id"],
        unique=False,
    )
    op.create_table(
        "reporting_obligations",
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("regime_id", sa.String(length=64), nullable=False),
        sa.Column(
            "assessment",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("classified_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_reporting_obligations_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("ticket_id", "regime_id", name=op.f("pk_reporting_obligations")),
    )
    op.create_table(
        "ticket_sla_clocks",
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("met_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("breached", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_ticket_sla_clocks_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("ticket_id", "name", name=op.f("pk_ticket_sla_clocks")),
    )
    op.create_index(
        op.f("ix_ticket_sla_clocks_due_at"), "ticket_sla_clocks", ["due_at"], unique=False
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_ticket_sla_clocks_due_at"), table_name="ticket_sla_clocks")
    op.drop_table("ticket_sla_clocks")
    op.drop_table("reporting_obligations")
    op.drop_index("ix_report_submissions_obligation", table_name="report_submissions")
    op.drop_table("report_submissions")
    op.drop_index(op.f("ix_provenance_request_ticket_id"), table_name="provenance")
    op.drop_index(op.f("ix_provenance_next_review_at"), table_name="provenance")
    op.drop_table("provenance")
    op.drop_index(
        "ix_notifications_unread",
        table_name="notifications",
        postgresql_where=sa.text("read_at IS NULL"),
    )
    op.drop_table("notifications")
    op.drop_table("context_sections")
    op.drop_index("ix_activity_entries_ticket_time", table_name="activity_entries")
    op.drop_table("activity_entries")
    op.drop_index("ix_action_runs_ticket_time", table_name="action_runs")
    op.drop_table("action_runs")
    op.drop_index(
        "ix_access_sessions_open",
        table_name="access_sessions",
        postgresql_where=sa.text("ended_at IS NULL"),
    )
    op.drop_index(
        "ix_access_sessions_expiry",
        table_name="access_sessions",
        postgresql_where=sa.text("ended_at IS NULL"),
    )
    op.drop_table("access_sessions")
    op.drop_index("ix_tickets_queue", table_name="tickets")
    op.drop_index(op.f("ix_tickets_parent_id"), table_name="tickets")
    op.drop_index("ix_tickets_assignee_state", table_name="tickets")
    op.drop_table("tickets")
    op.drop_index(op.f("ix_group_members_user_id"), table_name="group_members")
    op.drop_table("group_members")
    op.drop_index(op.f("ix_entity_aliases_entity_id"), table_name="entity_aliases")
    op.drop_table("entity_aliases")
    op.drop_index("ix_edges_to_kind", table_name="edges")
    op.drop_index("ix_edges_from_kind", table_name="edges")
    op.drop_table("edges")
    op.drop_index("ix_approvals_subject", table_name="approvals")
    op.drop_index(
        "ix_approvals_pending", table_name="approvals", postgresql_where=sa.text("decision IS NULL")
    )
    op.drop_table("approvals")
    op.drop_table("users")
    op.drop_table("step_providers")
    op.drop_table("sla_policies")
    op.drop_index(op.f("ix_secrets_ref_connector_id"), table_name="secrets_ref")
    op.drop_table("secrets_ref")
    op.drop_index(
        "ix_outbox_pending_audit",
        table_name="outbox",
        postgresql_where=sa.text("audit_processed_at IS NULL"),
    )
    op.drop_index(
        "ix_outbox_pending_activity",
        table_name="outbox",
        postgresql_where=sa.text("activity_processed_at IS NULL"),
    )
    op.drop_table("outbox")
    op.drop_index(op.f("ix_entities_kind"), table_name="entities")
    op.drop_index(
        "ix_entities_display_name_trgm",
        table_name="entities",
        postgresql_using="gin",
        postgresql_ops={"display_name": "gin_trgm_ops"},
    )
    op.drop_table("entities")
    op.drop_index("ix_audit_log_resource", table_name="audit_log")
    op.drop_index("ix_audit_log_actor_time", table_name="audit_log")
    op.drop_table("audit_log")
    op.drop_table("assignment_groups")
    op.execute(sa.schema.DropSequence(sa.Sequence("ticket_number_seq")))
