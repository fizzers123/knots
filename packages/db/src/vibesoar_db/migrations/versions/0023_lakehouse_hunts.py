"""LY-032: lakehouse hunts, the append-only hunts of a work item (ADR 0019 section 8).

``lakehouse_hunts`` keeps one row per hunt run from an incident or a threat hunt
(``LakehouseHuntResult``): the connector and its definition version, the template's name,
the parameters (one entity id and a window of at most 366 days) and the rows it answered,
entity ids, a time and a count each (at most 200).

- **Its own table, not a context section.** Enrichment refreshes every
  ``ContextSectionKind`` and needs a spec per kind; a hunt is a fact asked for by a
  person, never refreshed.
- **Append-only.** ``app_rw`` may insert and read, never update, delete or truncate. A
  hunt is evidence of what was asked and what the lakehouse answered.
- **A first promotion.** A shipped definition outside the baseline
  (``OPTIONAL_CONNECTORS``, the lakehouse) reaches PROD through the life cycle as its
  first version: its ``promote`` switch replaces no version, so
  ``ck_connector_activations_switch_names_previous`` lets a ``promote`` name no previous
  version. Every other kind keeps its rule (0020).
- **Visible when the work item is.** Forced row level security with the policy of the
  other ticket-scoped tables (``ticket_tags``, ``action_runs``): a row is visible and
  insertable only when its ticket is visible in the transaction's scope.

A first promotion has no previous version to name: the downgrade refuses then.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0023"
down_revision: str | None = "0022"
branch_labels: str | None = None
depends_on: str | None = None

TABLE = "lakehouse_hunts"
SWITCH_CHECK = "ck_connector_activations_switch_names_previous"
SWITCH_0020 = "(kind IN ('baseline', 'stop', 'resume')) = (from_version_id IS NULL)"
SWITCH_0023 = f"kind = 'promote' OR {SWITCH_0020}"
BY_TICKET = f"EXISTS (SELECT 1 FROM tickets t WHERE t.id = {TABLE}.ticket_id)"  # noqa: S608 SQL from this revision's constants, never input


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("connector_id", sa.String(length=64), nullable=False),
        sa.Column("connector_version", sa.Integer(), nullable=True),
        sa.Column("template_id", sa.String(length=64), nullable=False),
        sa.Column("entity_id", sa.String(length=300), nullable=False),
        sa.Column("since", sa.DateTime(timezone=True), nullable=False),
        sa.Column("until", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "rows",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("truncated", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column(
            "ran_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint("since < until", name=op.f("ck_lakehouse_hunts_window_ordered")),
        sa.CheckConstraint(
            "until - since <= interval '366 days'",
            name=op.f("ck_lakehouse_hunts_window_at_most_366_days"),
        ),
        sa.CheckConstraint(
            "ticket_id LIKE 'SEC-INC-%' OR ticket_id LIKE 'SEC-HUN-%'",
            name=op.f("ck_lakehouse_hunts_hunt_work_item"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(rows) = 'array' AND jsonb_array_length(rows) <= 200",
            name=op.f("ck_lakehouse_hunts_rows_bounded"),
        ),
        sa.CheckConstraint(
            "connector_version IS NULL OR connector_version >= 1",
            name=op.f("ck_lakehouse_hunts_connector_version_positive"),
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"],
            ["tickets.id"],
            name=op.f("fk_lakehouse_hunts_ticket_id_tickets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_lakehouse_hunts")),
    )
    op.create_index("ix_lakehouse_hunts_ticket_id_ran_at", TABLE, ["ticket_id", "ran_at"])
    op.execute(f"CREATE POLICY {TABLE}_by_ticket ON {TABLE} TO app_rw USING ({BY_TICKET})")
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {TABLE} FROM app_rw")
    op.execute(f"GRANT SELECT, INSERT ON {TABLE} TO app_rw")
    op.drop_constraint(op.f(SWITCH_CHECK), "connector_activations", type_="check")
    op.create_check_constraint(op.f(SWITCH_CHECK), "connector_activations", SWITCH_0023)


def downgrade() -> None:
    op.drop_constraint(op.f(SWITCH_CHECK), "connector_activations", type_="check")
    op.create_check_constraint(op.f(SWITCH_CHECK), "connector_activations", SWITCH_0020)
    op.execute(f"DROP POLICY IF EXISTS {TABLE}_by_ticket ON {TABLE}")
    op.drop_index("ix_lakehouse_hunts_ticket_id_ran_at", table_name=TABLE)
    op.drop_table(TABLE)
