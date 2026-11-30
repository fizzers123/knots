"""AN-034: ``taxii-cti-publish`` is an optional connector, and a sighting's run keeps the
status id of its publish POST.

1. ``vibesoar_contracts.connector_content.OPTIONAL_CONNECTORS`` gains ``taxii-cti-publish``
   (ADR 0030 CT6: the push collection's own low-privilege writer, never activated at
   first start). As 0049 did for ``taxii-cti``, both places that name the optional
   connectors now name it too, so its first promotion may name no previous version:
   ``ck_connector_activations_switch_names_previous`` and the ``BEFORE INSERT`` function
   ``connector_activations_first_promotion`` (still refused after any earlier activation).
2. ``cti_sighting_posts``: one row per sighting run whose POST the server accepted, with
   the status id it answered (``vibesoar_worker.cti_publish``). A retry of the run then
   never posts again: it follows that status and reads the sighting back. Ids and a time
   only, never an object. Forced row level security: KNOTS's own writers (system scope)
   read and insert; nobody updates or deletes (the run's deletion cascades).

The downgrade drops the table and restores 0049's list. The merge queue sets
``down_revision`` to the head at merge time.

Revision ID: 0052
Revises: 0051 (AN-011's report delay reason)
"""

from collections.abc import Sequence
from typing import Final

import sqlalchemy as sa
from alembic import op

revision: str = "0052"
down_revision: str | None = "0051"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OPTIONAL_0049: Final = ("databricks-lakehouse", "exabeam", "taxii-cti")
OPTIONAL: Final = ("databricks-lakehouse", "exabeam", "taxii-cti", "taxii-cti-publish")
"""``OPTIONAL_CONNECTORS`` as at this revision."""
SWITCH_CHECK: Final = "ck_connector_activations_switch_names_previous"
SWITCH_0020: Final = "(kind IN ('baseline', 'stop', 'resume')) = (from_version_id IS NULL)"
PROMOTION_FUNCTION: Final = "connector_activations_first_promotion"
TABLE: Final = "cti_sighting_posts"
SYSTEM: Final = "vibesoar_system_scope()"


def _sql(connectors: Sequence[str]) -> str:
    return ", ".join(f"'{c}'" for c in connectors)


def _switch(connectors: Sequence[str]) -> str:
    return (
        f"(kind = 'promote' AND from_version_id IS NULL AND connector_id IN ({_sql(connectors)}))"
        f" OR {SWITCH_0020}"
    )


def _function(connectors: Sequence[str]) -> str:
    return f"""
CREATE OR REPLACE FUNCTION {PROMOTION_FUNCTION}() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.kind <> 'promote' OR NEW.from_version_id IS NOT NULL THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('vibesoar.connector_activations:' || NEW.connector_id));
    IF NEW.connector_id NOT IN ({_sql(connectors)})
       OR EXISTS (SELECT 1 FROM connector_activations a
                  WHERE a.connector_id = NEW.connector_id) THEN
        RAISE EXCEPTION 'only the first switch of an optional connector names no previous version'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input


def _apply(connectors: Sequence[str]) -> None:
    op.drop_constraint(op.f(SWITCH_CHECK), "connector_activations", type_="check")
    op.create_check_constraint(op.f(SWITCH_CHECK), "connector_activations", _switch(connectors))
    op.execute(_function(connectors))
    op.execute(f"REVOKE ALL ON FUNCTION {PROMOTION_FUNCTION}() FROM PUBLIC")


def upgrade() -> None:
    _apply(OPTIONAL)
    op.create_table(
        TABLE,
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("status_id", sa.String(length=128), nullable=False),
        sa.Column(
            "posted_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status_id ~ '^[A-Za-z0-9._~-]{1,128}$'", name=op.f(f"ck_{TABLE}_status_id_segment")
        ),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["action_runs.id"],
            name=op.f(f"fk_{TABLE}_run_id_action_runs"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("run_id", name=op.f(f"pk_{TABLE}")),
    )
    op.execute(f"CREATE POLICY {TABLE}_select ON {TABLE} FOR SELECT TO app_rw USING ({SYSTEM})")
    op.execute(
        f"CREATE POLICY {TABLE}_insert ON {TABLE} FOR INSERT TO app_rw WITH CHECK ({SYSTEM})"
    )
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {TABLE} FROM app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT ON {TABLE} TO app_rw")


def downgrade() -> None:
    op.drop_table(TABLE)
    _apply(OPTIONAL_0049)
