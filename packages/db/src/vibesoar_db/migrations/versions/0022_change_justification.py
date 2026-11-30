"""BD-001: a mandatory justification instead of a change work item (ADR 0017 C7, ADR 0018
K15, ADR 0019 LAYERS L9 and L14).

The bank's change management is outside KNOTS (the user's decision of 2026-11-03), so no
life cycle of versioned content names an ``SVC-REQ`` any more. On every table that held
the change work item, ``change_ticket_id`` becomes ``justification`` (``text``):

- ``config_versions`` and ``connector_versions``: given at deploy-test, required from TEST
  on (``ck_<table>_deployed_with_justification``, the former ``deployed_with_change_item``);
- ``reprocess_runs``: given with the request, required;
- ``layer_backends``: given with an activation, required for one
  (``ck_layer_backends_activation_has_evidence`` follows the renamed column).

The ``SVC-REQ`` format checks are replaced by ``ck_<table>_justification_is_plain_text``:
trimmed, 20 to 2000 characters, no control character (as the contract
``vibesoar_contracts.config.Justification``). An existing id becomes the text
``"Change work item <id>"``. The type change rewrites the rows without firing the row
triggers, so the append-only tables keep their triggers and no row is updated.

The column grants of ``app_rw`` follow the renamed columns. The downgrade turns the texts
back into ids and refuses (changing nothing) while any justification is not one this
migration wrote: a free text has no work item to return to.
"""

import sqlalchemy as sa
from alembic import op

revision: str = "0022"
down_revision: str | None = "0021"
branch_labels: str | None = None
depends_on: str | None = None

PREFIX = "Change work item "
CHANGE_ITEM = "^SVC-REQ-[0-9]{4,9}$"
"""The format check of 0019 to 0021, restored by the downgrade."""
MIGRATED = f"^{PREFIX}SVC-REQ-[0-9]{{4,9}}$"
JUSTIFICATION = (
    "char_length(justification) BETWEEN 20 AND 2000 "
    "AND justification = btrim(justification) "
    "AND justification !~ '[\\x01-\\x1f\\x7f-\\x9f]'"
)
TABLES = ("config_versions", "connector_versions", "reprocess_runs", "layer_backends")
DEPLOYED = ("config_versions", "connector_versions")
"""The tables whose ``deployed_with_*`` check names the change item."""
OLD_CHECK = "change_item_is_service_request"
NEW_CHECK = "justification_is_plain_text"
GUARD = """
DO $$
DECLARE
    v_free bigint;
BEGIN
    SELECT sum(n) INTO v_free FROM (<free>) AS t;
    IF v_free > 0 THEN
        RAISE EXCEPTION '% justification(s) name no change work item: '
            'migration 0022 is not downgraded', v_free
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$$
"""
"""Refuses the downgrade, changing nothing, while a justification is free text."""


def upgrade() -> None:
    for table in TABLES:
        op.drop_constraint(op.f(f"ck_{table}_{OLD_CHECK}"), table, type_="check")
        op.alter_column(table, "change_ticket_id", new_column_name="justification")
        op.alter_column(
            table,
            "justification",
            type_=sa.Text(),
            existing_type=sa.String(length=32),
            postgresql_using=f"'{PREFIX}' || justification",
        )
        op.create_check_constraint(op.f(f"ck_{table}_{NEW_CHECK}"), table, JUSTIFICATION)
    for table in DEPLOYED:
        op.execute(
            f"ALTER TABLE {table} RENAME CONSTRAINT ck_{table}_deployed_with_change_item "
            f"TO ck_{table}_deployed_with_justification"
        )


def downgrade() -> None:
    free = " UNION ALL ".join(
        f"SELECT count(*) AS n FROM {table} WHERE justification !~ '{MIGRATED}'"  # noqa: S608 SQL from this revision's constants, never input
        for table in TABLES
    )
    op.execute(GUARD.replace("<free>", free))
    for table in DEPLOYED:
        op.execute(
            f"ALTER TABLE {table} RENAME CONSTRAINT ck_{table}_deployed_with_justification "
            f"TO ck_{table}_deployed_with_change_item"
        )
    for table in TABLES:
        op.drop_constraint(op.f(f"ck_{table}_{NEW_CHECK}"), table, type_="check")
        op.alter_column(
            table,
            "justification",
            type_=sa.String(length=32),
            existing_type=sa.Text(),
            postgresql_using=f"substr(justification, {len(PREFIX) + 1})",
        )
        op.alter_column(table, "justification", new_column_name="change_ticket_id")
        op.create_check_constraint(
            op.f(f"ck_{table}_{OLD_CHECK}"), table, f"change_ticket_id ~ '{CHANGE_ITEM}'"
        )
