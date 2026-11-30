"""FT-021: Exabeam is an optional connector.

``vibesoar_contracts.connector_content.OPTIONAL_CONNECTORS`` gains ``exabeam`` (the external
UEBA product, never activated at first start). 0024 names the optional connectors in two
places of the database, as at its revision; both now name ``exabeam`` too, so its first
promotion may name no previous version, exactly as the lakehouse's:

- ``ck_connector_activations_switch_names_previous``;
- ``connector_activations_first_promotion`` (``BEFORE INSERT``): still refused when the
  connector has any earlier activation.

Nothing else changes; the downgrade restores 0024's list.

Revision ID: 0037
Revises: 0036 (FT-040's SLA configuration domain)
"""

from collections.abc import Sequence
from typing import Final

from alembic import op

revision: str = "0037"
down_revision: str | None = "0036"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OPTIONAL_0024: Final = ("databricks-lakehouse",)
OPTIONAL: Final = ("databricks-lakehouse", "exabeam")
"""``OPTIONAL_CONNECTORS`` as at this revision."""
SWITCH_CHECK: Final = "ck_connector_activations_switch_names_previous"
SWITCH_0020: Final = "(kind IN ('baseline', 'stop', 'resume')) = (from_version_id IS NULL)"
PROMOTION_FUNCTION: Final = "connector_activations_first_promotion"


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


def downgrade() -> None:
    _apply(OPTIONAL_0024)
