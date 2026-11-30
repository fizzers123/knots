"""AN-032: the TAXII 2.1 CTI connector ``taxii-cti`` is an optional connector.

``vibesoar_contracts.connector_content.OPTIONAL_CONNECTORS`` gains ``taxii-cti`` (ADR 0030
CT1: any TAXII 2.1 server, never activated at first start). 0037 names the optional
connectors in two places of the database, as at its revision; both now name ``taxii-cti``
too, so its first promotion may name no previous version, exactly as Exabeam's:

- ``ck_connector_activations_switch_names_previous``;
- ``connector_activations_first_promotion`` (``BEFORE INSERT``): still refused when the
  connector has any earlier activation.

Nothing else changes; the downgrade restores 0037's list. The number follows AN-010's
0048; the merge queue sets ``down_revision`` to the head at merge time.

Revision ID: 0049
Revises: 0048 (AN-010's breach contracts)
"""

from collections.abc import Sequence
from typing import Final

from alembic import op

revision: str = "0049"
down_revision: str | None = "0048"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OPTIONAL_0037: Final = ("databricks-lakehouse", "exabeam")
OPTIONAL: Final = ("databricks-lakehouse", "exabeam", "taxii-cti")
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
    _apply(OPTIONAL_0037)
