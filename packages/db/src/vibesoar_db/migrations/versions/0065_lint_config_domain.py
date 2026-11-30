"""AN-074: the configuration domain ``lint``, a bank's own lint rules.

- ``ck_<table>_config_domain`` of ``config_versions``, ``config_activations`` and
  ``config_loads`` gains ``lint``. The contract value ``ConfigDomainId.LINT`` lands with
  its registry entry (``vibesoar_policy.config.lint.spec.LintSpec``).

Nothing is written: the first start (or the demo reset) activates the shipped baseline as
version 1, as for every domain. The downgrade refuses while any configuration row of the
domain exists (a version, an activation or a load); it never deletes the record of a
bank's rules silently.

Value sets are frozen as at this revision: a migration never imports live enums.

Revision ID: 0065
Revises: 0064 (AN-060; after AN-063's 0063). Renumbered at merge if the chain moves again.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0065"
down_revision: str | None = "0064"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CONFIG_TABLES = ("config_versions", "config_activations", "config_loads")
DOMAINS_0050 = (
    "rbac",
    "sla",
    "compliance",
    "connectors",
    "detection",
    "response",
    "privacy",
    "insider",
)
DOMAINS = (*DOMAINS_0050, "lint")

REFUSE_DOWNGRADE = """
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM config_versions WHERE domain = 'lint')
        OR EXISTS (SELECT 1 FROM config_activations WHERE domain = 'lint')
        OR EXISTS (SELECT 1 FROM config_loads WHERE domain = 'lint') THEN
        RAISE EXCEPTION 'downgrade of 0065 refused: the lint configuration domain has rows; '
            'the downgrade never deletes the record of a bank''s rules';
    END IF;
END
$$
"""


def _domains(domains: Sequence[str]) -> None:
    values = ", ".join(f"'{d}'" for d in domains)
    for table in CONFIG_TABLES:
        name = f"ck_{table}_config_domain"
        op.execute(
            f"ALTER TABLE {table} DROP CONSTRAINT {name}, "
            f"ADD CONSTRAINT {name} CHECK (domain IN ({values}))"
        )


def upgrade() -> None:
    _domains(DOMAINS)


def downgrade() -> None:
    op.execute(REFUSE_DOWNGRADE)
    _domains(DOMAINS_0050)
