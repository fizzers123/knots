"""FT-040: the configuration domain ``sla``.

``config_versions``, ``config_activations`` and ``config_loads`` name their domain in the
column ``domain``, a ``VARCHAR(40)`` with the check constraint ``ck_<table>_config_domain``
(migration 0019: ``sa.Enum(..., native_enum=False, create_constraint=True)``, ``rbac``
only; there is no PostgreSQL enum type). The second domain, SLA policies as versioned
configuration (ADR 0017 CF-051), replaces the three checks with ``rbac`` and ``sla``.
Nothing else changes: every table of the life cycle is per domain already.

The downgrade restores 0019's checks; it fails while a row of ``sla`` exists, so no
version of ``sla`` loses its domain silently.

Revision ID: 0036
Revises: 0035 (NB-050b's action run chains)
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0036"
down_revision: str | None = "0035"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


TABLES = ("config_versions", "config_activations", "config_loads")
DOMAINS_0019 = ("rbac",)
DOMAINS = ("rbac", "sla")
"""``ConfigDomainId`` as at this revision."""


def _replace_checks(domains: Sequence[str]) -> None:
    allowed = ", ".join(f"'{d}'" for d in domains)
    for table in TABLES:
        name = op.f(f"ck_{table}_config_domain")
        op.drop_constraint(name, table, type_="check")
        op.create_check_constraint(name, table, f"domain IN ({allowed})")


def upgrade() -> None:
    _replace_checks(DOMAINS)


def downgrade() -> None:
    _replace_checks(DOMAINS_0019)
