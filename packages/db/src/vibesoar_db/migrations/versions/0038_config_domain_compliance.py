"""FT-050: the configuration domain ``compliance``.

``config_versions``, ``config_activations`` and ``config_loads`` name their domain in the
column ``domain``, a ``VARCHAR(40)`` with the check constraint ``ck_<table>_config_domain``
(migration 0019; 0036 added ``sla``). The third domain, reporting regimes and control
frameworks as versioned configuration (ADR 0017 CF-052), replaces the three checks with
``rbac``, ``sla`` and ``compliance``. Nothing else changes: every table of the life cycle
is per domain already, and approvals of subject ``config_version`` name the version.

The downgrade restores 0036's checks; it fails while a row of ``compliance`` exists, so no
version of ``compliance`` loses its domain silently.

Revision ID: 0038
Revises: 0037 (FT-021's Exabeam connector)
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0038"
down_revision: str | None = "0037"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


TABLES = ("config_versions", "config_activations", "config_loads")
DOMAINS_0036 = ("rbac", "sla")
DOMAINS = ("rbac", "sla", "compliance")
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
    _replace_checks(DOMAINS_0036)
