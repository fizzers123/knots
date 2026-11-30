"""FT-061: the configuration domain ``connectors``.

``config_versions``, ``config_activations`` and ``config_loads`` name their domain in the
column ``domain``, a ``VARCHAR(40)`` with the check constraint ``ck_<table>_config_domain``
(migration 0019, replaced by 0036 for ``sla`` and by 0038 for ``compliance``, FT-050). The
fourth domain, connector instances and step providers as versioned configuration (ADR 0017
CF-053, ADR 0018 K9), replaces the three checks with ``rbac``, ``sla``, ``compliance`` and
``connectors``. Nothing else changes: every table
of the life cycle is per domain already, and an instance holds secret references only,
never a value, so no column for a secret exists or is needed.

The downgrade restores 0038's checks; it fails while a row of ``connectors`` exists, so no
version of ``connectors`` loses its domain silently.

Revision ID: 0039
Revises: 0038 (FT-050's ``compliance`` domain, after FT-021's 0037).
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0039"
down_revision: str | None = "0038"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


TABLES = ("config_versions", "config_activations", "config_loads")
DOMAINS_0038 = ("rbac", "sla", "compliance")
DOMAINS = ("rbac", "sla", "compliance", "connectors")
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
    _replace_checks(DOMAINS_0038)
