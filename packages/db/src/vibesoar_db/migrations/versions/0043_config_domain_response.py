"""FT-031: the configuration domain ``response``.

``config_versions``, ``config_activations`` and ``config_loads`` name their domain in the
column ``domain``, a ``VARCHAR(40)`` with the check constraint ``ck_<table>_config_domain``
(migration 0019, replaced for each later domain: 0036 ``sla``, 0038 ``compliance``, 0039
``connectors``, 0042 ``detection`` of FT-030). The sixth domain, the configured values of
every playbook (ADR 0017 CF-055, ADR 0025 S6), replaces the three checks with ``rbac``,
``sla``, ``compliance``, ``connectors``, ``detection`` and ``response``. Nothing else
changes: every table of the life cycle is per domain already, and a playbook run keeps
its configuration in its queue payload (``PlaybookRunRef.configuration``), so no table is
needed.

The downgrade restores 0042's checks; it fails while a row of ``response`` exists, so no
version of ``response`` loses its domain silently.

Revision ID: 0043
Revises: 0042 (FT-030's ``detection`` domain).
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0043"
down_revision: str | None = "0042"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


TABLES = ("config_versions", "config_activations", "config_loads")
DOMAINS_0042 = ("rbac", "sla", "compliance", "connectors", "detection")
DOMAINS = ("rbac", "sla", "compliance", "connectors", "detection", "response")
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
    _replace_checks(DOMAINS_0042)
