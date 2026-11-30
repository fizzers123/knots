"""NB-050b: ``action_runs.planned_connector_chain`` and ``connector_chain``.

Under ``VIBESOAR_CONNECTOR_SOURCE=notebooks`` a run is planned on, and executed by, the PROD
version of its action's Act notebook (NB-050). Its version number alone cannot tell an Act
notebook version from a connector definition version of the same number, so the run names
the ``connector_versions`` chain of each: the connector id for a definition,
``<capability>--act-<source>-<action>`` for an Act notebook. Both nullable: a code connector
has none, and runs before this revision keep ``NULL`` (their chain was not recorded). A
chain always names its version (``chains_name_their_versions``). ``app_rw`` keeps its grants
on ``action_runs`` (the new columns are covered by the table grants).

Revision ID: 0035
Revises: 0034 (NB-037's canary records)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0035"
down_revision: str | None = "0034"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "action_runs", sa.Column("planned_connector_chain", sa.String(length=64), nullable=True)
    )
    op.add_column("action_runs", sa.Column("connector_chain", sa.String(length=64), nullable=True))
    op.create_check_constraint(
        op.f("ck_action_runs_chains_name_their_versions"),
        "action_runs",
        "(planned_connector_chain IS NULL OR planned_connector_version IS NOT NULL) "
        "AND (connector_chain IS NULL OR connector_version IS NOT NULL)",
    )


def downgrade() -> None:
    op.drop_constraint(
        op.f("ck_action_runs_chains_name_their_versions"), "action_runs", type_="check"
    )
    op.drop_column("action_runs", "connector_chain")
    op.drop_column("action_runs", "planned_connector_chain")
