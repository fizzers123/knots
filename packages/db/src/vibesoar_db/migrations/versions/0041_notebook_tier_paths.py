"""FT-012: a flow kind's notebook in its kind's folder.

Since FT-012 every notebook of ``capabilities/<capability>/`` lives in its kind's folder
(``silver/``, ``gold/``, ``decide/``, ``enrich/`` for the flow kinds;
``vibesoar_contracts.notebooks.KIND_FOLDERS``). ``flows.repository_path`` of a notebook
flow names its file (migration 0027's ``ck_flows_repository_path``); this revision lets it
name the file in the kind's folder as well as the flat path of before the move, so the
sync can update a row when it reads the moved notebook (``notebooks.sync``, as it moved a
flow's row from ``flows/<id>/`` in ND13), and a row it has not seen since stays valid.
The folder of a flow kind is the kind's own value, so the check derives it from
``notebook_kind``. Ids, versions and hashes do not change.

The downgrade puts every row back to the flat path first (the same notebook), then
restores 0027's check.

Revision ID: 0041
Revises: 0040 (FT-080's outbox append check; renumbered at merge if the order changes)
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0041"
down_revision: str | None = "0040"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

FLOW_PATH = "^flows/[a-z0-9][a-z0-9_-]{0,63}/$"
FLAT = "'capabilities/' || capability_id || '/' || notebook_stem || '.ipynb'"
TIERED = (
    "'capabilities/' || capability_id || '/' || notebook_kind::text || '/' "
    "|| notebook_stem || '.ipynb'"
)
CHECK_0027 = (
    f"repository_path ~ '{FLOW_PATH}' OR (notebook_stem IS NOT NULL AND repository_path = {FLAT})"
)
CHECK = (
    f"repository_path ~ '{FLOW_PATH}' OR (notebook_stem IS NOT NULL AND repository_path IN "
    f"({FLAT}, {TIERED}))"
)


def upgrade() -> None:
    op.drop_constraint(op.f("ck_flows_repository_path"), "flows", type_="check")
    op.create_check_constraint(op.f("ck_flows_repository_path"), "flows", CHECK)


def downgrade() -> None:
    op.execute(
        f"UPDATE flows SET repository_path = {FLAT} "  # noqa: S608 - constants only
        f"WHERE notebook_stem IS NOT NULL AND repository_path = {TIERED}"
    )
    op.drop_constraint(op.f("ck_flows_repository_path"), "flows", type_="check")
    op.create_check_constraint(op.f("ck_flows_repository_path"), "flows", CHECK_0027)
