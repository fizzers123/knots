"""AN-043: ``gold_commit_marks``, the Gold version each capability's stored Gold comes from.

An equivalence run of a capability's PROD Gold version compares its consumers against the
stored Gold (``gold_records``), which only the Gold runtime writes, after its host has
loaded the version, started its kernel and committed a tick. A run asked for right after a
promotion read the stored Gold of before: empty after the first promotion (every output
``(missing)``, the failed runs of every demo reset), or the previous version's after a
later one (a run of version 2 passing on version 1's Gold). One row per capability says
whose Gold is stored:

- ``notebook_version`` and ``notebook_sha256``: the Gold version of the latest committed
  tick, written in the same transaction as that tick's records (a tick that wrote nothing
  writes its row too), so the row never names records that were not committed;
- ``committed_at``: that transaction's time;
- ``caught_up_at``: the latest commit of this version and hash that left nothing more to
  read (the bootstrap complete, no full chunk of changes pending); ``NULL`` until the
  version's first such commit. A commit that leaves more to read keeps the time of the same
  version's previous one: the stored Gold was complete then and nothing is deleted since.

A run of the PROD version compares only once the row names that version and hash with
``caught_up_at`` set (``vibesoar_worker.capability_data.equivalence``).

``gold_equivalence_runs.code`` (nullable): why a failed run compared nothing, one of the
worker's codes (``version_mismatch``, ``no_consumer``, ``candidate_failed``,
``gold_not_current``), never free text; only on a failed run. A run that compared outputs
and found differing ones has none. Rows before this migration keep ``NULL``.

Ids, versions, hashes and times only, never a record value. Forced row level security:
system scope only (the Gold runtime writes, the equivalence run reads, both in system
scope), as ``scheduled_reads``.

Revision ID: 0058
Revises: 0057 (AN-044's insider start approvals)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0058"
down_revision: str | None = "0057"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SYSTEM = "vibesoar_system_scope()"
TABLE = "gold_commit_marks"
RUNS = "gold_equivalence_runs"
CODES = ("version_mismatch", "no_consumer", "candidate_failed", "gold_not_current")
CAPABILITIES = (
    "detection",
    "orchestration",
    "firewall_policy",
    "identity",
    "ueba",
    "sandbox",
    "ticketing",
)


def upgrade() -> None:
    capability = sa.Enum(
        *CAPABILITIES, name="capability", native_enum=False, create_constraint=True, length=40
    )
    op.create_table(
        TABLE,
        sa.Column("capability", capability, nullable=False),
        sa.Column("notebook_version", sa.Integer(), nullable=False),
        sa.Column("notebook_sha256", sa.String(length=64), nullable=False),
        sa.Column("committed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("caught_up_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "capability <> 'orchestration'", name=op.f(f"ck_{TABLE}_capability_has_gold")
        ),
        sa.CheckConstraint("notebook_version >= 1", name=op.f(f"ck_{TABLE}_version_positive")),
        sa.CheckConstraint(
            "notebook_sha256 ~ '^[0-9a-f]{64}$'", name=op.f(f"ck_{TABLE}_notebook_sha256_hex")
        ),
        sa.CheckConstraint(
            "caught_up_at IS NULL OR caught_up_at <= committed_at",
            name=op.f(f"ck_{TABLE}_caught_up_not_after_commit"),
        ),
        sa.PrimaryKeyConstraint("capability", name=op.f(f"pk_{TABLE}")),
    )
    op.execute(
        f"CREATE POLICY {TABLE}_system ON {TABLE} FOR ALL TO app_rw "
        f"USING ({SYSTEM}) WITH CHECK ({SYSTEM})"
    )
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {TABLE} FROM PUBLIC, app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {TABLE} TO app_rw")

    op.add_column(RUNS, sa.Column("code", sa.String(length=40), nullable=True))
    known = ", ".join(f"'{c}'" for c in CODES)
    op.create_check_constraint(
        op.f(f"ck_{RUNS}_code_known"),
        RUNS,
        f"code IS NULL OR (status = 'failed' AND code IN ({known}))",
    )


def downgrade() -> None:
    op.drop_constraint(op.f(f"ck_{RUNS}_code_known"), RUNS, type_="check")
    op.drop_column(RUNS, "code")
    op.drop_table(TABLE)
