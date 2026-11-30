"""AN-011: a recorded submission keeps the reasons for a late notification.

GDPR Art. 33(1), second sentence: a notification later than 72 hours "shall be
accompanied by reasons for the delay". ``createReportSubmission`` requires them for a
late ``statutory`` rule of a privacy regime (``422 delay_reason_required``, ADR 0028 PD5),
and ADR 0028 PD5 stores them with the submission and shows them in the register
(``vibesoar_contracts.compliance.Submission.delayReason``).

``report_submissions.delay_reason``: plain text, absent for a submission on time; when
present, 1 to 2000 characters (``MAX_DELAY_REASON``). Existing rows keep ``NULL``. The
downgrade drops the column.

Revision ID: 0051
Revises: 0050 (AN-020's insider cases)
"""

from collections.abc import Sequence
from typing import Final

import sqlalchemy as sa
from alembic import op

revision: str = "0051"
down_revision: str | None = "0050"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE: Final = "report_submissions"
CHECK: Final = "ck_report_submissions_delay_reason_length"


def upgrade() -> None:
    op.add_column(TABLE, sa.Column("delay_reason", sa.Text(), nullable=True))
    op.create_check_constraint(
        op.f(CHECK),
        TABLE,
        "delay_reason IS NULL OR char_length(delay_reason) BETWEEN 1 AND 2000",
    )


def downgrade() -> None:
    op.drop_constraint(op.f(CHECK), TABLE, type_="check")
    op.drop_column(TABLE, "delay_reason")
