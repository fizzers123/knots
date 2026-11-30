"""AN-063: the team topic ``hr_legal`` (HR Employee Relations and Legal).

ADR 0020 U4 makes the topic data per team, never derived from the capability. The teams
that decide the steps of an insider case (ADR 0029 IR5, IR7: ``hr-er``, ``legal``) carry
``ticketing`` like the IT Service Desk, Vulnerability Management and the DPO teams, and had
the topic ``detection_response``: internal audit's sidebar showed them under "Detection and
response". They get their own topic.

- ``ck_assignment_groups_topic`` gains ``hr_legal`` (set explicitly; the default per
  capability of ``assignment_groups_default_topic`` is unchanged).

Nothing is written: the demo seed sets the topic of ``hr-er`` and ``legal``, and an
installation sets its own teams' topics. The downgrade refuses while a team has the topic
``hr_legal``; it never moves a team to another topic silently.

Value sets are frozen as at this revision: a migration never imports live enums.

Revision ID: 0063
Revises: 0062 (renumbered at merge if another 0063 lands first).
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0063"
down_revision: str | None = "0062"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TOPICS_0048 = (
    "detection_response",
    "network_firewall",
    "identity",
    "exposure",
    "data_protection",
)
TOPICS = (*TOPICS_0048, "hr_legal")
CHECK = "ck_assignment_groups_topic"

REFUSE_DOWNGRADE = """
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM assignment_groups WHERE topic = 'hr_legal') THEN
        RAISE EXCEPTION 'downgrade of 0063 refused: a team still has the topic hr_legal; '
            'set its topic first (the downgrade never moves a team silently)';
    END IF;
END
$$
"""


def _topics(topics: Sequence[str]) -> None:
    values = ", ".join(f"'{t}'" for t in topics)
    op.execute(
        f"ALTER TABLE assignment_groups DROP CONSTRAINT {CHECK}, "
        f"ADD CONSTRAINT {CHECK} CHECK (topic IN ({values}))"
    )


def upgrade() -> None:
    _topics(TOPICS)


def downgrade() -> None:
    op.execute(REFUSE_DOWNGRADE)
    _topics(TOPICS_0048)
