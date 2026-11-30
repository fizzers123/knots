"""RD-001: a team's topic (ADR 0020 U4), ``assignment_groups.topic``.

The topic says what a team works on, as the person reads it: the sidebar groups the team
queues by it. It is data per team, never derived from the capability at read time.

Upgrade
    1. Add the column, nullable.
    2. Backfill every existing row by its capability: ``detection``, ``orchestration``,
       ``ueba``, ``sandbox`` -> ``detection_response``; ``firewall_policy`` ->
       ``network_firewall``; ``identity`` and ``ticketing`` -> ``identity``. Then set
       ``vulnerability-management`` to ``exposure`` explicitly: it carries ``ticketing``
       like the IT Service Desk, but belongs to Exposure.
    3. ``NOT NULL`` and the CHECK ``ck_assignment_groups_topic`` on the four values of
       ``vibesoar_contracts.enums.Topic``.
    4. The insert trigger ``assignment_groups_default_topic``: an insert that names no
       topic gets the default of step 2 for its capability, so the writers that create a
       team from its capability alone (the detection routing table, the smoke seed, the
       canary team) keep working. A topic that is named is kept as it is; ``exposure`` is
       only ever set explicitly. An unknown capability is refused as a ``check_violation``,
       as the capability's own CHECK would.

Downgrade drops the trigger, its function, the CHECK and the column.

Revision ID: 0025
Revises: 0024 (layers review)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0025"
down_revision: str | None = "0024"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "assignment_groups"
TOPICS = ("detection_response", "network_firewall", "identity", "exposure")
"""The values of ``vibesoar_contracts.enums.Topic`` at this revision."""

BY_CAPABILITY = {
    "detection": "detection_response",
    "orchestration": "detection_response",
    "ueba": "detection_response",
    "sandbox": "detection_response",
    "firewall_policy": "network_firewall",
    "identity": "identity",
    "ticketing": "identity",
}
"""The backfill and the insert default (ADR 0020 U4, backlog RD-001)."""

EXPLICIT = {"vulnerability-management": "exposure"}
"""Teams whose topic is not their capability's default."""

COMMENT = "What the team works on (ADR 0020 U4, migration 0025)."
CHECK = "topic"
FUNCTION = "assignment_groups_default_topic"
TRIGGER = "assignment_groups_default_topic"

_CASES = "\n".join(f"        WHEN '{c}' THEN '{t}'" for c, t in BY_CAPABILITY.items())
FUNCTION_SQL = f"""
CREATE FUNCTION {FUNCTION}() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.topic IS NULL THEN
        NEW.topic := CASE NEW.capability
{_CASES}
        END;
        IF NEW.topic IS NULL THEN
            RAISE EXCEPTION 'assignment group % has an unknown capability', NEW.id
                USING ERRCODE = 'check_violation', CONSTRAINT = 'ck_{TABLE}_capability';
        END IF;
    END IF;
    RETURN NEW;
END
$$
"""


def upgrade() -> None:
    op.add_column(TABLE, sa.Column("topic", sa.String(length=40), nullable=True, comment=COMMENT))
    cases = " ".join(f"WHEN '{c}' THEN '{t}'" for c, t in BY_CAPABILITY.items())
    op.execute(f"UPDATE {TABLE} SET topic = CASE capability {cases} END")  # noqa: S608 SQL from this revision's constants, never input
    for group_id, topic in EXPLICIT.items():
        op.execute(
            sa.text(f"UPDATE {TABLE} SET topic = :topic WHERE id = :id").bindparams(  # noqa: S608 SQL from this revision's constants, never input
                topic=topic, id=group_id
            )
        )
    op.alter_column(TABLE, "topic", existing_type=sa.String(length=40), nullable=False)
    values = ", ".join(f"'{t}'" for t in TOPICS)
    op.create_check_constraint(op.f(f"ck_{TABLE}_{CHECK}"), TABLE, f"topic IN ({values})")
    op.execute(FUNCTION_SQL)
    op.execute(
        f"CREATE TRIGGER {TRIGGER} BEFORE INSERT ON {TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {FUNCTION}()"
    )


def downgrade() -> None:
    op.execute(f"DROP TRIGGER IF EXISTS {TRIGGER} ON {TABLE}")
    op.execute(f"DROP FUNCTION IF EXISTS {FUNCTION}()")
    op.drop_constraint(op.f(f"ck_{TABLE}_{CHECK}"), TABLE, type_="check")
    op.drop_column(TABLE, "topic")
