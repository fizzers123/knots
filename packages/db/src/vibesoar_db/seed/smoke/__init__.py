"""A handful of rows for tests and quick checks. Idempotent through ON CONFLICT."""

from datetime import UTC, datetime

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from vibesoar_db.models import AssignmentGroup, Base, GroupMember, SlaPolicy, Ticket, User
from vibesoar_db.rls import as_system_writer

CREATED = datetime(2026, 10, 27, 7, 42, tzinfo=UTC)


def seed(session: Session) -> None:
    """Written as app_rw in system scope: the tables have FORCE ROW LEVEL SECURITY (0010)."""
    rows: list[tuple[type[Base], dict[str, object]]] = [
        (User, {"id": "smoke-analyst", "display_name": "Smoke Analyst", "roles": ["analyst_l2"]}),
        (
            AssignmentGroup,
            {
                "id": "smoke-soc",
                "name": "Smoke SOC",
                "capability": "detection",
                "topic": "detection_response",
            },
        ),
        (GroupMember, {"group_id": "smoke-soc", "user_id": "smoke-analyst"}),
        (
            SlaPolicy,
            {
                "id": "smoke-high",
                "name": "Smoke high",
                "priority": "high",
                "targets": {"containment": 60},
            },
        ),
        (
            Ticket,
            {
                "id": "SEC-INC-0001",
                "type": "incident",
                "title": "Smoke test incident",
                "state": "new",
                "priority": "high",
                "classification": "internal",
                "assignment_group_id": "smoke-soc",
                "assignee_id": "smoke-analyst",
                "sla_policy_id": "smoke-high",
                "created_at": CREATED,
            },
        ),
    ]
    with as_system_writer(session):
        for model, values in rows:
            session.execute(insert(model).values(**values).on_conflict_do_nothing())
