"""The integrity sweep: test data and real work items never trade places (security review
LR-5, LR-12).

``testing`` hides a work item from every queue, count, SLA and notification, and the
system team ``knots-canary`` is never a queue. The database refuses a ``knots-canary``
item without ``testing`` at commit (migration 0015), and the API refuses the team for a
person. But the API and the worker share one database login, and system scope is a
setting that login can turn on itself (``docs/threat-model.md`` section 11). So this
sweep (task ``vibesoar.canary.integrity``, every 5 minutes) looks for what only a
tampering, or a bug, leaves behind:

- ``untagged_canary_item``: a work item of ``knots-canary`` without ``testing``
  (hidden from every queue);
- ``testing_outside_canary_team``: a ``testing`` item in another team;
- ``unregistered_testing_item``: a ``testing`` item without signals, or with a signal
  that is not a registered canary signal.

Each finding raises ``vibesoar_canary_integrity_violations{kind}`` (the current count, an
alert rule fires on anything above 0) and, once per item and kind, one
``canary.integrity_violation`` event: an audit record and a system note on the item
("possible tampering"). Ids and kind codes only, never a value. The sweep only reports:
it never changes a tag, so it cannot be used to hide anything either.
"""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

import structlog
from prometheus_client import Counter, Gauge
from pydantic import JsonValue
from sqlalchemy import ColumnElement, String, and_, any_, cast, exists, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.content_tests import CANARY_TEAM_ID
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope

log = structlog.get_logger("vibesoar.canary.integrity")

EVENT: Final = "canary.integrity_violation"
MAX_PER_KIND: Final = 500


class Violation(StrEnum):
    UNTAGGED_CANARY_ITEM = "untagged_canary_item"
    TESTING_OUTSIDE_CANARY_TEAM = "testing_outside_canary_team"
    UNREGISTERED_TESTING_ITEM = "unregistered_testing_item"


VIOLATIONS = Gauge(
    "vibesoar_canary_integrity_violations",
    "Work items whose test-data markers do not hold together (possible tampering), per kind.",
    ["kind"],
)
REPORTED = Counter(
    "vibesoar_canary_integrity_reported_total",
    "Integrity violations reported for the first time (one audit record each), per kind.",
    ["kind"],
)


@dataclass
class IntegrityReport:
    found: dict[Violation, list[str]] = field(default_factory=dict)
    reported: dict[Violation, list[str]] = field(default_factory=dict)

    @property
    def clean(self) -> bool:
        return not any(self.found.values())


def _tagged_testing() -> ColumnElement[bool]:
    return exists().where(
        db.TicketTag.ticket_id == db.Ticket.id, db.TicketTag.tag_id == TESTING_TAG
    )


def _unregistered_signal() -> ColumnElement[bool]:
    """A signal of the item that is not ``testing`` or that no canary run registered."""
    registered = exists().where(
        cast(db.Signal.id, String) == any_(db.CanaryRun.registered_signal_ids)
    )
    return exists().where(
        db.Signal.ticket_id == db.Ticket.id,
        or_(db.Signal.testing.is_(False), ~registered),
    )


async def _ids(session: AsyncSession, condition: ColumnElement[bool]) -> list[str]:
    rows = await session.scalars(
        select(db.Ticket.id).where(condition).order_by(db.Ticket.id).limit(MAX_PER_KIND)
    )
    return [str(r) for r in rows]


async def find(session: AsyncSession) -> dict[Violation, list[str]]:
    """Every violation, by kind (session in system scope)."""
    in_team = db.Ticket.assignment_group_id == CANARY_TEAM_ID
    tagged = _tagged_testing()
    has_signal = exists().where(db.Signal.ticket_id == db.Ticket.id)
    return {
        Violation.UNTAGGED_CANARY_ITEM: await _ids(session, and_(in_team, ~tagged)),
        Violation.TESTING_OUTSIDE_CANARY_TEAM: await _ids(session, and_(tagged, ~in_team)),
        Violation.UNREGISTERED_TESTING_ITEM: await _ids(
            session, and_(tagged, or_(~has_signal, _unregistered_signal()))
        ),
    }


async def _already_reported(session: AsyncSession, ticket_id: str, kind: Violation) -> bool:
    found = await session.scalar(
        select(db.OutboxEvent.id)
        .where(
            db.OutboxEvent.event_type == EVENT,
            db.OutboxEvent.aggregate_id == ticket_id,
            db.OutboxEvent.payload["kind"].astext == kind.value,
        )
        .limit(1)
    )
    return found is not None


def _emit(session: AsyncSession, ticket_id: str, kind: Violation) -> None:
    payload: dict[str, JsonValue] = {
        "ticketId": ticket_id,
        "kind": kind.value,
        "verb": "flagged a possible tampering with test data:",
        "object": kind.value,
    }
    session.add(
        db.OutboxEvent(
            event_type=EVENT,
            aggregate_type="ticket",
            aggregate_id=ticket_id,
            actor_id=None,
            payload=payload,
        )
    )


async def sweep(sessions: async_sessionmaker[AsyncSession]) -> IntegrityReport:
    report = IntegrityReport()
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        report.found = await find(session)
        for kind, ticket_ids in report.found.items():
            VIOLATIONS.labels(kind.value).set(len(ticket_ids))
            fresh = [t for t in ticket_ids if not await _already_reported(session, t, kind)]
            for ticket_id in fresh:
                _emit(session, ticket_id, kind)
            if fresh:
                REPORTED.labels(kind.value).inc(len(fresh))
            report.reported[kind] = fresh
    if not report.clean:
        log.warning(
            "test data integrity violated",
            **{k.value: len(v) for k, v in report.found.items()},
        )
    return report
