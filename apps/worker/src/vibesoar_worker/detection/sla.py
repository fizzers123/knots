"""SLA clocks for detection tickets, with the rules of ``vibesoar_api.tickets.sla``.

The worker does not depend on ``vibesoar-api``, so this is a deliberate, minimal copy:
the same two storage shapes of ``sla_policies.targets``, the same choice (first valid
policy for the priority, by id) and the same working-day arithmetic (Monday to Friday in
Europe/Zurich, whole days, no holidays). Move both into a shared package when one exists.

**Which policy** (FT-040): once an ``sla`` version is loaded in the worker (``active_sla()``,
bound for every job by the configuration runtime), it decides
(``config/sla/assignments.yaml``) and the chosen policy's reference row is written when it
differs (:func:`ensure_policy_row`, the foreign key of ``tickets.sla_policy_id``); the
``sla_policies`` table no longer decides. Before it, the table decides as before.
"""

from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, time, timedelta
from typing import Annotated
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, StrictInt, ValidationError
from pydantic.alias_generators import to_camel
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Priority, TicketType
from vibesoar_contracts.ids import Slug
from vibesoar_contracts.tickets import SlaClock, SlaTarget
from vibesoar_db.models import SlaPolicy
from vibesoar_policy.config.sla.active import active_sla
from vibesoar_policy.config.sla.compiled import Policy
from vibesoar_policy.testing import sla_applies

WORKDAY_ZONE = ZoneInfo("Europe/Zurich")


class _TargetSpec(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, validate_by_name=True, extra="forbid")

    minutes: int = Field(gt=0)
    business_hours: bool = False


class _ListShape(BaseModel):
    model_config = ConfigDict(extra="forbid")

    targets: list[SlaTarget] = Field(min_length=1)


class _MapShape(BaseModel):
    model_config = ConfigDict(extra="forbid")

    targets: dict[Slug, Annotated[StrictInt, Field(gt=0)] | _TargetSpec] = Field(min_length=1)


def parse_targets(raw: Mapping[str, object]) -> list[SlaTarget] | None:
    """The stored targets, or ``None`` when the row has an unknown shape."""
    try:
        if isinstance(raw.get("targets"), list):
            return _ListShape.model_validate(dict(raw)).targets
        mapped = _MapShape.model_validate({"targets": dict(raw)}).targets
    except ValidationError:
        return None
    return [
        SlaTarget(name=name, minutes=spec)
        if isinstance(spec, int)
        else SlaTarget(name=name, minutes=spec.minutes, business_hours=spec.business_hours)
        for name, spec in mapped.items()
    ]


def applies(tags: Iterable[str]) -> bool:
    """Whether a new work item with ``tags`` gets SLA clocks (never for ``testing``)."""
    return sla_applies(tags)


async def ensure_policy_row(session: AsyncSession, policy: Policy) -> None:
    """The reference row of a policy of the loaded version, written when missing or
    different (as ``vibesoar_api.tickets.sla.ensure_policy_row``)."""
    targets = {
        "targets": [t.contract().model_dump(mode="json", by_alias=True) for t in policy.targets]
    }
    statement = insert(SlaPolicy).values(
        id=policy.id, name=policy.name, priority=policy.priority, targets=targets
    )
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=["id"],
            set_={"name": policy.name, "priority": policy.priority, "targets": targets},
            where=(SlaPolicy.name != policy.name)
            | (SlaPolicy.priority != policy.priority)
            | (SlaPolicy.targets != targets),
        )
    )


async def loaded_policy(
    session: AsyncSession, ticket_type: TicketType, priority: Priority
) -> tuple[bool, tuple[str, list[SlaTarget]] | None]:
    """``(True, choice)`` when an ``sla`` version is loaded (its choice, the row ensured;
    ``None``: no SLA), ``(False, None)`` before it (the caller reads the table then)."""
    loaded = active_sla()
    if loaded is None:
        return False, None
    policy = loaded.policy_for(ticket_type, priority)
    if policy is None:
        return True, None
    await ensure_policy_row(session, policy)
    return True, (policy.id, [t.contract() for t in policy.targets])


async def policy_for(
    session: AsyncSession, priority: Priority, ticket_type: TicketType = TicketType.INCIDENT
) -> tuple[str, list[SlaTarget]] | None:
    """The policy of a new detection incident: the loaded version's, else (before it)
    the first valid policy of the priority by id."""
    decided, chosen = await loaded_policy(session, ticket_type, priority)
    if decided:
        return chosen
    rows = await session.scalars(
        select(SlaPolicy).where(SlaPolicy.priority == priority).order_by(SlaPolicy.id)
    )
    for row in rows:
        targets = parse_targets(row.targets)
        if targets:
            return row.id, targets
    return None


def _add_working_minutes(start: datetime, minutes: int) -> datetime:
    current = start.astimezone(UTC)
    remaining = timedelta(minutes=minutes)
    while True:
        local = current.astimezone(WORKDAY_ZONE)
        next_midnight = datetime.combine(
            local.date() + timedelta(days=1), time(0), tzinfo=WORKDAY_ZONE
        ).astimezone(UTC)
        if local.weekday() >= 5:
            current = next_midnight
            continue
        available = next_midnight - current
        if remaining <= available:
            return current + remaining
        remaining -= available
        current = next_midnight


def due_at(start: datetime, target: SlaTarget) -> datetime:
    if target.business_hours:
        return _add_working_minutes(start, target.minutes)
    return start.astimezone(UTC) + timedelta(minutes=target.minutes)


def plan(start: datetime, targets: Iterable[SlaTarget]) -> list[SlaClock]:
    clocks = [SlaClock(name=t.name, due_at=due_at(start, t)) for t in targets]
    return sorted(clocks, key=lambda c: c.due_at)
