"""SLA policies and due timestamps (``ticket_sla_clocks``).

A policy has targets in minutes. A target with ``businessHours`` counts only working days
(Monday to Friday in Europe/Zurich, whole days), so "resolution 3 working days" is
``4320`` minutes that skip the weekend. Public holidays are not modelled.

**Which policy a new work item gets** (:func:`select_policy`): once an ``sla`` version is
loaded in the process (``active_sla()``, FT-040, ADR 0017 CF-051), that version decides
(``config/sla/assignments.yaml``); the ``sla_policies`` table no longer does. The table
stays the reference of every policy a work item names (``tickets.sla_policy_id`` is its
foreign key): the chosen policy's row is written when it differs (:func:`ensure_policy_row`).
Before the domain is loaded the table decides, as before: the policy for the priority of
the ticket type's family (:func:`policy_rank`). Once the domain has an activation but
nothing loadable in this process, nothing decides: :func:`select_policy` and
:func:`policies_in_force` answer 503 ``sla_config_unavailable`` (FT-093, G16), so no work
item is created and no priority changes without its SLA, and the table never decides in
the version's place; every route that plans no clock keeps working (NFR-12).

A promotion applies to work items created after it. A running clock keeps its due time
(``ticket_sla_clocks``); a later change of priority plans the open clocks again with the
policy in force at that moment, as it always did.

Policies are stored in ``sla_policies.targets`` (JSONB) in one of these shapes:

- ``{"targets": [{"name": "containment", "minutes": 60, "businessHours": false}, ...]}``
- ``{"containment": 60, "resolution": {"minutes": 4320, "businessHours": true}}``
"""

import logging
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, time, timedelta, tzinfo
from typing import Annotated
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, StrictInt, ValidationError
from pydantic.alias_generators import to_camel
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config_runtime.scope import require_domain
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.enums import Priority, SlaStatus, TicketType
from vibesoar_contracts.ids import Slug
from vibesoar_contracts.tickets import SlaClock, SlaPolicy, SlaTarget
from vibesoar_db.models import SlaPolicy as SlaPolicyRow
from vibesoar_policy.config.sla import vocabulary
from vibesoar_policy.config.sla.active import active_sla
from vibesoar_policy.config.sla.compiled import Policy

log = logging.getLogger(__name__)

WORKDAY_ZONE_NAME = "Europe/Zurich"


def _workday_zone() -> tzinfo:
    try:
        return ZoneInfo(WORKDAY_ZONE_NAME)
    except ZoneInfoNotFoundError:  # pragma: no cover - only without tzdata
        log.warning("time zone data missing, SLA working days use UTC")
        return UTC


WORKDAY_ZONE = _workday_zone()
SATURDAY = 5
"""``datetime.weekday()`` of Saturday: it and Sunday are no working days."""

CLOCK_MET_STATES: dict[str, frozenset[str]] = vocabulary.CLOCK_MET_STATES
"""States that stop a clock (code, ``vibesoar_policy.config.sla.vocabulary``; the ``sla``
guardrail SLA2 checks every policy against them). Any other clock (for example
``analyst-review``) stops as soon as the ticket leaves its initial state."""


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


def parse_targets(raw: Mapping[str, object]) -> list[SlaTarget]:
    """The targets stored for a policy. Raises ``ValueError`` for an unknown shape."""
    try:
        if isinstance(raw.get("targets"), list):
            return _ListShape.model_validate(dict(raw)).targets
        mapped = _MapShape.model_validate({"targets": dict(raw)}).targets
    except ValidationError as error:
        msg = "unsupported SLA target format"
        raise ValueError(msg) from error
    targets: list[SlaTarget] = []
    for name, spec in mapped.items():
        if isinstance(spec, int):
            targets.append(SlaTarget(name=name, minutes=spec))
        else:
            targets.append(
                SlaTarget(name=name, minutes=spec.minutes, business_hours=spec.business_hours)
            )
    return targets


def policy_from_row(
    policy_id: str, name: str, priority: Priority, raw: Mapping[str, object]
) -> SlaPolicy | None:
    """The contract model, or ``None`` (logged) when the stored row is malformed."""
    try:
        return SlaPolicy(id=policy_id, name=name, priority=priority, targets=parse_targets(raw))
    except (ValueError, ValidationError):
        log.warning("SLA policy skipped, invalid targets", extra={"policy_id": policy_id})
        return None


def _add_working_minutes(start: datetime, minutes: int) -> datetime:
    """``start`` plus ``minutes`` counted only on working days (absolute time, DST safe)."""
    current = start.astimezone(UTC)
    remaining = timedelta(minutes=minutes)
    while True:
        local = current.astimezone(WORKDAY_ZONE)
        next_midnight = datetime.combine(
            local.date() + timedelta(days=1), time(0), tzinfo=WORKDAY_ZONE
        ).astimezone(UTC)
        if local.weekday() >= SATURDAY:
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
    """One clock per target, ordered by due time."""
    clocks = [SlaClock(name=t.name, due_at=due_at(start, t)) for t in targets]
    return sorted(clocks, key=lambda c: c.due_at)


def stops_clock(clock_name: str, state: str, initial_state: str) -> bool:
    """Whether entering ``state`` meets the clock ``clock_name``."""
    states = CLOCK_MET_STATES.get(clock_name)
    if states is None:
        return state != initial_state
    return state in states


def is_breached(due: datetime, met_at: datetime | None, stored: bool, now: datetime) -> bool:
    if stored:
        return True
    if met_at is None:
        return now > due
    return met_at > due


AT_RISK: timedelta = timedelta(minutes=60)
"""An open clock due within this time is at risk (the web's SLA badge)."""


def next_open_due(clocks: Iterable[SlaClock]) -> datetime | None:
    """The earliest due time of the clocks not yet met (``TicketSort.SLA_DUE_AT``)."""
    return min((c.due_at for c in clocks if c.met_at is None), default=None)


def sla_status(clocks: Iterable[SlaClock], now: datetime) -> SlaStatus:
    """``SlaStatus`` of a ticket from its clocks (``breached`` already evaluated at
    ``now``, as ``tickets.service.to_contract`` does)."""
    listed = list(clocks)
    if any(c.breached for c in listed):
        return SlaStatus.BREACHED
    if any(c.met_at is None and c.due_at <= now + AT_RISK for c in listed):
        return SlaStatus.AT_RISK
    return SlaStatus.OK


INCIDENT_POLICY_PREFIX = "incident-"
REQUEST_POLICY_PREFIX = "request-"
"""Policy families by id prefix (``incident-high``, ``request-medium``). ``request-*``
covers requests and tasks."""


def policy_family(ticket_type: TicketType) -> str:
    return INCIDENT_POLICY_PREFIX if ticket_type is TicketType.INCIDENT else REQUEST_POLICY_PREFIX


def policy_rank(policy_id: str, ticket_type: TicketType) -> int | None:
    """0 for the ticket type's own family, 1 for a policy of no family, ``None`` for the
    other family: a request never gets incident clocks and the other way round."""
    own = policy_family(ticket_type)
    families = (INCIDENT_POLICY_PREFIX, REQUEST_POLICY_PREFIX)
    if policy_id.startswith(own):
        return 0
    if any(policy_id.startswith(f) for f in families):
        return None
    return 1


class UnknownPolicyError(ValueError):
    """``slaPolicyId`` names no policy this ticket type may have (policy selection, FT-040)."""


async def ensure_policy_row(session: AsyncSession, policy: Policy) -> None:
    """The reference row of a policy of the loaded version (the foreign key of
    ``tickets.sla_policy_id``), written when it is missing or differs. Running clocks are
    stored on their work item, so a changed row never moves a due time."""
    targets = {
        "targets": [t.contract().model_dump(mode="json", by_alias=True) for t in policy.targets]
    }
    statement = insert(SlaPolicyRow).values(
        id=policy.id, name=policy.name, priority=policy.priority, targets=targets
    )
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=["id"],
            set_={"name": policy.name, "priority": policy.priority, "targets": targets},
            where=(SlaPolicyRow.name != policy.name)
            | (SlaPolicyRow.priority != policy.priority)
            | (SlaPolicyRow.targets != targets),
        )
    )


async def _from_table(
    session: AsyncSession, ticket_type: TicketType, priority: Priority, explicit: str | None
) -> tuple[str, list[SlaTarget]] | None:
    """Before the ``sla`` domain is loaded: the named policy, else the policy for
    ``priority`` of the ticket type's family (a policy of neither family as fallback)."""
    stmt = select(SlaPolicyRow)
    if explicit is not None:
        stmt = stmt.where(SlaPolicyRow.id == explicit)
    else:
        stmt = stmt.where(SlaPolicyRow.priority == priority).order_by(SlaPolicyRow.id)
    ranked: list[tuple[int, SlaPolicyRow]] = []
    for row in await session.scalars(stmt):
        rank = policy_rank(row.id, ticket_type)
        if rank is not None:
            ranked.append((rank, row))
    ranked.sort(key=lambda pair: (pair[0], pair[1].id))
    for _, row in ranked:
        policy = policy_from_row(row.id, row.name, row.priority, row.targets)
        if policy is not None:
            return policy.id, list(policy.targets)
    if explicit is not None:
        raise UnknownPolicyError(explicit)
    return None


async def select_policy(
    session: AsyncSession,
    ticket_type: TicketType,
    priority: Priority,
    explicit: str | None = None,
) -> tuple[str, list[SlaTarget]] | None:
    """The policy id and targets a new work item gets (or a change of priority plans
    with); ``None``: no SLA. ``explicit``: a policy the caller named, which must be one
    its type may have (``UnknownPolicyError`` otherwise). 503 ``sla_config_unavailable``
    when the ``sla`` domain is activated but nothing is loadable (FT-093)."""
    loaded = active_sla()
    if loaded is None:
        require_domain(ConfigDomainId.SLA)
        return await _from_table(session, ticket_type, priority, explicit)
    if explicit is not None:
        if explicit not in loaded.allowed_policy_ids(ticket_type):
            raise UnknownPolicyError(explicit)
        policy: Policy | None = loaded.policies[explicit]
    else:
        policy = loaded.policy_for(ticket_type, priority)
    if policy is None:
        return None
    await ensure_policy_row(session, policy)
    return policy.id, [t.contract() for t in policy.targets]


def policies_in_force() -> list[SlaPolicy] | None:
    """Every policy of the loaded ``sla`` version (``listSlaPolicies``; the loaded version
    decides, FT-040), ``None`` before the domain is loaded (the table lists them then); 503
    ``sla_config_unavailable`` when it is activated but nothing is loadable (FT-093)."""
    loaded = active_sla()
    if loaded is None:
        require_domain(ConfigDomainId.SLA)
        return None
    return [loaded.policies[p].contract() for p in sorted(loaded.policies)]
