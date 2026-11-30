"""``getTopology`` (GP-011): the live star, counted in the database.

Who: ``flow.read`` and ``canary.read`` (``platform_admin``, ``soc_lead``, ``auditor``,
activated roles); everyone else 403. Read only: no audit record, no activity entry.

What leaves this module: connector ids, products, capabilities, catalog entries (action
ids, titles, risk classes, query kinds), flow ids and versions, states, counts, run ids,
times and durations. Never a work item id, a title, a person, a target, a parameter or a
record value (NFR-04, NFR-07).

Where the numbers come from:

- **Connectors**: the API's connector registry (``actions_api.runtime``), its circuit
  breakers and the health checks of ``probe``.
- **Signal sources**: ``signal_stats()`` (the sources dashboard's figures, with its
  masking of small counts) and the intake's cursor per source, which the worker writes on
  every successful poll (every 5 seconds): the persisted heartbeat of each source.
- **What the worker did**: ``flow_runs``, ``canary_runs``, ``action_runs``,
  ``automation_runs``, ``context_sections`` (``source`` is the connector), ``entities`` and
  ``edges`` (``sources``), ``tickets`` and the head of ``audit_log``.

**Counts across row level security.** ``tickets``, ``action_runs``, ``automation_runs``
and ``ticket_tags`` are filtered per person; a platform admin sees no work item at all.
Their counts come from ``topology_counts()`` (migration 0018), a ``SECURITY DEFINER``
function like ``signal_stats()``: fixed aggregate statements, a fixed ``search_path``,
``EXECUTE`` for ``app_rw`` only, counts per type, action, status and connector, never a
row. The API never switches to system scope; the caller's row level security stays as it
is for the whole request. Work items tagged ``testing`` (canaries, rehearsals) and
everything run on them count nowhere (``vibesoar_policy.testing``). The live strip
therefore shows actions and context fetches as "the newest run of this action with this
outcome", without run ids or durations.
"""

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import cache

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from vibesoar_api.authz import authorize
from vibesoar_api.demo import DemoSettings
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.signals import sources as signal_sources
from vibesoar_api.signals import stats as signal_stats
from vibesoar_api.topology import probe
from vibesoar_connector_sdk import ConnectorRegistry, ConnectorRunner
from vibesoar_contracts.content_tests import CanaryHealthStatus, CanaryRunStatus
from vibesoar_contracts.enums import (
    ActionRunStatus,
    Capability,
    ConnectorState,
    ContextStatus,
    EdgeKind,
    EntityKind,
    TicketType,
)
from vibesoar_contracts.flows import (
    IN_PROD_STATUSES,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.signals import SourceStatsQuery, SourceStatsReport, StatsBucket
from vibesoar_contracts.topology import (
    MAX_LIVE_EVENTS,
    AuditChainHead,
    ConnectorMode,
    EdgeKindCount,
    EntityKindCount,
    Topology,
    TopologyAction,
    TopologyDirection,
    TopologyEvent,
    TopologyEventKind,
    TopologyEventOutcome,
    TopologyFlowUse,
    TopologyHealth,
    TopologyIntake,
    TopologyNode,
    TopologyNodeStats,
    TopologyTotals,
    WorkItemTypeCount,
)
from vibesoar_db import models as db
from vibesoar_policy import Action, Resource, ResourceKind

DAY = timedelta(hours=24)
WEEK_DAYS = 7
STALE_AFTER = timedelta(seconds=30)
"""No successful poll for this long: the source is ``degraded`` (the intake polls every
5 seconds, so that is six missed polls)."""
DOWN_AFTER = timedelta(minutes=5)
INTERNAL_SOURCES = frozenset({"portal"})
"""Signal sources that are KNOTS itself (the staff portal): their signals count in the
totals, but they are no product of the star."""
LIVE_PER_KIND = 12
"""Newest entries per kind in the live strip (flow runs, action runs, context fetches)."""
LIVE_CANARIES = 6


_SEVERITY = {
    ConnectorState.OK: 0,
    ConnectorState.DEGRADED: 1,
    ConnectorState.DOWN: 2,
    ConnectorState.CIRCUIT_OPEN: 2,
}


@cache
def connector_mode() -> ConnectorMode:
    """From the connector configuration (``VIBESOAR_DEMO_CONNECTORS``): the demo's mocks
    are shown as simulated, never as the real products."""
    mode = DemoSettings().demo_connectors
    if mode == "http":
        return ConnectorMode.SIMULATED_WORLD
    if mode == "mock":
        return ConnectorMode.SIMULATED_IN_PROCESS
    return ConnectorMode.CONFIGURED


def require_reader(principal: Principal) -> None:
    authorize(principal, Action.FLOW_READ, Resource(kind=ResourceKind.FLOW, id=""))
    authorize(principal, Action.CANARY_READ, Resource(kind=ResourceKind.CANARY, id=""))


def worst(*states: ConnectorState | None) -> ConnectorState:
    found = [s for s in states if s is not None]
    return max(found, key=lambda s: _SEVERITY[s]) if found else ConnectorState.OK


def staleness(last_poll: datetime | None, now: datetime) -> ConnectorState | None:
    """The intake's view of a source; ``None`` when the intake never polled it."""
    if last_poll is None:
        return None
    age = now - last_poll
    if age > DOWN_AFTER:
        return ConnectorState.DOWN
    if age > STALE_AFTER:
        return ConnectorState.DEGRADED
    return ConnectorState.OK


def latest(*times: datetime | None) -> datetime | None:
    found = [t for t in times if t is not None]
    return max(found) if found else None


def duration_ms(start: datetime, end: datetime | None) -> int | None:
    return None if end is None else max(0, round((end - start).total_seconds() * 1000))


@dataclass
class _FlowFacts:
    flow_id: str
    stage: FlowStage
    source_id: str | None
    enabled: bool
    prod_version: int | None = None
    prod_status: FlowVersionStatus | None = None
    runs24h: int = 0
    failed24h: int = 0
    canary: CanaryHealthStatus | None = None


async def _flows(session: AsyncSession, since: datetime) -> dict[str, _FlowFacts]:
    facts = {
        row.id: _FlowFacts(row.id, row.stage, row.source_id, row.enabled)
        for row in await session.execute(
            select(db.Flow.id, db.Flow.stage, db.Flow.source_id, db.Flow.enabled)
        )
    }
    prod = await session.execute(
        select(db.FlowVersion.flow_id, db.FlowVersion.version, db.FlowVersion.status).where(
            db.FlowVersion.status.in_(IN_PROD_STATUSES)
        )
    )
    for flow_id, version, status in prod:
        if flow_id in facts:
            facts[flow_id].prod_version, facts[flow_id].prod_status = version, status
    runs = await session.execute(
        select(db.FlowRun.flow_id, db.FlowRun.status, func.count())
        .where(db.FlowRun.environment == RunEnvironment.PROD, db.FlowRun.started_at >= since)
        .group_by(db.FlowRun.flow_id, db.FlowRun.status)
    )
    for run_flow, run_status, run_count in runs:
        if run_flow in facts:
            facts[run_flow].runs24h += run_count
            if run_status in (FlowRunStatus.FAILED, FlowRunStatus.TIMED_OUT):
                facts[run_flow].failed24h += run_count
    canaries = await session.execute(
        select(db.CanaryRun.flow_id, db.CanaryRun.version, db.CanaryRun.status)
        .ext(distinct_on(db.CanaryRun.flow_id, db.CanaryRun.version))
        .where(db.CanaryRun.flow_id.is_not(None), db.CanaryRun.status != CanaryRunStatus.RUNNING)
        .order_by(db.CanaryRun.flow_id, db.CanaryRun.version, db.CanaryRun.started_at.desc())
    )
    health = {
        CanaryRunStatus.PASSED: CanaryHealthStatus.PASSING,
        CanaryRunStatus.FAILED: CanaryHealthStatus.FAILING,
    }
    for canary_flow, canary_version, canary_status in canaries:
        flow = facts.get(str(canary_flow))
        if flow is not None and flow.prod_version == canary_version:
            flow.canary = health.get(canary_status, CanaryHealthStatus.UNKNOWN)
    return facts


async def _counts_by[K](
    session: AsyncSession, column: InstrumentedAttribute[K]
) -> list[tuple[K, int]]:
    rows = await session.execute(select(column, func.count()).group_by(column))
    return [(key, int(count)) for key, count in rows]


_ENTITIES_PER_SOURCE = text(
    "SELECT source, count(*) FROM entities, unnest(sources) AS source GROUP BY source"
)


@dataclass
class _Graph:
    by_kind: list[tuple[EntityKind, int]]
    edges_by_kind: list[tuple[EdgeKind, int]]
    per_source: dict[str, int]


async def _graph(session: AsyncSession) -> _Graph:
    per_source = {
        str(source): int(count) for source, count in await session.execute(_ENTITIES_PER_SOURCE)
    }
    return _Graph(
        by_kind=await _counts_by(session, db.Entity.kind),
        edges_by_kind=await _counts_by(session, db.Edge.kind),
        per_source=per_source,
    )


async def _cursors(session: AsyncSession) -> dict[str, datetime]:
    rows = await session.execute(
        select(db.SignalSourceCursor.source_id, db.SignalSourceCursor.updated_at)
    )
    return {str(source_id): updated for source_id, updated in rows}


async def _audit_head(session: AsyncSession) -> AuditChainHead:
    row = (
        await session.execute(
            select(db.AuditRecord.seq, db.AuditRecord.hash, db.AuditRecord.at)
            .order_by(db.AuditRecord.seq.desc())
            .limit(1)
        )
    ).first()
    if row is None:
        return AuditChainHead(records=0)
    return AuditChainHead(records=row.seq, head_seq=row.seq, head_hash=row.hash, head_at=row.at)


async def _canary_runs24h(session: AsyncSession, since: datetime) -> int:
    count = await session.scalar(
        select(func.count()).select_from(db.CanaryRun).where(db.CanaryRun.started_at >= since)
    )
    return int(count or 0)


async def _flow_runs_total(session: AsyncSession) -> int:
    count = await session.scalar(
        select(func.count())
        .select_from(db.FlowRun)
        .where(db.FlowRun.environment == RunEnvironment.PROD)
    )
    return int(count or 0)


async def _live_flow_runs(session: AsyncSession) -> list[db.FlowRun]:
    return list(
        await session.scalars(
            select(db.FlowRun)
            .where(db.FlowRun.environment == RunEnvironment.PROD)
            .order_by(db.FlowRun.started_at.desc())
            .limit(LIVE_PER_KIND)
        )
    )


async def _live_canaries(session: AsyncSession) -> list[db.CanaryRun]:
    return list(
        await session.scalars(
            select(db.CanaryRun).order_by(db.CanaryRun.started_at.desc()).limit(LIVE_CANARIES)
        )
    )


@dataclass
class _ActionFacts:
    total: int = 0
    day: int = 0
    failed_day: int = 0
    last: datetime | None = None


@dataclass
class _ContextFacts:
    day: int = 0
    errors_day: int = 0
    last: datetime | None = None


@dataclass(frozen=True)
class _LiveAction:
    """The newest run of one action with one status (an aggregate, no run id)."""

    action_id: str
    status: ActionRunStatus
    last_at: datetime


@dataclass(frozen=True)
class _LiveContext:
    """The newest fetch of one section kind from one connector with one status."""

    source: str
    kind: str
    status: ContextStatus
    last_at: datetime


@dataclass
class _Counts:
    work_items: list[tuple[TicketType, int]] = field(default_factory=list)
    actions: dict[str, _ActionFacts] = field(default_factory=dict)
    automation_total: int = 0
    automation_day: int = 0
    context: dict[str, _ContextFacts] = field(default_factory=dict)
    live_actions: list[_LiveAction] = field(default_factory=list)
    live_context: list[_LiveContext] = field(default_factory=list)


_COUNTS = text(
    "SELECT metric, key, sub, status, recent, total, last_at FROM topology_counts(:since)"
)


async def _counts(session: AsyncSession, since: datetime) -> _Counts:
    """The ``SECURITY DEFINER`` function counts what row level security hides from the
    caller (a platform admin sees no work item): counts per type, action, status and
    connector, never a row. The caller's scope is not touched."""
    out = _Counts()
    for metric, key, sub, status, recent, total, last_at in await session.execute(
        _COUNTS, {"since": since}
    ):
        if metric == "work_items":
            out.work_items.append((TicketType(key), int(total)))
        elif metric == "action_runs":
            run_status = ActionRunStatus(status)
            facts = out.actions.setdefault(str(key), _ActionFacts())
            facts.total += int(total)
            facts.day += int(recent)
            if run_status is ActionRunStatus.FAILED:
                facts.failed_day += int(recent)
            facts.last = latest(facts.last, last_at)
            if last_at is not None:
                out.live_actions.append(_LiveAction(str(key), run_status, last_at))
        elif metric == "automation_runs":
            out.automation_total, out.automation_day = int(total), int(recent)
        elif metric == "context":
            fetch_status = ContextStatus(status)
            facts_c = out.context.setdefault(str(key), _ContextFacts())
            facts_c.day += int(recent)
            if fetch_status is ContextStatus.DEGRADED:
                facts_c.errors_day += int(recent)
            facts_c.last = latest(facts_c.last, last_at)
            if last_at is not None:
                out.live_context.append(_LiveContext(str(key), str(sub), fetch_status, last_at))
    out.work_items.sort()
    out.live_actions = sorted(out.live_actions, key=lambda a: a.last_at, reverse=True)[
        :LIVE_PER_KIND
    ]
    out.live_context = sorted(out.live_context, key=lambda c: c.last_at, reverse=True)[
        :LIVE_PER_KIND
    ]
    return out


@dataclass
class _SignalFacts:
    day: int = 0
    week: int = 0
    errors_day: int = 0
    state: ConnectorState = ConnectorState.OK
    lag_seconds: int | None = None
    error_rate: float = 0.0


def _signals(hourly: SourceStatsReport, daily: SourceStatsReport) -> dict[str, _SignalFacts]:
    out: dict[str, _SignalFacts] = defaultdict(_SignalFacts)
    for item in hourly.sources:
        facts = out[item.source_id]
        facts.day, facts.errors_day, facts.state = item.received, item.errors, item.state
        facts.lag_seconds, facts.error_rate = item.lag_seconds, item.error_rate
    for item in daily.sources:
        out[item.source_id].week = sum(b.received for b in item.buckets[-WEEK_DAYS:])
    return dict(out)


def _direction(acts: bool, reads: bool) -> TopologyDirection:
    if acts and reads:
        return TopologyDirection.BOTH
    return TopologyDirection.ACTS if acts else TopologyDirection.READS


def _capabilities(runner: ConnectorRunner | None, source: bool) -> list[Capability]:
    found = list(runner.description.capabilities) if runner is not None else []
    if source and Capability.DETECTION not in found:
        found.append(Capability.DETECTION)
    return found


def _action_facts(
    runner: ConnectorRunner | None, actions: Mapping[str, _ActionFacts]
) -> _ActionFacts:
    out = _ActionFacts()
    if runner is None:
        return out
    for spec in runner.description.actions:
        facts = actions.get(spec.id)
        if facts is not None:
            out.total += facts.total
            out.day += facts.day
            out.failed_day += facts.failed_day
            out.last = latest(out.last, facts.last)
    return out


@dataclass(frozen=True)
class _World:
    now: datetime
    mode: ConnectorMode
    flows: Mapping[str, _FlowFacts]
    graph: _Graph
    cursors: Mapping[str, datetime]
    signals: Mapping[str, _SignalFacts]
    system: _Counts
    checks: Mapping[str, probe.Check] = field(default_factory=dict)
    """When the API's last health check of each connector finished, and if it was ok."""


def _node(
    node_id: str,
    runner: ConnectorRunner | None,
    info: signal_sources.SourceInfo | None,
    world: _World,
) -> TopologyNode:
    """One node of the star. Its health is checked when the API's last health check
    finished; without one, at the runner's status, which is stamped "now"."""
    source = info is not None
    capabilities = _capabilities(runner, source)
    reads = list(runner.description.query_kinds) if runner is not None else []
    if source:
        reads.append("events")
    health: TopologyHealth | None = None
    answered_at: datetime | None = None
    if runner is not None:
        status = runner.status()
        check = world.checks.get(node_id)
        if check is not None:
            answered_at = check.answered_at
        health = TopologyHealth(
            state=status.state,
            checked_at=check.finished_at if check is not None else status.checked_at,
            message=None if status.message is None else status.message[:300],
        )
    intake: TopologyIntake | None = None
    signals = world.signals.get(node_id, _SignalFacts())
    last_poll = world.cursors.get(node_id)
    if source:
        polled = staleness(last_poll, world.now)
        intake = TopologyIntake(
            state=worst(signals.state, polled),
            poll_state=polled,
            signals_state=signals.state,
            last_poll_at=last_poll,
            stale_after_seconds=int(STALE_AFTER.total_seconds()),
            lag_seconds=signals.lag_seconds,
            error_rate=signals.error_rate,
        )
    actions = _action_facts(runner, world.system.actions)
    context = world.system.context.get(node_id, _ContextFacts())
    flows = sorted(
        (f for f in world.flows.values() if f.source_id == node_id), key=lambda f: f.flow_id
    )
    product = (
        runner.description.product if runner is not None else info.product if info else node_id
    )
    return TopologyNode(
        id=node_id,
        product=product[:100],
        capability=capabilities[0],
        capabilities=capabilities,
        direction=_direction(bool(runner and runner.description.actions), bool(reads)),
        state=worst(
            health.state if health is not None else None,
            intake.state if intake is not None else None,
        ),
        simulated=world.mode is not ConnectorMode.CONFIGURED,
        connector=runner is not None,
        source=source,
        health=health,
        intake=intake,
        reads=reads[:50],
        actions=[
            TopologyAction(id=spec.id, title=spec.title[:200], risk_class=spec.risk_class)
            for spec in (runner.description.actions if runner is not None else [])
        ][:50],
        flows=[
            TopologyFlowUse(
                flow_id=f.flow_id,
                stage=f.stage,
                enabled=f.enabled,
                prod_version=f.prod_version,
                prod_status=f.prod_status,
                runs24h=f.runs24h,
                failed_runs24h=f.failed24h,
                canary=f.canary,
            )
            for f in flows
        ][:50],
        stats=TopologyNodeStats(
            calls24h=actions.day + context.day,
            action_runs24h=actions.day,
            action_runs_total=actions.total,
            action_failures24h=actions.failed_day,
            context_fetches24h=context.day,
            context_errors24h=context.errors_day,
            signals24h=signals.day,
            signals7d=signals.week,
            signal_errors24h=signals.errors_day,
            errors24h=actions.failed_day + context.errors_day + signals.errors_day,
            entities=world.graph.per_source.get(node_id, 0),
            last_contact_at=latest(last_poll, actions.last, context.last, answered_at),
        ),
    )


def nodes(
    registry: ConnectorRegistry,
    known_sources: Mapping[str, signal_sources.SourceInfo],
    world: _World,
) -> list[TopologyNode]:
    runners = {runner.connector_id: runner for runner in registry.runners()}
    sources = {k: v for k, v in known_sources.items() if k not in INTERNAL_SOURCES}
    return [
        _node(node_id, runners.get(node_id), sources.get(node_id), world)
        for node_id in sorted(set(runners) | set(sources))
    ]


_FLOW_OUTCOME = {
    FlowRunStatus.RUNNING: TopologyEventOutcome.RUNNING,
    FlowRunStatus.SUCCEEDED: TopologyEventOutcome.OK,
    FlowRunStatus.FAILED: TopologyEventOutcome.FAILED,
    FlowRunStatus.TIMED_OUT: TopologyEventOutcome.FAILED,
}
_CANARY_OUTCOME = {
    CanaryRunStatus.RUNNING: TopologyEventOutcome.RUNNING,
    CanaryRunStatus.PASSED: TopologyEventOutcome.OK,
    CanaryRunStatus.FAILED: TopologyEventOutcome.FAILED,
    CanaryRunStatus.ERROR: TopologyEventOutcome.DEGRADED,
}
_ACTION_OUTCOME = {
    ActionRunStatus.RUNNING: TopologyEventOutcome.RUNNING,
    ActionRunStatus.SUCCEEDED: TopologyEventOutcome.OK,
    ActionRunStatus.FAILED: TopologyEventOutcome.FAILED,
}
_CONTEXT_OUTCOME = {
    ContextStatus.OK: TopologyEventOutcome.OK,
    ContextStatus.DEGRADED: TopologyEventOutcome.DEGRADED,
}


def live(
    registry: ConnectorRegistry,
    world: _World,
    flow_runs: Iterable[db.FlowRun],
    canaries: Iterable[db.CanaryRun],
    node_ids: Sequence[str],
) -> list[TopologyEvent]:
    events: list[TopologyEvent] = []
    for run in flow_runs:
        flow = world.flows.get(run.flow_id)
        events.append(
            TopologyEvent(
                kind=TopologyEventKind.FLOW_RUN,
                run_id=str(run.id),
                connector_id=flow.source_id if flow is not None else None,
                flow_id=run.flow_id,
                version=run.version,
                flow_status=run.status,
                at=run.ended_at or run.started_at,
                duration_ms=duration_ms(run.started_at, run.ended_at),
                outcome=_FLOW_OUTCOME[run.status],
            )
        )
    for canary in canaries:
        events.append(
            TopologyEvent(
                kind=TopologyEventKind.CANARY_RUN,
                run_id=str(canary.id),
                flow_id=canary.flow_id or canary.automation_id,
                version=canary.version,
                at=canary.ended_at or canary.started_at,
                duration_ms=duration_ms(canary.started_at, canary.ended_at),
                outcome=_CANARY_OUTCOME[canary.status],
            )
        )
    owner = {spec.id: spec.connector_id for spec in registry.catalog.specs()}
    for action in world.system.live_actions:
        events.append(
            TopologyEvent(
                kind=TopologyEventKind.ACTION_RUN,
                connector_id=owner.get(action.action_id),
                operation=action.action_id,
                at=action.last_at,
                outcome=_ACTION_OUTCOME[action.status],
            )
        )
    for fetch in world.system.live_context:
        events.append(
            TopologyEvent(
                kind=TopologyEventKind.CONTEXT_FETCH,
                connector_id=fetch.source,
                operation=fetch.kind,
                at=fetch.last_at,
                outcome=_CONTEXT_OUTCOME[fetch.status],
            )
        )
    for source_id, at in world.cursors.items():
        if source_id in node_ids:
            events.append(
                TopologyEvent(
                    kind=TopologyEventKind.SOURCE_POLL,
                    connector_id=source_id,
                    at=at,
                    outcome=TopologyEventOutcome.OK,
                )
            )
    events.sort(key=lambda e: e.at, reverse=True)
    return events[:MAX_LIVE_EVENTS]


async def topology(
    session: AsyncSession, principal: Principal, registry: ConnectorRegistry, now: datetime
) -> Topology:
    require_reader(principal)
    since = now - DAY
    hourly = await signal_stats.report(session, SourceStatsQuery(bucket=StatsBucket.HOUR), now)
    daily = await signal_stats.report(session, SourceStatsQuery(bucket=StatsBucket.DAY), now)
    world = _World(
        now=now,
        mode=connector_mode(),
        flows=await _flows(session, since),
        graph=await _graph(session),
        cursors=await _cursors(session),
        signals=_signals(hourly, daily),
        system=await _counts(session, since),
        checks={
            runner.connector_id: check
            for runner in registry.runners()
            if (check := probe.last_check(registry, runner.connector_id)) is not None
        },
    )
    star = nodes(registry, signal_sources.known(), world)
    products = len(star)
    by_kind = world.graph.by_kind
    edges = world.graph.edges_by_kind
    work_items = world.system.work_items
    actions = world.system.actions.values()
    totals = TopologyTotals(
        entities=sum(c for _, c in by_kind),
        entities_by_kind=[EntityKindCount(kind=k, count=c) for k, c in sorted(by_kind)],
        edges=sum(c for _, c in edges),
        edges_by_kind=[EdgeKindCount(kind=k, count=c) for k, c in sorted(edges)],
        signals24h=sum(s.received for s in hourly.sources),
        signals7d=sum(f.week for f in world.signals.values()),
        work_items=sum(c for _, c in work_items),
        work_items_by_type=[WorkItemTypeCount(type=k, count=c) for k, c in sorted(work_items)],
        flow_runs24h=sum(f.runs24h for f in world.flows.values()),
        flow_runs_total=await _flow_runs_total(session),
        action_runs24h=sum(a.day for a in actions),
        action_runs_total=sum(a.total for a in actions),
        automation_runs24h=world.system.automation_day,
        automation_runs_total=world.system.automation_total,
        canary_runs24h=await _canary_runs24h(session, since),
        audit=await _audit_head(session),
        products=products,
        connectors=products,
        point_to_point=products * (products - 1) // 2,
    )
    strip = live(
        registry,
        world,
        await _live_flow_runs(session),
        await _live_canaries(session),
        [n.id for n in star],
    )
    return Topology(
        generated_at=now, connector_mode=world.mode, nodes=star, totals=totals, live=strip
    )
