"""Platform > Capabilities: the list and the page of a capability (ADR 0021 section 8,
NB-017).

Everything is read from what exists today, so the page answers before the cut-over
(NB-060), when no notebook is in the database:

- the **contract** is code (``vibesoar_contracts.capability_data``);
- **freshness** is ``max(observed_at)`` of each Gold dataset in ``gold_records`` (under the
  caller's row security); without a record the status is ``unknown``;
- the **Bronze cards** are the capability's home sources: volume per UTC day from
  ``bronze_counters``, health, last item and lag from ``signal_stats()`` (the Sources
  page's own figures, ``vibesoar_api.signals.stats``), the stop from the connector life
  cycle;
- the **notebooks** are the ones the legacy mapping names (``legacy.py``): a flow's or
  a connector definition's TEST and PROD version numbers are the notebook's (ND13). A
  notebook nothing maps to is absent (``null``), never an error;
- **Decide** is today's decision points (``listDecisionPoints``) with their 24-hour
  counts from ``decisions``; **Act** is the actions of the home sources' definitions
  within their kinds (``vibesoar_connector_sdk.kinds``).

Each part is in the answer only for a caller who could read the page it replaces
(``access.py``). Answers carry ids, counts, versions, times, dataset and field names and
states: never a payload, a title, an entity key, a rendered path, a secret or a slot.
"""

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Final

from knots.repository import ContentRepository
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.canary import service as canary_service
from vibesoar_api.capabilities import legacy
from vibesoar_api.capabilities.access import Reads
from vibesoar_api.capabilities.owner import capability_owner
from vibesoar_api.connector_content import store
from vibesoar_api.flows import service as flows_service
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_api.signals import stats
from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.capability_data import (
    CAPABILITY_CONTRACTS,
    CapabilityContract,
    DatasetFreshness,
    DatasetFreshnessStatus,
)
from vibesoar_contracts.connector_content import DryRunMode
from vibesoar_contracts.content_tests import CanaryHealthStatus, ContentSubject
from vibesoar_contracts.decisions import DecisionPointStatus, DecisionStatus
from vibesoar_contracts.enums import Capability, ConnectorState
from vibesoar_contracts.flows import IN_PROD_STATUSES, FlowVersionStatus
from vibesoar_contracts.notebooks import (
    CAPABILITIES_FOLDER,
    REQUEST_KINDS,
    ActEntry,
    BronzeCard,
    CapabilityHealth,
    CapabilityPage,
    CapabilityPipeline,
    CapabilitySummary,
    CapabilitySwitchMode,
    CapabilitySwitchState,
    DatasetCount,
    DayVolume,
    DecideEntry,
    GoldCard,
    NotebookKind,
    NotebookRef,
    SilverCard,
)
from vibesoar_contracts.signals import SourceStats, SourceStatsQuery, StatsBucket
from vibesoar_db import capability_switches as switches
from vibesoar_db import models as db
from vibesoar_layers.ceilings import recorded

WINDOW: Final = timedelta(hours=24)
VOLUME_DAYS: Final = 7
"""Bronze items per UTC day: the last seven days, today partial (the mockup's grid)."""
UNHEALTHY: Final = frozenset({ConnectorState.DEGRADED, ConnectorState.DOWN})
MAX_LISTED: Final = 20

CONSUMERS: Final[dict[Capability, tuple[str, ...]]] = {
    Capability.DETECTION: ("correlation", "routing", "work-items"),
    Capability.IDENTITY: ("enrichment", "ueba"),
    Capability.FIREWALL_POLICY: ("firewall-gateway", "provenance"),
    Capability.UEBA: ("ueba-scoring",),
    Capability.SANDBOX: ("enrichment",),
    Capability.TICKETING: ("inventory", "enrichment"),
}
"""The KNOTS code that reads each capability's Gold, from the sources the contract's record
models name (``vibesoar_contracts.capability_data``)."""


@dataclass
class FlowInfo:
    row: db.Flow
    prod: int | None
    test: int | None
    target: legacy.Target | None


@dataclass
class SourceInfo:
    source_id: str
    compiled: CompiledDefinition | None
    prod: int | None
    test: int | None
    stopped: bool


@dataclass
class Snapshot:
    """The rows one answer is built from, each read only if the caller may read it."""

    reads: Reads
    now: datetime
    flows: list[FlowInfo] = field(default_factory=list)
    sources: dict[str, SourceInfo] = field(default_factory=dict)
    stats: dict[str, SourceStats] = field(default_factory=dict)
    newest: dict[tuple[Capability, str], datetime] = field(default_factory=dict)
    switches: dict[Capability, db.CapabilitySwitchRow] = field(default_factory=dict)
    teams: dict[Capability, list[str]] = field(default_factory=dict)
    canary: dict[str, CanaryHealthStatus] = field(default_factory=dict)


def _sources_of(contract: CapabilityContract | None) -> list[str]:
    if contract is None:
        return []
    inputs = [i.source for i in contract.silver_inputs if i.source not in contract.home_sources]
    return [*contract.home_sources, *dict.fromkeys(inputs)]


async def _flows(session: AsyncSession) -> list[FlowInfo]:
    rows = list(await session.scalars(select(db.Flow).order_by(db.Flow.id)))
    versions = list(
        await session.execute(
            select(db.FlowVersion.flow_id, db.FlowVersion.version, db.FlowVersion.status).where(
                db.FlowVersion.status.in_([FlowVersionStatus.IN_TEST, *sorted(IN_PROD_STATUSES)])
            )
        )
    )
    prod: dict[str, int] = {}
    test: dict[str, int] = {}
    for flow_id, number, status in versions:
        target = test if status is FlowVersionStatus.IN_TEST else prod
        target[str(flow_id)] = max(int(number), target.get(str(flow_id), 0))
    return [
        FlowInfo(
            row=row,
            prod=prod.get(row.id),
            test=test.get(row.id),
            target=legacy.flow_target(
                row.id,
                stage=row.stage,
                source_id=row.source_id,
                decision_point=row.decision_point,
                capability_id=row.capability_id,
                notebook_kind=row.notebook_kind,
                notebook_stem=row.notebook_stem,
            ),
        )
        for row in rows
    ]


async def compiled_of(
    session: AsyncSession, source_id: str, prod: db.ConnectorVersion | None
) -> CompiledDefinition | None:
    """PROD's definition, else the newest compiled version's (its structure only: what it
    offers, never to run it)."""
    candidates = [prod] if prod is not None else []
    candidates += list(
        await session.scalars(
            select(db.ConnectorVersion)
            .where(
                db.ConnectorVersion.connector_id == source_id,
                db.ConnectorVersion.compiled.is_not(None),
            )
            .order_by(db.ConnectorVersion.version.desc())
            .limit(5)
        )
    )
    for row in candidates:
        found = store.compiled_unchecked(row)
        if found is not None:
            return found
    return None


async def source_info(session: AsyncSession, source_id: str) -> SourceInfo:
    prod = await store.prod_row(session, source_id)
    in_test = await store.in_test_row(session, source_id)
    return SourceInfo(
        source_id=source_id,
        compiled=await compiled_of(session, source_id, prod),
        prod=None if prod is None else prod.version,
        test=None if in_test is None else in_test.version,
        stopped=await store.open_stop(session, source_id) is not None,
    )


async def _newest(session: AsyncSession) -> dict[tuple[Capability, str], datetime]:
    rows = await session.execute(
        select(
            db.GoldRecord.capability, db.GoldRecord.dataset, func.max(db.GoldRecord.observed_at)
        ).group_by(db.GoldRecord.capability, db.GoldRecord.dataset)
    )
    return {(Capability(c), str(d)): at for c, d, at in rows if at is not None}


async def _switches(session: AsyncSession) -> dict[Capability, db.CapabilitySwitchRow]:
    """Each capability's switch as its consumers read it: a ``gold`` row only with its own
    ``capability.switched`` record (NB-080), so the page never shows a forged switch."""
    found: dict[Capability, db.CapabilitySwitchRow] = {}
    for capability in Capability:
        row = await switches.verified_switch(session, capability)
        if row is not None:
            found[capability] = row
    return found


async def _teams(session: AsyncSession) -> dict[Capability, list[str]]:
    found: dict[Capability, list[str]] = defaultdict(list)
    rows = await session.execute(
        select(db.AssignmentGroup.capability, db.AssignmentGroup.id).order_by(db.AssignmentGroup.id)
    )
    for capability, group_id in rows:
        found[Capability(capability)].append(str(group_id))
    return found


async def _canary(
    session: AsyncSession, principal: Principal, now: datetime
) -> dict[str, CanaryHealthStatus]:
    overview = await canary_service.overview(session, principal, now)
    return {
        item.flow_id: item.status
        for item in overview.items
        if item.subject is ContentSubject.FLOW and item.flow_id is not None
    }


async def snapshot(
    session: AsyncSession,
    principal: Principal,
    reads: Reads,
    now: datetime,
    capabilities: Sequence[Capability],
    *,
    page: bool,
) -> Snapshot:
    snap = Snapshot(reads=reads, now=now)
    if reads.flows or reads.connectors:
        snap.flows = await _flows(session)
    if reads.connectors:
        for capability in capabilities:
            for source_id in _sources_of(CAPABILITY_CONTRACTS.get(capability)):
                if source_id not in snap.sources:
                    snap.sources[source_id] = await source_info(session, source_id)
    if reads.source_stats:
        report = await stats.report(session, SourceStatsQuery(bucket=StatsBucket.HOUR), now)
        snap.stats = {s.source_id: s for s in report.sources}
    if reads.flows:
        snap.newest = await _newest(session)
    snap.switches = await _switches(session)
    snap.teams = await _teams(session)
    if page and reads.flows and reads.canary:
        snap.canary = await _canary(session, principal, now)
    return snap


def _flow_ref(info: FlowInfo, snap: Snapshot) -> NotebookRef | None:
    target = info.target
    if target is None:
        return None
    canary = snap.canary.get(info.row.id) if info.prod is not None else None
    return NotebookRef(
        id=target.notebook_id,
        kind=target.kind,
        prod_version=info.prod,
        test_version=info.test,
        canary=canary,
    )


def _source_ref(
    target: legacy.Target | None, info: SourceInfo, *, query_kinds: int | None = None
) -> NotebookRef | None:
    if target is None:
        return None
    return NotebookRef(
        id=target.notebook_id,
        kind=target.kind,
        prod_version=info.prod,
        test_version=info.test,
        query_kinds=query_kinds,
        stopped=info.stopped and target.kind in REQUEST_KINDS,
    )


def intake_ref(info: SourceInfo) -> NotebookRef | None:
    if info.compiled is None:
        return None
    return _source_ref(legacy.intake_target(info.source_id, info.compiled), info)


def requests_ref(info: SourceInfo) -> NotebookRef | None:
    if info.compiled is None:
        return None
    target = legacy.requests_target(info.source_id, info.compiled)
    return _source_ref(target, info, query_kinds=legacy.query_kinds(info.compiled) or None)


def act_refs(info: SourceInfo) -> list[tuple[str, NotebookRef]]:
    plan = info.compiled.connector if info.compiled is not None else None
    if plan is None:
        return []
    found: list[tuple[str, NotebookRef]] = []
    for action_id in sorted(plan.actions):
        ref = _source_ref(legacy.act_target(info.source_id, action_id), info)
        if ref is not None:
            found.append((action_id, ref))
    return found


def _flows_of(snap: Snapshot, capability: Capability, kind: NotebookKind) -> list[FlowInfo]:
    return [
        f
        for f in snap.flows
        if f.target is not None and f.target.capability is capability and f.target.kind is kind
    ]


def notebook_refs(snap: Snapshot, capability: Capability) -> list[NotebookRef]:
    """Every notebook of the capability the caller may know of (counts of the summary)."""
    refs: list[NotebookRef] = []
    if snap.reads.flows:
        for info in snap.flows:
            if info.target is not None and info.target.capability is capability:
                ref = _flow_ref(info, snap)
                if ref is not None:
                    refs.append(ref)
    contract = CAPABILITY_CONTRACTS.get(capability)
    if snap.reads.connectors and contract is not None:
        for source_id in contract.home_sources:
            source = snap.sources.get(source_id)
            if source is None:
                continue
            refs += [r for r in (intake_ref(source), requests_ref(source)) if r is not None]
            refs += [r for _, r in act_refs(source)]
    return refs


def freshness(snap: Snapshot, capability: Capability) -> list[DatasetFreshness]:
    contract = CAPABILITY_CONTRACTS.get(capability)
    if contract is None:
        return []
    found: list[DatasetFreshness] = []
    for dataset in contract.datasets:
        target = int(dataset.freshness.total_seconds())
        newest = snap.newest.get((capability, dataset.name))
        if newest is None:
            found.append(
                DatasetFreshness(
                    dataset=dataset.name,
                    target_seconds=target,
                    status=DatasetFreshnessStatus.UNKNOWN,
                )
            )
            continue
        age = max(0, int((snap.now - newest).total_seconds()))
        late = age > target
        held_back = _unhealthy(snap, contract.home_sources) if late else []
        found.append(
            DatasetFreshness(
                dataset=dataset.name,
                target_seconds=target,
                age_seconds=age,
                newest_at=newest,
                status=DatasetFreshnessStatus.LATE if late else DatasetFreshnessStatus.WITHIN,
                late_source_ids=held_back[:MAX_LISTED],
            )
        )
    return found


def worst(found: Iterable[DatasetFreshness]) -> DatasetFreshness | None:
    """The oldest dataset against its target: late first (by age over target), then one
    without records, then the oldest within its target."""

    def rank(f: DatasetFreshness) -> tuple[int, float]:
        if f.status is DatasetFreshnessStatus.LATE:
            return (2, (f.age_seconds or 0) / f.target_seconds)
        if f.status is DatasetFreshnessStatus.UNKNOWN:
            return (1, 0.0)
        return (0, (f.age_seconds or 0) / f.target_seconds)

    ordered = sorted(found, key=rank, reverse=True)
    return ordered[0] if ordered else None


def _unhealthy(snap: Snapshot, source_ids: Iterable[str]) -> list[str]:
    """Home sources that are degraded or down (``source_stats.read``)."""
    return [s for s in source_ids if s in snap.stats and snap.stats[s].state in UNHEALTHY]


def _stopped(snap: Snapshot, source_ids: Iterable[str]) -> list[str]:
    """Home sources stopped at once (K18, ``connector.read``)."""
    return [s for s in source_ids if s in snap.sources and snap.sources[s].stopped]


def summary(snap: Snapshot, capability: Capability) -> CapabilitySummary:
    contract = CAPABILITY_CONTRACTS.get(capability)
    teams = snap.teams.get(capability, [])[:MAX_LISTED]
    switch = _switch_mode(snap, capability)
    if contract is None:
        return CapabilitySummary(
            capability=capability,
            team_ids=teams,
            health=CapabilityHealth.NO_DATASETS,
            switch=switch,
        )
    homes = list(contract.home_sources)
    degraded = list(dict.fromkeys([*_unhealthy(snap, homes), *_stopped(snap, homes)]))
    fresh = freshness(snap, capability) if snap.reads.flows else []
    oldest = worst(fresh)
    down = bool(homes) and all(
        s in snap.stats and snap.stats[s].state is ConnectorState.DOWN for s in homes
    )
    if down:
        health = CapabilityHealth.DOWN
    elif degraded or any(f.status is DatasetFreshnessStatus.LATE for f in fresh):
        health = CapabilityHealth.DEGRADED
    else:
        health = CapabilityHealth.OK
    refs = notebook_refs(snap, capability)
    return CapabilitySummary(
        capability=capability,
        team_ids=teams,
        datasets=[d.name for d in contract.datasets],
        source_ids=homes,
        input_source_ids=[s for s in _sources_of(contract) if s not in homes],
        health=health,
        degraded_source_ids=degraded[:MAX_LISTED],
        freshness=oldest,
        notebooks_in_prod=sum(1 for r in refs if r.prod_version is not None),
        notebooks_newer_in_test=sum(
            1
            for r in refs
            if r.prod_version is not None
            and r.test_version is not None
            and r.test_version > r.prod_version
        ),
        notebooks_test_only=sum(
            1 for r in refs if r.prod_version is None and r.test_version is not None
        ),
        switch=switch,
    )


def _switch_mode(snap: Snapshot, capability: Capability) -> CapabilitySwitchMode:
    row = snap.switches.get(capability)
    return CapabilitySwitchMode(row.mode) if row is not None else CapabilitySwitchMode.LEGACY


def switch_state(snap: Snapshot, capability: Capability) -> CapabilitySwitchState:
    row = snap.switches.get(capability)
    if row is None:
        return CapabilitySwitchState(capability=capability, mode=CapabilitySwitchMode.LEGACY)
    return CapabilitySwitchState(
        capability=capability,
        mode=CapabilitySwitchMode(row.mode),
        gold_version=row.gold_version,
        equivalence_run_id=None if row.equivalence_run_id is None else str(row.equivalence_run_id),
        switched_by=row.switched_by,
        switched_at=row.switched_at,
    )


def _day_start(at: datetime) -> datetime:
    return at.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)


def _shown(value: int, *, sensitive: bool) -> int:
    """As ``vibesoar_api.signals.stats``: 1 to 4 of a sensitive source read as 0."""
    return 0 if sensitive and 0 < value < stats.SMALL_COUNT else value


async def volumes(
    session: AsyncSession, source_ids: Sequence[str], now: datetime
) -> dict[str, list[DayVolume]]:
    """Bronze items per source and UTC day from ``bronze_counters`` (counts only). Small
    counts of the sensitive sources are shown as 0, as the Sources page does (review L4)."""
    today = _day_start(now).date()
    first = today - timedelta(days=VOLUME_DAYS - 1)
    start = datetime(first.year, first.month, first.day, tzinfo=UTC)
    rows = await session.execute(
        select(
            db.BronzeCounter.source_id,
            db.BronzeCounter.hour,
            db.BronzeCounter.stored,
            db.BronzeCounter.dropped_budget,
        ).where(db.BronzeCounter.hour >= start, db.BronzeCounter.source_id.in_(source_ids))
    )
    items: dict[tuple[str, date], int] = defaultdict(int)
    dropped: dict[tuple[str, date], int] = defaultdict(int)
    for source_id, hour, stored, budget in rows:
        key = (str(source_id), hour.astimezone(UTC).date())
        items[key] += int(stored or 0)
        dropped[key] += int(budget or 0)
    days = [first + timedelta(days=n) for n in range(VOLUME_DAYS)]
    found: dict[str, list[DayVolume]] = {}
    for source_id in source_ids:
        sensitive = source_id in stats.SENSITIVE_SOURCES
        found[source_id] = [
            DayVolume(
                day=day,
                items=_shown(items[(source_id, day)], sensitive=sensitive),
                budget_dropped=dropped[(source_id, day)] > 0,
                partial=day == today,
            )
            for day in days
        ]
    return found


async def silver_counts(session: AsyncSession, now: datetime) -> dict[str, tuple[int, int, int]]:
    """Per source over the window: Bronze items, records emitted, rejected
    (``bronze_stats()``, counts only)."""
    rows = await session.execute(
        text("SELECT source_id, items, emitted, rejected FROM bronze_stats(:start, :end)"),
        {"start": now - WINDOW, "end": now},
    )
    found: dict[str, tuple[int, int, int]] = {}
    for source_id, items, emitted, rejected in rows:
        a, b, c = found.get(str(source_id), (0, 0, 0))
        found[str(source_id)] = (a + int(items), b + int(emitted), c + int(rejected))
    return found


async def gold_emitted(
    session: AsyncSession, capability: Capability, now: datetime
) -> dict[str, int]:
    rows = await session.execute(
        select(db.GoldRecord.dataset, func.count())
        .where(db.GoldRecord.capability == capability, db.GoldRecord.written_at >= now - WINDOW)
        .group_by(db.GoldRecord.dataset)
    )
    return {str(d): int(n) for d, n in rows}


def _product(info: SourceInfo | None, stat: SourceStats | None, source_id: str) -> str:
    if info is not None and info.compiled is not None:
        return info.compiled.product[:100]
    if stat is not None:
        return stat.product[:100]
    return source_id


def bronze_card(
    snap: Snapshot,
    capability: Capability,
    source_id: str,
    volume: Mapping[str, list[DayVolume]],
    lag_target: int | None,
) -> BronzeCard | None:
    """The Bronze card of a source on ``capability``'s page, or ``None`` without a home. A
    source another capability fetches shows its home and its notebooks only (NB2)."""
    home = legacy.home_of(source_id)
    if home is None:
        return None
    info = snap.sources.get(source_id)
    stat = snap.stats.get(source_id)
    refs = (None, None) if info is None else (intake_ref(info), requests_ref(info))
    if home is not capability:
        return BronzeCard(
            source_id=source_id,
            product=_product(info, None, source_id),
            home_capability=home,
            intake=refs[0],
            requests=refs[1],
        )
    return BronzeCard(
        source_id=source_id,
        product=_product(info, stat, source_id),
        home_capability=home,
        health=None if stat is None else stat.state,
        stopped=info is not None and info.stopped,
        last_item_at=None if stat is None else stat.last_received_at,
        lag_seconds=None if stat is None else stat.lag_seconds,
        lag_target_seconds=lag_target,
        volume=volume.get(source_id, []) if recorded(source_id) else [],
        intake=refs[0],
        requests=refs[1],
    )


async def pipeline(
    session: AsyncSession, snap: Snapshot, capability: Capability
) -> CapabilityPipeline:
    contract = CAPABILITY_CONTRACTS.get(capability)
    if contract is None:
        return CapabilityPipeline()
    homes = list(contract.home_sources)
    lag_target = min(int(d.freshness.total_seconds()) for d in contract.datasets)
    volume = await volumes(session, homes, snap.now)
    bronze = [
        card
        for source_id in _sources_of(contract)
        if (card := bronze_card(snap, capability, source_id, volume, lag_target)) is not None
    ]
    counts = await silver_counts(session, snap.now)
    silver: list[SilverCard] = []
    for info in _flows_of(snap, capability, NotebookKind.SILVER):
        ref = _flow_ref(info, snap)
        source_id = info.row.source_id
        home = legacy.home_of(source_id)
        if ref is None or source_id is None or home is None:
            continue
        figures = counts.get(source_id, (0, 0, 0)) if recorded(source_id) else None
        silver.append(
            SilverCard(
                source_id=source_id,
                notebook=ref,
                home_capability=home,
                items_in=None if figures is None else figures[0],
                records_out=None if figures is None else figures[1],
                rejected=None if figures is None else figures[2],
            )
        )
    gold_refs = [
        r for i in _flows_of(snap, capability, NotebookKind.GOLD) if (r := _flow_ref(i, snap))
    ]
    readers = [
        r for i in _flows_of(snap, capability, NotebookKind.DECIDE) if (r := _flow_ref(i, snap))
    ]
    emitted = await gold_emitted(session, capability, snap.now)
    gold = GoldCard(
        notebook=gold_refs[0] if gold_refs else None,
        emitted=[
            DatasetCount(dataset=d.name, records=emitted.get(d.name, 0)) for d in contract.datasets
        ],
        consumers=list(CONSUMERS.get(capability, ())),
        read_by=readers[:MAX_LISTED],
    )
    return CapabilityPipeline(
        window_hours=int(WINDOW.total_seconds() // 3600),
        bronze=bronze,
        silver=silver,
        gold=gold,
    )


async def _decision_counts(
    session: AsyncSession, now: datetime
) -> dict[tuple[str, DecisionStatus], int]:
    rows = await session.execute(
        select(db.Decision.point, db.Decision.status, func.count())
        .where(db.Decision.requested_at >= now - WINDOW, db.Decision.testing.is_(False))
        .group_by(db.Decision.point, db.Decision.status)
    )
    return {(str(p), DecisionStatus(s)): int(n) for p, s, n in rows}


async def decide(
    session: AsyncSession, principal: Principal, snap: Snapshot, capability: Capability
) -> list[DecideEntry]:
    points: list[DecisionPointStatus] = [
        s
        for s in await flows_service.list_decision_points(session, principal)
        if s.capability is capability
    ]
    counts = await _decision_counts(session, snap.now)
    by_flow = {f.row.id: f for f in _flows_of(snap, capability, NotebookKind.DECIDE)}
    found: list[DecideEntry] = []
    for status in points:
        info = by_flow.get(status.flow_id) if status.flow_id is not None else None
        ref = None if info is None else _flow_ref(info, snap)
        point = status.point.value
        statuses = {s: counts.get((point, s), 0) for s in DecisionStatus}
        found.append(
            DecideEntry(
                status=status,
                notebook=ref,
                canary=snap.canary.get(status.flow_id or "", CanaryHealthStatus.UNKNOWN),
                inputs=sum(statuses.values()),
                decided=statuses[DecisionStatus.DECIDED],
                fallbacks=statuses[DecisionStatus.FALLBACK],
            )
        )
    return found


def act(snap: Snapshot, capability: Capability) -> list[ActEntry]:
    contract = CAPABILITY_CONTRACTS.get(capability)
    if contract is None:
        return []
    found: list[ActEntry] = []
    for source_id in contract.home_sources:
        info = snap.sources.get(source_id)
        plan = None if info is None or info.compiled is None else info.compiled.connector
        if info is None or plan is None:
            continue
        for action_id, ref in act_refs(info):
            kind = ACTION_KINDS.get(action_id)
            implementation = plan.actions[action_id]
            if kind is None:
                continue
            timeout = implementation.timeout_seconds or kind.timeout_ceiling_seconds
            found.append(
                ActEntry(
                    action_id=action_id,
                    source_id=source_id,
                    notebook=ref,
                    risk_class=implementation.risk_class or kind.risk_floor,
                    dry_run_modes=[DryRunMode(implementation.dry_run_mode.value)],
                    blast_radius_ceiling=implementation.blast_radius_limit
                    or kind.blast_radius_ceiling,
                    timeout_seconds=min(timeout, 600),
                )
            )
    return found


@dataclass(frozen=True)
class OwnerSources:
    """Where the owner section reads from: the content repository, the shipped folder and
    the configured owner group (the gate's, ``vibesoar_api.notebooks.owners``)."""

    repository: ContentRepository
    settings: NotebookSettings
    configured: str


async def list_capabilities(
    session: AsyncSession, principal: Principal, reads: Reads, now: datetime
) -> list[CapabilitySummary]:
    capabilities = list(Capability)
    snap = await snapshot(session, principal, reads, now, capabilities, page=False)
    return [summary(snap, c) for c in capabilities]


async def get_capability(
    session: AsyncSession,
    principal: Principal,
    reads: Reads,
    capability: Capability,
    now: datetime,
    owners: OwnerSources,
) -> CapabilityPage:
    snap = await snapshot(session, principal, reads, now, [capability], page=True)
    contract = CAPABILITY_CONTRACTS.get(capability)
    datasets = list(contract.datasets) if contract is not None else []
    return CapabilityPage(
        summary=summary(snap, capability),
        repository_path=f"{CAPABILITIES_FOLDER}/{capability.value}/",
        switch=switch_state(snap, capability),
        contract=[d.schema() for d in datasets] if reads.section("contract") else None,
        freshness=freshness(snap, capability) if reads.section("freshness") else None,
        pipeline=await pipeline(session, snap, capability) if reads.section("pipeline") else None,
        decide=await decide(session, principal, snap, capability)
        if reads.section("decide")
        else None,
        act=act(snap, capability) if reads.section("act") else None,
        owner=await capability_owner(
            session, owners.repository, owners.settings, owners.configured, capability
        ),
        generated_at=now,
    )


__all__ = [
    "CONSUMERS",
    "OwnerSources",
    "Snapshot",
    "act",
    "compiled_of",
    "freshness",
    "get_capability",
    "list_capabilities",
    "source_info",
    "summary",
    "worst",
]
