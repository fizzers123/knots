"""The enrichment pipeline: fan out to the connectors and fill a ticket's context sections.

1. Load the ticket and its subjects, mark missing sections ``pending`` (one transaction).
2. Run every section concurrently. A section that needs another one's discoveries (the
   users, mails and files in the Defender alerts) waits for it, at most
   ``pivot_wait_seconds``. Each section is saved the moment it is done.
3. The whole run is bounded by ``budget_seconds``; a part that is still waiting then is
   ``degraded`` with a timeout message. One slow or broken product never holds up or
   fails the others (NFR-12).
4. If any section status changed, write one ``ticket.enriched`` outbox event. For each
   effective firewall rule with provenance on a device path that the ticket has no note
   about yet, write one ``ticket.rule_found`` event (GP-001, ``enrichment.rules``).
5. Resolve the network section's rules and zones into the entity graph when it does not
   know them yet (BD-006, ``enrichment.graph``), before the rule notes that reference them,
   and the users the directory sections found (FT-091), so the users of a work item whose
   alerts KNOTS never ingested are nodes of the graph too.
6. Link the ticket to the services of its hosts from the synced inventory (KN-012). This
   reads the database only, never the CMDB, so a CMDB outage cannot degrade a section.
   A ``ServiceLinker`` (KN-014: the promoted CMDB enrichment flow) decides which hosts
   link the ticket; without one, or when it says it has no flow, every host does.
"""

import asyncio
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Protocol

import structlog
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ConnectorRegistry,
    ConnectorRunner,
    ConnectorTimeoutError,
    UnknownConnectorError,
    fetch_context_section,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.context import MAX_BRONZE_REFS, ContextSection
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus, EntityKind, TicketType
from vibesoar_worker.enrichment import graph, store
from vibesoar_worker.enrichment.rules import effective_rules
from vibesoar_worker.enrichment.sections import SECTIONS, Item, Part, SectionSpec
from vibesoar_worker.enrichment.subjects import Subjects
from vibesoar_worker.inventory import store as inventory_store

log = structlog.get_logger("vibesoar.enrichment")

Now = Callable[[], datetime]
Clock = Callable[[], float]


class ServiceLinker(Protocol):
    """Links a ticket to the services of its devices (``vibesoar_worker.flows``).

    Returns the newly linked service ids, or ``None`` when it has nothing to say (no
    enabled and promoted flow): then the built-in linking runs. An empty list means it
    decided (or failed closed) and nothing was linked."""

    async def __call__(self, ticket_id: str, device_ids: list[str]) -> list[str] | None: ...


DEFAULT_BUDGET_SECONDS = 12.0
"""Every section is final within this time, so a ticket is complete well within 15 s."""
DEFAULT_PIVOT_WAIT_SECONDS = 4.0
ENRICHED_TYPES: tuple[TicketType, ...] = (
    TicketType.INCIDENT,
    TicketType.THREAT_HUNT,
    TicketType.PROBLEM,
    TicketType.VULNERABILITY,
)
"""The sweep enriches security tickets only; requests have nothing to look up."""


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class EnrichmentReport:
    ticket_id: str
    sections: dict[ContextSectionKind, ContextSection]
    """The sections that were saved, by kind."""
    subjects: list[str]
    elapsed_seconds: float
    changed: bool
    """True if a section status changed and a ``ticket.enriched`` event was written."""
    services_linked: list[str] = field(default_factory=list)
    """Services newly linked to the ticket from its hosts (``ticket_services``, KN-012)."""
    rules_noted: list[str] = field(default_factory=list)
    """Effective rules with provenance that got their system note in this run (GP-001)."""
    entities_resolved: list[str] = field(default_factory=list)
    """Rules and zones of the network section (BD-006) and users of the directory sections
    (FT-091) the entity graph did not know, created in this run (``enrichment.graph``)."""


class _Run:
    """Shared state of one enrichment: subjects, deadline, which sections are done."""

    def __init__(
        self, subjects: Subjects, kinds: Iterable[ContextSectionKind], deadline: float, clock: Clock
    ) -> None:
        self.subjects = subjects
        self.deadline = deadline
        self._clock = clock
        self._done = {kind: asyncio.Event() for kind in kinds}

    def remaining(self) -> float:
        return max(self.deadline - self._clock(), 0.0)

    def finish(self, kind: ContextSectionKind) -> None:
        self._done[kind].set()

    async def wait_for(self, kinds: Sequence[ContextSectionKind], limit_seconds: float) -> None:
        events = [self._done[kind] for kind in kinds if kind in self._done]
        if not events or limit_seconds <= 0:
            return
        try:
            async with asyncio.timeout(limit_seconds):
                for event in events:
                    await event.wait()
        except TimeoutError:
            log.info("enrichment.pivot_wait_expired", waited_for=[k.value for k in kinds])


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def combine(kind: ContextSectionKind, parts: Sequence[ContextSection]) -> ContextSection:
    """One section from its parts: degraded if any part is, ``data.sources`` lists each;
    the sealed items its answered parts cited (``bronzeRefs``, ND8), at most 64."""
    sources: list[JsonValue] = [
        {
            "connectorId": part.source,
            "status": part.status.value,
            "fetchedAt": _iso(part.fetched_at),
            "message": part.message,
        }
        for part in parts
    ]
    data: Item = {}
    for part in parts:
        if part.status is ContextStatus.OK:
            data.update(part.data)
    data["sources"] = sources
    ok = [part for part in parts if part.status is ContextStatus.OK]
    degraded = [part for part in parts if part.status is ContextStatus.DEGRADED]
    others = [part for part in parts if part.status is not ContextStatus.OK]
    message = "; ".join(p.message for p in others if p.message)[:500] or None
    if degraded:
        status, source = ContextStatus.DEGRADED, degraded[0].source
    elif ok:
        status, source = ContextStatus.OK, ok[0].source
    else:
        status, source = ContextStatus.UNAVAILABLE, parts[0].source if parts else None
    fetched = [part.fetched_at for part in parts if part.fetched_at is not None]
    refs = list(dict.fromkeys(ref for part in ok for ref in part.bronze_refs))
    return ContextSection(
        kind=kind,
        status=status,
        source=source,
        fetched_at=max(fetched) if fetched else None,
        bronze_refs=refs[:MAX_BRONZE_REFS],
        message=message,
        data=data,
    )


def _closure(
    specs: Sequence[SectionSpec], kinds: Iterable[ContextSectionKind]
) -> list[SectionSpec]:
    """The requested sections plus every section they wait for (needed for discoveries)."""
    by_kind = {spec.kind: spec for spec in specs}
    wanted: set[ContextSectionKind] = set()
    todo = [kind for kind in kinds if kind in by_kind]
    while todo:
        kind = todo.pop()
        if kind not in wanted:
            wanted.add(kind)
            todo.extend(k for k in by_kind[kind].after if k in by_kind)
    return [spec for spec in specs if spec.kind in wanted]


class EnrichmentService:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        registry: ConnectorRegistry,
        *,
        specs: Sequence[SectionSpec] = SECTIONS,
        budget_seconds: float = DEFAULT_BUDGET_SECONDS,
        pivot_wait_seconds: float = DEFAULT_PIVOT_WAIT_SECONDS,
        now: Now = _utcnow,
        clock: Clock = time.monotonic,
        service_linker: ServiceLinker | None = None,
    ) -> None:
        if budget_seconds <= 0 or pivot_wait_seconds < 0:
            msg = "budget_seconds must be positive and pivot_wait_seconds not negative"
            raise ValueError(msg)
        self._sessions = sessions
        self.registry = registry
        self._specs = tuple(specs)
        self._budget = budget_seconds
        self._pivot_wait = pivot_wait_seconds
        self._now = now
        self._clock = clock
        self._service_linker = service_linker

    async def enrich(
        self,
        ticket_id: str,
        *,
        entity_ids: Iterable[str] = (),
        kinds: Iterable[ContextSectionKind] | None = None,
    ) -> EnrichmentReport | None:
        """Fill (or refresh ``kinds`` of) a ticket's sections. ``None`` if no such ticket."""
        started = self._clock()
        store_kinds = (
            [spec.kind for spec in self._specs] if kinds is None else list(dict.fromkeys(kinds))
        )
        async with self._sessions() as session, session.begin():
            await store.scope_to_system(session)
            ticket = await store.load_ticket(session, ticket_id)
            if ticket is None:
                log.warning("enrichment.unknown_ticket", ticket_id=ticket_id)
                return None
            subject_ids = await store.ticket_subject_ids(session, ticket, entity_ids)
            before = await store.section_statuses(session, ticket_id)
            await store.mark_pending(session, ticket_id, store_kinds)

        subjects = Subjects(subject_ids)
        specs = _closure(self._specs, store_kinds)
        run = _Run(subjects, [s.kind for s in specs], started + self._budget, self._clock)
        results = await asyncio.gather(
            *(self._section_task(run, spec, ticket_id, spec.kind in store_kinds) for spec in specs)
        )
        saved = {section.kind: section for section in results if section.kind in store_kinds}
        ordered = [saved[kind] for kind in store_kinds if kind in saved]

        changed = any(before.get(section.kind) != section.status for section in ordered)
        if changed:
            try:
                async with self._sessions() as session, session.begin():
                    await store.scope_to_system(session)
                    store.add_enriched_event(session, ticket_id, ordered)
            except SQLAlchemyError as error:
                log.warning(
                    "enrichment.event_failed", ticket_id=ticket_id, error=type(error).__name__
                )
        resolved = await self._resolve_graph(ticket_id, saved.get(ContextSectionKind.NETWORK))
        resolved += await self._resolve_users(ticket_id, results)
        noted = await self._note_rules(ticket_id, saved.get(ContextSectionKind.NETWORK))
        linked = await self._link_services(ticket_id, subjects)
        elapsed = self._clock() - started
        log.info(
            "enrichment.completed",
            ticket_id=ticket_id,
            elapsed_seconds=round(elapsed, 3),
            statuses={section.kind.value: section.status.value for section in ordered},
        )
        return EnrichmentReport(
            ticket_id=ticket_id,
            sections=saved,
            subjects=subjects.all_ids(),
            elapsed_seconds=elapsed,
            changed=changed,
            services_linked=linked,
            rules_noted=noted,
            entities_resolved=resolved,
        )

    async def sweep_candidates(
        self,
        *,
        task_name: str,
        types: Sequence[TicketType] = ENRICHED_TYPES,
        max_age: timedelta = timedelta(days=30),
        retry_degraded_after: timedelta = timedelta(minutes=5),
        limit: int = 50,
    ) -> list[store.SweepItem]:
        async with self._sessions() as session, session.begin():
            await store.scope_to_system(session)
            return await store.sweep_candidates(
                session,
                now=self._now(),
                task_name=task_name,
                types=types,
                max_age=max_age,
                retry_degraded_after=retry_degraded_after,
                limit=limit,
            )

    async def _resolve_graph(self, ticket_id: str, network: ContextSection | None) -> list[str]:
        """Every rule and zone the network section shows gets a node, so its links never
        open an empty drawer (``enrichment.graph``). Before the rule notes, whose
        ``entityRef`` is the rule. Never fails the run."""
        if network is None or not network.data:
            return []
        try:
            async with self._sessions() as session, session.begin():
                await store.scope_to_system(session)
                report = await graph.resolve_network(session, network.data, self._now())
        except SQLAlchemyError as error:
            log.warning("enrichment.graph_failed", ticket_id=ticket_id, error=type(error).__name__)
            return []
        if report.changed:
            log.info(
                "enrichment.graph_resolved",
                ticket_id=ticket_id,
                created=report.created,
                updated=len(report.updated),
                edges=report.edges_created,
                provenance=report.provenance_created,
            )
        return report.created

    async def _resolve_users(self, ticket_id: str, sections: Sequence[ContextSection]) -> list[str]:
        """Every user a directory section found gets a node (FT-091, ``enrichment.graph``),
        so its entity page and KNOTS Simple UEBA know them. Never fails the run."""
        sources = {spec.kind: spec.parts[0].connector_id for spec in self._specs if spec.parts}
        users = [
            user
            for section in sections
            if section.kind in graph.USER_SECTIONS and section.kind in sources
            for user in graph.directory_users(section.kind, sources[section.kind], section.data)
        ]
        if not users:
            return []
        try:
            async with self._sessions() as session, session.begin():
                await store.scope_to_system(session)
                report = await graph.resolve_users(session, users, self._now())
        except SQLAlchemyError as error:
            log.warning("enrichment.users_failed", ticket_id=ticket_id, error=type(error).__name__)
            return []
        if report.changed:
            log.info(
                "enrichment.users_resolved",
                ticket_id=ticket_id,
                created=len(report.created),
                updated=len(report.updated),
            )
        return report.created

    async def _note_rules(self, ticket_id: str, network: ContextSection | None) -> list[str]:
        """One system note per newly found effective rule with provenance. Reads the
        network section just built (data of the parts that answered, so a degraded NAC
        still counts the firewall's rules). Never fails the run."""
        if network is None:
            return []
        findings = effective_rules(network.data)
        if not findings:
            return []
        try:
            async with self._sessions() as session, session.begin():
                await store.scope_to_system(session)
                noted = await store.add_rule_notes(session, ticket_id, findings)
        except SQLAlchemyError as error:
            log.warning(
                "enrichment.rule_notes_failed", ticket_id=ticket_id, error=type(error).__name__
            )
            return []
        if noted:
            log.info("enrichment.rule_notes", ticket_id=ticket_id, rules=noted)
        return noted

    async def _link_services(self, ticket_id: str, subjects: Subjects) -> list[str]:
        """Service context for the ticket's hosts: ``ticket_services`` and, for a
        vulnerability without one, the due date from the SLA. Never fails the run."""
        devices = subjects.ids(EntityKind.DEVICE)
        if not devices:
            return []
        if self._service_linker is not None:
            decided = await self._service_linker(ticket_id, devices)
            if decided is not None:
                return decided
        try:
            async with self._sessions() as session, session.begin():
                await store.scope_to_system(session)
                outcome = await inventory_store.link_ticket_services(session, ticket_id, devices)
        except SQLAlchemyError as error:
            log.warning("enrichment.link_failed", ticket_id=ticket_id, error=type(error).__name__)
            return []
        return list(dict.fromkeys(h.service_id for h in outcome.added))

    async def _section_task(
        self, run: _Run, spec: SectionSpec, ticket_id: str, persist: bool
    ) -> ContextSection:
        try:
            section = await self._build(run, spec)
        finally:
            run.finish(spec.kind)
        if persist:
            await self._save(ticket_id, section)
        return section

    async def _save(self, ticket_id: str, section: ContextSection) -> None:
        try:
            async with self._sessions() as session, session.begin():
                await store.scope_to_system(session)
                await store.save_section(session, ticket_id, section)
        except SQLAlchemyError as error:
            log.warning(
                "enrichment.save_failed",
                ticket_id=ticket_id,
                kind=section.kind.value,
                error=type(error).__name__,
            )

    async def _build(self, run: _Run, spec: SectionSpec) -> ContextSection:
        await run.wait_for(spec.after, min(self._pivot_wait, run.remaining()))
        if not run.subjects.ids(spec.needs):
            return ContextSection(
                kind=spec.kind,
                status=ContextStatus.UNAVAILABLE,
                source=spec.parts[0].connector_id if spec.parts else None,
                fetched_at=self._now(),
                message=spec.nothing_message,
            )
        parts = [await self._part(run, spec.kind, part) for part in spec.parts]
        return combine(spec.kind, parts)

    async def _part(self, run: _Run, kind: ContextSectionKind, part: Part) -> ContextSection:
        """One part of a section, with the sealed items a requests notebook answered it from
        as its lineage (ND8). ``recording_seal`` is imported late: the notebook runtime
        imports the kernel host, which imports flows (as detection does)."""
        try:
            runner = self.registry.runner(part.connector_id)
        except UnknownConnectorError:
            return ContextSection(
                kind=kind,
                status=ContextStatus.UNAVAILABLE,
                source=part.connector_id,
                fetched_at=self._now(),
                message=f"{part.connector_id}: connector is not configured",
            )

        async def fetch(r: ConnectorRunner) -> Item:
            try:
                async with asyncio.timeout(run.remaining()):
                    return await part.fetch(r, run.subjects)
            except TimeoutError:
                msg = f"{part.connector_id}: no answer within {self._budget:g} s"
                raise ConnectorTimeoutError(msg) from None

        from vibesoar_worker.connectors.notebooks import recording_seal

        with recording_seal() as recording:
            section = await fetch_context_section(kind, runner, fetch, now=self._now)
        if section.status is not ContextStatus.OK or not recording.refs:
            return section
        lineage = recording.refs[:MAX_BRONZE_REFS]
        return section.model_copy(update={"bronze_refs": lineage})
