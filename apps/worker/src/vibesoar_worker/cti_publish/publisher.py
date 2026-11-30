"""The publish step of a sighting: ``cti-sightings`` implements ``cti.publish_objects``
(AN-034, ADR 0030 CT6). Orchestration only: it holds no transport, no egress policy and
no secret reference. Every call to the product goes through the broker of a content
definition, as the content runtime of this process loaded it:

- ``taxii-cti-publish`` (the push collection's own low-privilege writer): the POST of the
  envelope (``cti.publish_objects``, its result the TAXII status's id, state and counts)
  and the status (``cti.status``);
- ``taxii-cti`` (the reading account): the read-back (``cti.object`` by the KNOTS id, then
  ``cti.objects`` added since the POST, where a platform rewrote the id).

The action engine (``vibesoar.actions.execute_run``) calls :meth:`SightingPublisher.execute`
once a sighting's run has its approval. Under its own connector id the engine finds no Act
notebook for it, and the step calls the definitions' connectors only (a kernel bridge, an
Act notebook or any other connector is refused, ``definition_connector_required``).

1. **Checks again, before anything leaves** (system scope; ``sighting.py`` and
   ``incident.py`` as the API's): the run's key is the sighting's own, the sighting is the
   one KNOTS builds for that incident, indicator and instance, the indicator is still
   active on the incident, the TLP is not below its own, and no value of an internal
   entity of the incident leaks.
2. **POST once.** The accepted POST's status id is recorded for the run
   (``cti_sighting_posts``, migration 0052). A retry of the run never posts again: it reads
   that status and the sighting back.
3. **Status** with the writer (a status is its poster's), once per attempt: still pending,
   the step raises a retryable error and the engine's retries are the pause between reads.
4. **Read-back** with the reader; the object found must carry the TLP sent.

The result is :class:`vibesoar_contracts.cti.CtiPublishResult`: ``published`` only when the
status is complete **and** the read-back found the sighting with its TLP; otherwise
``not_confirmed``. ``httpStatus`` is ``null``: the broker does not expose the code. Logs and
errors carry ids, codes and counts only.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import UUID

import structlog
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ActionParams,
    Connector,
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
)
from vibesoar_connector_sdk.broker import BrokerRefusedError, DeclarativeConnector
from vibesoar_connector_sdk.errors import (
    ConnectorError,
    InvalidConnectorResponseError,
    PermanentConnectorError,
    RetryableConnectorError,
)
from vibesoar_connector_sdk.kinds.cti import PUBLISH_OBJECTS, PublishObjectsParams, StatusItem
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import (
    TLP_RANK,
    CtiPublishOutcome,
    CtiPublishResult,
    TaxiiStatusKind,
    served_as,
    tlp_of,
)
from vibesoar_contracts.enums import Capability, ConnectorState, TicketType
from vibesoar_db import models as db
from vibesoar_worker.cti_publish.incident import incident_facts
from vibesoar_worker.cti_publish.sighting import (
    ACTION_ID,
    CONNECTOR_ID,
    PUBLISH_CONNECTOR_ID,
    WRAPPER_ID,
    CtiInstance,
    Refusal,
    instance_from_attributes,
    leaks,
    outgoing_tlp_of,
    shape_problem,
    sighting_id,
    sighting_of_key,
    stix_time,
    the_sighting,
)

log = structlog.get_logger("vibesoar.cti.publish")

PRODUCT: Final = "KNOTS sightings to a TAXII 2.1 server"
READBACK_MARGIN: Final = timedelta(minutes=1)
"""The read-back's scan starts this long before the recorded POST: the server's clock of
adding is not KNOTS's."""
DEFINITION_REQUIRED: Final = "definition_connector_required"

Sessions = Callable[[], async_sessionmaker[AsyncSession]]
Provide = Callable[[str], Connector]
"""A content definition's connector by id, as this process's content runtime loaded it."""
Now = Callable[[], datetime]


@dataclass(frozen=True)
class Instances:
    """The two instances' non-secret attributes and whether both are switched on."""

    reader: Mapping[str, str]
    writer: Mapping[str, str]
    enabled: bool


InstancesSource = Callable[[], Instances | None]


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _refused(code: str) -> PermanentConnectorError:
    """A refusal before anything is sent: the code only, never a value."""
    return PermanentConnectorError(f"{WRAPPER_ID}: {code}")


def _default_instances() -> Instances | None:
    from vibesoar_worker.connectors.instances import connectors_in_force

    compiled = connectors_in_force()
    reader = None if compiled is None else compiled.instance(CONNECTOR_ID)
    writer = None if compiled is None else compiled.instance(PUBLISH_CONNECTOR_ID)
    if reader is None or writer is None:
        return None
    return Instances(
        reader=dict(reader.attributes),
        writer=dict(writer.attributes),
        enabled=reader.enabled and writer.enabled,
    )


def _default_provide(connector_id: str) -> Connector:
    from vibesoar_worker.connectors import optional_connector

    found = optional_connector(connector_id)
    if found is None:
        raise _refused("connector_not_loaded")
    return found


def _default_sessions() -> async_sessionmaker[AsyncSession]:
    from vibesoar_db.engine import async_engine
    from vibesoar_db.rls import system_sessions
    from vibesoar_worker.actions.runtime import ActionsSettings

    url = ActionsSettings().database_url.get_secret_value()
    return system_sessions(async_engine(url))


def definition_connector(connector: Connector) -> bool:
    """The connector of a content definition: the content runtime's active version, or a
    declarative connector on its broker. Never a kernel bridge or an Act notebook."""
    from vibesoar_worker.connectors.activation import ActiveConnector

    return isinstance(connector, ActiveConnector | DeclarativeConnector)


@dataclass(frozen=True)
class _Run:
    run_id: UUID
    instance: CtiInstance
    sighting: str
    tlp_refs: list[JsonValue]


class SightingPublisher:
    """``cti.publish_objects`` of ``cti-sightings``: orchestration over two definitions."""

    connector_id: Final = WRAPPER_ID

    def __init__(
        self,
        *,
        provide: Provide | None = None,
        instances: InstancesSource | None = None,
        sessions: Sessions | None = None,
        now: Now = _utcnow,
    ) -> None:
        self._provide = provide or _default_provide
        self._instances = instances or _default_instances
        self._sessions_factory = sessions or _default_sessions
        self._sessions: async_sessionmaker[AsyncSession] | None = None
        self._now = now

    def __repr__(self) -> str:
        return "SightingPublisher()"

    async def describe(self) -> ConnectorDescription:
        return ConnectorDescription(
            id=WRAPPER_ID,
            product=PRODUCT,
            capabilities=[Capability.DETECTION],
            actions=[PUBLISH_OBJECTS.spec(WRAPPER_ID)],
            query_kinds=[],
        )

    async def health(self) -> HealthReport:
        """The writer's health, through its definition's broker."""
        try:
            return await self._definition(PUBLISH_CONNECTOR_ID).health()
        except ConnectorError as error:
            return HealthReport(state=ConnectorState.DOWN, message=str(error)[:500])

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        del since
        return []

    async def fetch_inventory(self) -> list[InventoryItem]:
        return []

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        del kind, params
        raise _refused("not_offered")

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        """Publish once and read back. A dry run is the preview: the definition renders the
        POST and sends nothing. While the status stays pending the run is retried: the
        engine's retries are the pause between reads, and a retry never posts again."""
        if action_id != ACTION_ID or not isinstance(params, PublishObjectsParams):
            raise _refused("not_offered")
        writer = self._definition(PUBLISH_CONNECTOR_ID)
        if dry_run:
            return await writer.execute(
                ACTION_ID, params, dry_run=True, idempotency_key=idempotency_key
            )
        run = await self._check(params, idempotency_key)
        reader = self._definition(CONNECTOR_ID)
        recorded = await self._recorded(run.run_id)
        if recorded is None:
            answer = await writer.execute(
                ACTION_ID, params, dry_run=False, idempotency_key=idempotency_key
            )
            status = self._status(answer.data)
            recorded = await self._record(run.run_id, status.status_id)
        else:
            status = await self._read_status(writer, recorded[0])
        if status.status is TaxiiStatusKind.PENDING:
            status = await self._read_status(writer, status.status_id)
        if status.status is TaxiiStatusKind.PENDING:
            raise RetryableConnectorError(f"{WRAPPER_ID}: status pending")
        found = await self._read_back(reader, run, recorded[1] - READBACK_MARGIN)
        return self._result(run, params, status, found)

    def _definition(self, connector_id: str) -> Connector:
        connector = self._provide(connector_id)
        if not definition_connector(connector):
            raise _refused(DEFINITION_REQUIRED)
        return connector

    def _sessionmaker(self) -> async_sessionmaker[AsyncSession]:
        if self._sessions is None:
            self._sessions = self._sessions_factory()
        return self._sessions

    def _cti(self) -> CtiInstance:
        found = self._instances()
        if found is None:
            raise _refused("instance_not_configured")
        if not found.enabled:
            raise _refused("instance_stopped")
        cti = instance_from_attributes(found.reader, found.writer, enabled=found.enabled)
        if cti is None:
            raise _refused(Refusal.NO_PUBLISH_COLLECTION)
        return cti

    async def _check(self, params: PublishObjectsParams, key: str) -> _Run:
        """Everything again, in system scope: only the sighting KNOTS built for this run's
        incident leaves, and only while it leaks nothing (the API checked it too)."""
        cti = self._cti()
        if params.collection_id != cti.publish_collection:
            raise _refused(Refusal.NO_PUBLISH_COLLECTION)
        problem = shape_problem(params.objects, cti)
        if problem is not None:
            raise _refused(problem)
        sighting = the_sighting(params.objects)
        expected = sighting_of_key(key)
        if sighting is None or expected is None or sighting.get("id") != expected:
            raise _refused("sighting_not_of_this_run")
        indicator = str(sighting["sighting_of_ref"])
        async with self._sessionmaker()() as session:
            run = await session.scalar(
                select(db.ActionRun).where(db.ActionRun.idempotency_key == key)
            )
            ticket = None if run is None else await session.get(db.Ticket, run.ticket_id)
            if run is None or ticket is None or run.action_id != ACTION_ID:
                raise _refused("sighting_not_of_this_run")
            if ticket.type is not TicketType.INCIDENT:
                raise _refused("not_an_incident")
            if sighting_id(cti.instance_id, ticket.id, indicator) != expected:
                raise _refused("sighting_not_of_this_run")
            facts = await incident_facts(
                session, ticket.id, title=ticket.title, description_md=ticket.description_md
            )
            run_id = run.id
        entries = facts.indicator(cti.instance_id, indicator)
        if not entries:
            raise _refused("indicator_not_on_incident")
        if not any(e.active_at(self._now()) for e in entries):
            raise _refused("indicator_not_active")
        refs = sighting.get("object_marking_refs")
        sent = outgoing_tlp_of(refs)
        levels = [e.tlp for e in entries if e.tlp is not None]
        if sent is None or not isinstance(refs, list):
            raise _refused(Refusal.TLP_NEVER_LEAVES)
        if any(TLP_RANK[t] > TLP_RANK[sent] for t in levels):
            raise _refused(Refusal.TLP_NEVER_LEAVES)
        if leaks(params.objects, facts.internal()):
            raise _refused(Refusal.LEAKS)
        return _Run(run_id=run_id, instance=cti, sighting=expected, tlp_refs=list(refs))

    async def _recorded(self, run_id: UUID) -> tuple[str, datetime] | None:
        async with self._sessionmaker()() as session:
            row = await session.get(db.CtiSightingPost, run_id)
            return None if row is None else (row.status_id, row.posted_at)

    async def _record(self, run_id: UUID, status_id: str) -> tuple[str, datetime]:
        """The accepted POST's status, kept for every later attempt of the run."""
        async with self._sessionmaker()() as session, session.begin():
            await session.execute(
                insert(db.CtiSightingPost)
                .values(run_id=run_id, status_id=status_id, posted_at=self._now())
                .on_conflict_do_nothing(index_elements=["run_id"])
            )
        found = await self._recorded(run_id)
        if found is None:  # pragma: no cover - the insert above or an earlier one holds it
            raise _refused("post_not_recorded")
        return found

    @staticmethod
    def _status(data: Mapping[str, JsonValue]) -> StatusItem:
        try:
            return StatusItem.model_validate(dict(data))
        except ValidationError:
            raise InvalidConnectorResponseError(f"{WRAPPER_ID}: status_invalid") from None

    async def _read_status(self, writer: Connector, status_id: str) -> StatusItem:
        result = await writer.query("status", {"statusId": status_id})
        if len(result.items) != 1:
            raise InvalidConnectorResponseError(f"{WRAPPER_ID}: status_invalid")
        status = self._status(result.items[0])
        if status.status_id != status_id:
            raise InvalidConnectorResponseError(f"{WRAPPER_ID}: status_invalid")
        return status

    @staticmethod
    async def _items(
        reader: Connector, kind: str, params: Mapping[str, JsonValue]
    ) -> list[dict[str, JsonValue]] | None:
        """One query with the reader; ``None`` where the reader may not read the
        collection (an ingestion collection answers 403 or 404: the product refused this
        collection to the reader). An outage, a broken answer, or nothing sent raises: it is
        never "not found"."""
        from vibesoar_worker.connectors.loader import ConnectorNotLoadedError

        try:
            return (await reader.query(kind, params)).items
        except (
            RetryableConnectorError,
            InvalidConnectorResponseError,
            BrokerRefusedError,
            ConnectorNotLoadedError,
        ):
            raise
        except PermanentConnectorError:
            return None

    async def _read_back(
        self, reader: Connector, run: _Run, since: datetime
    ) -> Mapping[str, JsonValue] | None:
        cti = run.instance
        collections = list(dict.fromkeys((cti.publish_collection, *cti.read_collections)))
        for collection in collections:
            items = await self._items(
                reader, "object", {"collectionId": collection, "objectId": run.sighting}
            )
            found = None if items is None else _find(run.sighting, items)
            if found is not None:
                return found
        for collection in cti.read_collections:
            items = await self._items(
                reader, "objects", {"collectionId": collection, "addedAfter": stix_time(since)}
            )
            found = None if items is None else _find(run.sighting, items)
            if found is not None:
                return found
        return None

    def _result(
        self,
        run: _Run,
        params: PublishObjectsParams,
        status: StatusItem,
        found: Mapping[str, JsonValue] | None,
    ) -> ExecutionResult:
        """The run's result. The sighting's id comes first: the read-back's ``servedId`` is
        the sighting's."""
        sent = outgoing_tlp_of(run.tlp_refs)
        served_id, marking = None, False
        if found is not None:
            served_id = str(found["id"])
            refs = found.get("object_marking_refs")
            served = (
                tlp_of(r for r in refs if isinstance(r, str)) if isinstance(refs, list) else None
            )
            marking = sent is not None and served is sent
        complete = status.status is TaxiiStatusKind.COMPLETE
        published = found is not None and marking and complete
        outcome = CtiPublishOutcome.PUBLISHED if published else CtiPublishOutcome.NOT_CONFIRMED
        ids_sighting_first = [
            run.sighting,
            *(i for i in params.object_ids() if i != run.sighting),
        ]
        result = CtiPublishResult(
            instance_id=run.instance.instance_id,
            collection_id=params.collection_id,
            object_ids=ids_sighting_first,
            http_status=None,
            status_id=status.status_id,
            status=status.status,
            success_count=status.success_count,
            failure_count=status.failure_count,
            pending_count=status.pending_count,
            served_id=served_id,
            marking_confirmed=marking,
            outcome=outcome,
            checked_at=self._now(),
        )
        log.info(
            "cti.sighting_published" if published else "cti.sighting_not_confirmed",
            instance=run.instance.instance_id,
            sighting=run.sighting,
            status=status.status.value,
            found=found is not None,
            marking=marking,
        )
        data: dict[str, JsonValue] = result.model_dump(mode="json", by_alias=True)
        return ExecutionResult(
            dry_run=False, targets=params.targets(), message=outcome.value, data=data
        )


def _find(sighting: str, items: list[dict[str, JsonValue]]) -> Mapping[str, JsonValue] | None:
    served = served_as(sighting, items)
    if served is None:
        return None
    return next((o for o in items if o.get("id") == served), None)


def build_publisher(secrets: object) -> SightingPublisher:
    """The action engine's factory (``actions.runtime.add_connector_factory``). The secrets
    provider is not used: the definitions' brokers resolve their own references."""
    del secrets
    return SightingPublisher()


__all__ = [
    "DEFINITION_REQUIRED",
    "PRODUCT",
    "Instances",
    "SightingPublisher",
    "build_publisher",
    "definition_connector",
]
