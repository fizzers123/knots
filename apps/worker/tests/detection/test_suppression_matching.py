"""FT-030 (ADR 0025 S2, S4): the SOC's suppressions in both paths where signals become work
items, against a database (proven by the merge queue; this PC refuses the test database).

- the VS-020 poll (``DetectionService.ingest``): ``suppress`` stores the alert as a
  ``suppressed`` signal without a ticket, and a re-poll is a duplicate, not a second match;
  ``downgrade`` opens the incident at ``low`` with one ``ticket.created`` that names the
  suppression; an alert that joins an open case joins it (SG4); a ``high`` alert is never
  matched (SG1);
- the signal intake's correlator: an alert or event that matches is ``suppressed`` with its
  ``suppressionId``;
- every match is one ``suppression_matches`` row, and the row is kept.
"""

import uuid
from contextlib import AbstractContextManager
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.enums import Classification, EntityKind, Priority
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    SuppressionMatchOutcome,
    SuppressionOutcome,
    SuppressionState,
    SuppressionWidth,
)
from vibesoar_db.models import (
    Entity,
    OutboxEvent,
    Service,
    ServiceInstance,
    Signal,
    Suppression,
    SuppressionMatch,
    Ticket,
)
from vibesoar_policy.config.detection.active import use_detection
from vibesoar_policy.config.detection.compiled import CompiledDetection
from vibesoar_policy.config.detection.compiler import compile_baseline
from vibesoar_policy.suppressions import HostService
from vibesoar_worker.detection import store
from vibesoar_worker.detection.models import Alert, AlertSeverity, IngestAction, IngestOutcome
from vibesoar_worker.detection.service import DetectionService, DetectionSettings
from vibesoar_worker.detection.signals import (
    CorrelationInput,
    CorrelationResult,
    SignalCorrelator,
)
from vibesoar_worker.detection.suppressions import hosts_of

from .test_service import alert

Sessions = async_sessionmaker[AsyncSession]
NOW = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
HOME = "SEC-PRB-50990"
HOST = "device:prt-zh-01"


def loaded() -> AbstractContextManager[CompiledDetection]:
    """Version 1 of ``detection`` loaded, as the configuration runtime binds it per job."""
    return use_detection(compile_baseline())


async def _system(session: AsyncSession) -> None:
    await store.scope_system(session)


async def add_suppression(
    owner: Sessions,
    sessions: Sessions,
    *,
    outcome: SuppressionOutcome = SuppressionOutcome.SUPPRESS,
    source: str = "defender-endpoint",
    kinds: tuple[str, ...] = ("alert",),
    prefix: str = "Alert da-sup",
    number: int = 1,
) -> str:
    """A problem ticket of a detection team as home, and an active suppression on it."""
    async with owner() as session, session.begin():
        found = await session.scalar(select(Ticket.id).where(Ticket.id == HOME))
        if found is None:
            session.add(
                Ticket(
                    id=HOME,
                    type="problem",
                    title="Printer discovery reported as a port scan",
                    state="open",
                    priority="low",
                    classification="confidential",
                    assignment_group_id="smoke-soc",
                    created_at=NOW - timedelta(days=1),
                )
            )
    suppression_id = f"SUP-{number}"
    async with sessions() as session, session.begin():
        await _system(session)
        session.add(
            Suppression(
                id=suppression_id,
                state=SuppressionState.REQUESTED,
                ticket_id=HOME,
                created_by="smoke-analyst",
                source_id=source,
                kinds=list(kinds),
                severities=["medium"],
                detection_title_prefix=prefix,
                entity_ids=[HOST],
                width=SuppressionWidth.ENTITIES,
                outcome=outcome,
                reason="Printer discovery every hour, reported as a scan.",
                expires_at=NOW + timedelta(days=7),
                classification=Classification.CONFIDENTIAL,
                guardrails_version="detection:1",
            )
        )
        await session.flush()
        await session.execute(
            update(Suppression)
            .where(Suppression.id == suppression_id)
            .values(state=SuppressionState.ACTIVE, starts_at=NOW - timedelta(hours=1))
        )
    return suppression_id


async def matches(sessions: Sessions) -> list[SuppressionMatch]:
    async with sessions() as session, session.begin():
        await _system(session)
        return list(await session.scalars(select(SuppressionMatch).order_by(SuppressionMatch.id)))


async def signal_rows(sessions: Sessions) -> list[Signal]:
    async with sessions() as session, session.begin():
        await _system(session)
        return list(await session.scalars(select(Signal).order_by(Signal.received_at)))


async def ingest(detection: DetectionService, found: Alert) -> IngestOutcome:
    with loaded():
        return await detection.ingest(found)


async def correlate(correlator: SignalCorrelator, signal: CorrelationInput) -> CorrelationResult:
    with loaded():
        return await correlator.correlate(signal)


def poll(sessions: Sessions) -> DetectionService:
    return DetectionService(
        sessions, ConnectorRegistry(), settings=DetectionSettings(), now=lambda: NOW
    )


async def test_a_suppressed_alert_is_stored_and_counted_and_opens_nothing(
    sessions: Sessions, owner: Sessions
) -> None:
    """The next poll reads its lookback again and finds a duplicate; every match is kept,
    once; the only ticket is the home one."""
    sid = await add_suppression(owner, sessions)
    detection = poll(sessions)
    medium = alert("da-sup-0001", NOW, [HOST], AlertSeverity.MEDIUM)
    outcome = await ingest(detection, medium)
    assert (outcome.action, outcome.ticket_id, outcome.suppression_id) == (
        IngestAction.SUPPRESSED,
        None,
        sid,
    )
    next_poll_reading_its_lookback_again = await ingest(detection, medium)
    assert next_poll_reading_its_lookback_again.action is IngestAction.DUPLICATE

    (signal,) = await signal_rows(sessions)
    assert (signal.disposition, signal.ticket_id, signal.suppression_id) == (
        SignalDisposition.SUPPRESSED,
        None,
        sid,
    )
    (row,) = await matches(sessions)
    assert (row.suppression_id, row.outcome, row.signal_id, row.ticket_id) == (
        sid,
        SuppressionMatchOutcome.SUPPRESSED,
        signal.id,
        None,
    )
    async with owner() as session:
        only_the_home_ticket = 1
        assert (
            await session.scalar(select(func.count()).select_from(Ticket)) == only_the_home_ticket
        )
        assert not list(await session.scalars(select(OutboxEvent)))


async def test_a_high_alert_is_never_suppressed(sessions: Sessions, owner: Sessions) -> None:
    """And since FT-030 step 2b (Q3) it suspends the suppression."""
    sid = await add_suppression(owner, sessions)
    outcome = await ingest(poll(sessions), alert("da-sup-0002", NOW, [HOST], AlertSeverity.HIGH))
    assert outcome.action is IngestAction.CREATED
    assert outcome.suppression_id is None
    assert await matches(sessions) == []
    async with owner() as session:
        row = await session.get(Suppression, sid)
        assert row is not None
        assert (row.state, row.review_reason) == ("suspended", "review_required")


TIER0_IP = "ip:198.51.100.250"
"""The address of a tier-0 host this test registers in the inventory (FT-090, FT-R2)."""


async def add_tier0_host(owner: Sessions) -> None:
    """A tier-0 service with one host whose inventory address is ``TIER0_IP``."""
    async with owner() as session, session.begin():
        await session.merge(
            Service(
                id="AA-9090",
                name="FT-090 tier-0 probe",
                criticality=ServiceCriticality.TIER0,
                data_classification=Classification.CONFIDENTIAL,
                owner_id="smoke-analyst",
                business_unit="IT",
            )
        )
        await session.flush()
        await session.merge(
            ServiceInstance(
                id="AT-9090", service_id="AA-9090", environment=Environment.PROD, name="PROD"
            )
        )
        await session.flush()
        await session.merge(
            Entity(
                id="device:ft090-dc",
                kind=EntityKind.DEVICE,
                display_name="FT090-DC",
                attributes={"serviceInstanceId": "AT-9090", "ipAddress": "198.51.100.250"},
            )
        )


async def test_an_alert_naming_a_tier0_hosts_address_is_never_suppressed(
    sessions: Sessions, owner: Sessions
) -> None:
    """SG7 per signal: the scope matches by the printer, but the alert also names the
    address of a tier-0 host, which counts as that host (FT-090, FT-R2)."""
    await add_tier0_host(owner)
    await add_suppression(owner, sessions)
    outcome = await ingest(
        poll(sessions), alert("da-sup-0090", NOW, [HOST, TIER0_IP], AlertSeverity.MEDIUM)
    )
    assert outcome.action is IngestAction.CREATED
    assert outcome.suppression_id is None
    assert await matches(sessions) == []
    async with sessions() as session, session.begin():
        await _system(session)
        hosts = await hosts_of(session, [HOST, TIER0_IP, "ip:198.51.100.251"])
    assert hosts == {TIER0_IP: HostService("AA-9090", ServiceCriticality.TIER0)}


async def test_a_downgrade_opens_the_incident_at_low_with_one_event(
    sessions: Sessions, owner: Sessions
) -> None:
    sid = await add_suppression(owner, sessions, outcome=SuppressionOutcome.DOWNGRADE)
    outcome = await ingest(poll(sessions), alert("da-sup-0003", NOW, [HOST], AlertSeverity.MEDIUM))
    assert outcome.action is IngestAction.CREATED
    assert outcome.ticket_id is not None
    async with owner() as session:
        ticket = await session.get(Ticket, outcome.ticket_id)
        assert ticket is not None
        assert ticket.priority is Priority.LOW
        created = list(
            await session.scalars(
                select(OutboxEvent).where(OutboxEvent.aggregate_id == outcome.ticket_id)
            )
        )
    assert [e.event_type for e in created] == ["ticket.created"]
    assert created[0].payload["suppressionId"] == sid
    assert created[0].payload["priorityBefore"] == "medium"
    (row,) = await matches(sessions)
    assert (row.outcome, row.ticket_id) == (SuppressionMatchOutcome.DOWNGRADED, outcome.ticket_id)


async def test_an_alert_that_joins_an_open_case_is_never_hidden(
    sessions: Sessions, owner: Sessions
) -> None:
    """The case opens first: since FT-030 step 2b a high alert on a suppression's entity
    suspends that suppression for review at once (ADR 0025 Q3). The suppression comes after
    the case, so the alert that joins it is read with a fresh process cache."""
    detection = poll(sessions)
    case = await ingest(detection, alert("da-sup-case", NOW, [HOST], AlertSeverity.HIGH))
    sid = await add_suppression(owner, sessions)
    fresh_process_cache = poll(sessions)
    joined = await ingest(
        fresh_process_cache,
        alert("da-sup-0004", NOW + timedelta(minutes=5), [HOST], AlertSeverity.MEDIUM),
    )
    assert (joined.action, joined.ticket_id, joined.suppression_id) == (
        IngestAction.ATTACHED,
        case.ticket_id,
        sid,
    )
    (row,) = await matches(sessions)
    assert (row.outcome, row.ticket_id) == (
        SuppressionMatchOutcome.JOINED_OPEN_CASE,
        case.ticket_id,
    )
    async with owner() as session:
        attached = await session.scalar(
            select(OutboxEvent).where(OutboxEvent.event_type == "detection.alert_attached")
        )
    assert attached is not None
    assert attached.payload["suppressionId"] == sid


async def test_without_loaded_guardrails_nothing_is_suppressed(
    sessions: Sessions, owner: Sessions
) -> None:
    """Fail visible (S1): no ``detection`` version loaded, no operational suppression."""
    await add_suppression(owner, sessions)
    outcome = await poll(sessions).ingest(alert("da-sup-0005", NOW, [HOST], AlertSeverity.MEDIUM))
    assert outcome.action is IngestAction.CREATED
    assert await matches(sessions) == []


async def stored_signal(sessions: Sessions, kind: SignalKind, external: str) -> CorrelationInput:
    signal_id = uuid.uuid4()
    async with sessions() as session, session.begin():
        await _system(session)
        session.add(
            Signal(
                id=signal_id,
                source_id="fortianalyzer",
                external_id=external,
                kind=kind,
                severity=SignalSeverity.MEDIUM,
                title="tcp_port_scan from 198.51.100.110",
                observed_at=NOW,
                received_at=NOW,
                entity_refs=[HOST],
                disposition=SignalDisposition.NEW,
                classification=Classification.CONFIDENTIAL,
            )
        )
    return CorrelationInput(
        id=str(signal_id),
        source_id="fortianalyzer",
        external_id=external,
        kind=kind,
        severity=SignalSeverity.MEDIUM,
        title="tcp_port_scan from 198.51.100.110",
        observed_at=NOW,
        entity_refs=(HOST,),
        classification=Classification.CONFIDENTIAL,
        category="network-anomaly",
    )


@pytest.mark.parametrize("kind", [SignalKind.ALERT, SignalKind.EVENT])
async def test_the_correlator_suppresses_a_matching_signal(
    sessions: Sessions, owner: Sessions, kind: SignalKind
) -> None:
    sid = await add_suppression(
        owner, sessions, source="fortianalyzer", kinds=("alert", "event"), prefix="tcp_port_scan"
    )
    signal = await stored_signal(sessions, kind, f"fa-{kind.value}-1")
    result = await correlate(SignalCorrelator(sessions, now=lambda: NOW), signal)
    assert (result.disposition, result.suppression_id) == (SignalDisposition.SUPPRESSED, sid)
    (row,) = await signal_rows(sessions)
    assert (row.disposition, row.suppression_id) == (SignalDisposition.SUPPRESSED, sid)
    (match,) = await matches(sessions)
    assert (match.outcome, str(match.signal_id)) == (SuppressionMatchOutcome.SUPPRESSED, signal.id)


async def test_a_match_row_is_insert_only(sessions: Sessions, owner: Sessions) -> None:
    await add_suppression(owner, sessions)
    await ingest(poll(sessions), alert("da-sup-0006", NOW, [HOST], AlertSeverity.MEDIUM))
    async with sessions() as session:
        await session.begin()
        await _system(session)
        with pytest.raises(DBAPIError, match=r"insert-only|permission denied"):
            await session.execute(text("DELETE FROM suppression_matches"))
        await session.rollback()
