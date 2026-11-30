"""Security review of KN-013: nothing is lost after an outage, a poison item is rejected
alone, classification never flows upwards, escalations are aggregated and budgeted, one
source never holds up another, and every report of a mail is its own signal."""

import json
import time
import uuid
from datetime import datetime, timedelta
from typing import cast

from prometheus_client import REGISTRY
from pydantic import JsonValue
from sqlalchemy import func, select

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connectors_mock import FailureMode, demo
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.signals import SignalDisposition
from vibesoar_db.models import OutboxEvent, Ticket
from vibesoar_worker.detection.signals import (
    CorrelationInput,
    CorrelationResult,
    EscalationSettings,
)
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake
from vibesoar_worker.signals.runtime import FLOORS

from .conftest import Clock, Sessions, counters, make_intake, quiet_sources, stored, tickets
from .test_intake import publish, xdr_alert


def metric(name: str, **labels: str) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


async def test_a_two_hour_outage_loses_nothing(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    """Polls every two minutes for three hours, longer than the look-back."""
    suite = build_sources(now=clock)
    faz = suite.fortianalyzer
    start = clock.at + timedelta(minutes=20)
    faz.add_outage(start, start + timedelta(hours=2), truncated_ratio=0.0)
    intake = await make_intake(sessions, suite, clock, sources=["fortianalyzer"])
    first_since = clock.at + timedelta(minutes=2) - timedelta(minutes=60)
    for _ in range(90):
        clock.advance(minutes=2)
        await intake.poll_once()
    expected = list(faz.published_between(first_since, clock.at + timedelta(microseconds=1)))
    rows = await stored(owner, "fortianalyzer")
    rejected, duplicates = await counters(owner, "fortianalyzer")
    assert len(rows) + rejected + duplicates == len(expected)
    ids = {str(r.id) for r in rows}
    in_outage = [e for e in expected if start <= e.occurred_at]
    assert sum(str(signal_id("fortianalyzer", e.id)) in ids for e in in_outage) >= (
        len(in_outage) - rejected
    )
    late = [r for r in rows if start <= r.observed_at < start + timedelta(hours=2)]
    assert late
    assert max((r.received_at - r.observed_at).total_seconds() for r in late) > 100 * 60


async def test_a_poison_item_is_rejected_alone(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    """300 levels: pydantic refuses it, so the SDK's list validation would fail the whole
    read; a connector hands it out unvalidated and the intake validates item by item. 40
    levels: valid JSON, but deeper than any product nests its payload. The last item is
    not even a transport event (empty id). Later items go on: the poison item does not
    block the source."""
    suite = quiet_sources(clock)
    xdr = suite.defender_xdr
    at = clock.advance(seconds=-30)

    def nest(levels: int) -> dict[str, object]:
        value: dict[str, object] = {"n": "x"}
        for _ in range(levels):
            value = {"n": value}
        return value

    publish(xdr, xdr_alert("da-before", at, severity="low"), at, "p-1")
    xdr._published.append(
        ConnectorEvent.model_construct(
            id="p-2",
            kind="alert",
            occurred_at=at,
            entity_ids=[],
            payload=cast(
                "dict[str, JsonValue]", xdr_alert("da-poison", at, severity="low", extra=nest(300))
            ),
        )
    )
    publish(xdr, xdr_alert("da-deep", at, severity="low", extra=nest(40)), at, "p-3")
    publish(xdr, xdr_alert("da-after", at, severity="low"), at + timedelta(seconds=1), "p-4")
    xdr._published.append(
        ConnectorEvent.model_construct(id="", kind="alert", occurred_at=at, payload={})
    )
    clock.advance(seconds=30)
    intake = await make_intake(sessions, suite, clock, sources=["defender-xdr"])
    [report] = await intake.poll_once()
    assert report.rejections == {"too_deep": 1, "transport_schema": 2}
    assert sorted(s.external_id for s in await stored(owner)) == ["da-after", "da-before"]
    publish(xdr, xdr_alert("da-later", clock.at, severity="low"), clock.at, "p-5")
    clock.advance(seconds=5)
    [again] = await intake.poll_once()
    assert again.stored == 1
    assert again.rejected == 0


DLP_MEDIUM = 2
DLP_HIGH = 3


def dlp(incident_id: str, at: datetime, severity: int) -> dict[str, JsonValue]:
    return {
        "incident_id": incident_id,
        "detected_at": f"{at + timedelta(hours=1):%Y-%m-%d %H:%M:%S} +0100",
        "policy_name": "Client data - external mail",
        "action": "blocked",
        "severity": severity,
        "classification_tag": "client_data",
        "user": {"login": "PRIVATBANK\\jmeier"},
        "device": "laptop-zh-0412",
    }


async def test_a_cid_signal_never_joins_a_lower_classified_case(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    suite = quiet_sources(clock)
    at = clock.advance(seconds=-60)
    publish(suite.defender_xdr, xdr_alert("da-case", at), at, "x-1")
    clock.advance(seconds=60)
    intake = await make_intake(sessions, suite, clock, sources=["defender-xdr", "dlp-gateway"])
    await intake.poll_once()
    [case] = await tickets(owner)
    assert case.classification is Classification.CONFIDENTIAL
    at = clock.advance(seconds=10)
    suite.dlp_gateway.publish("alert", dlp("DLP-1", at, DLP_MEDIUM), at=at, event_id="d-1")
    clock.advance(seconds=10)
    await intake.poll_once()
    [first] = await stored(owner, "dlp-gateway")
    assert (first.disposition, first.ticket_id) == (SignalDisposition.NEW, None)

    at = clock.advance(seconds=10)
    suite.dlp_gateway.publish("alert", dlp("DLP-2", at, DLP_HIGH), at=at, event_id="d-2")
    clock.advance(seconds=10)
    await intake.poll_once()
    by_id = {s.external_id: s for s in await stored(owner, "dlp-gateway")}
    cases = {t.id: t for t in await tickets(owner)}
    own = by_id["DLP-2"].ticket_id
    assert own is not None
    assert own != case.id
    assert cases[own].classification is Classification.CID
    async with owner() as session:
        notes = list(
            await session.scalars(select(OutboxEvent).where(OutboxEvent.aggregate_id == case.id))
        )
    assert "DLP-" not in json.dumps([n.payload for n in notes])


async def test_a_burst_of_alerts_opens_a_bounded_number_of_incidents(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    """No activity note per burst signal; signals of the same category within the window
    join its case."""
    suite = quiet_sources(clock)
    start = clock.advance(minutes=-10)
    for i in range(2000):
        at = start + timedelta(milliseconds=300 * i)
        payload = xdr_alert(f"da-burst-{i:04d}", at, category=f"Category{i % 40}")
        payload["evidence"] = [
            {
                "@odata.type": "#microsoft.graph.security.deviceEvidence",
                "deviceDnsName": f"laptop-zh-{i:04d}.{demo.AD_DOMAIN}",
            }
        ]
        publish(suite.defender_xdr, payload, at, f"b-{i:04d}")
    clock.advance(minutes=10)
    overflow = metric("vibesoar_signals_escalation_overflow_total", source="defender-xdr")
    intake = await make_intake(
        sessions,
        suite,
        clock,
        sources=["defender-xdr"],
        escalation=EscalationSettings(escalation_budget_per_hour=10),
    )
    [report] = await intake.poll_once()
    assert report.stored == 2000
    async with owner() as session:
        opened = await session.scalar(select(func.count()).select_from(Ticket))
        notes = await session.scalar(select(func.count()).select_from(OutboxEvent))
    assert opened == 10
    assert notes is not None
    assert notes < 200
    assert metric("vibesoar_signals_escalation_overflow_total", source="defender-xdr") > overflow
    linked = [s for s in await stored(owner) if s.ticket_id is not None]
    assert len(linked) > 400


async def test_a_hanging_source_does_not_hold_up_the_others(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    suite = quiet_sources(clock)
    suite.sentinel.inject_failure(
        FailureMode.TIMEOUT, operations=frozenset({"fetch_events"}), hang_seconds=30
    )
    at = clock.advance(seconds=-5)
    publish(suite.defender_xdr, xdr_alert("da-ok", at, severity="low"), at, "x-1")
    clock.advance(seconds=5)
    intake = await make_intake(
        sessions,
        suite,
        clock,
        sources=["sentinel", "defender-xdr"],
        settings=IntakeSettings(read_timeout_seconds=0.5, breaker_failures=1000),
    )
    began = time.monotonic()
    sentinel, xdr = await intake.poll_once()
    assert time.monotonic() - began < 5
    assert sentinel.error == "TimeoutError"
    assert xdr.stored == 1


class Broken:
    async def correlate(self, signal: CorrelationInput) -> CorrelationResult:
        msg = "detection is down"
        raise RuntimeError(msg)


async def test_correlation_errors_are_counted_and_the_signal_stays_new(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    suite = quiet_sources(clock)
    at = clock.advance(seconds=-5)
    publish(suite.defender_xdr, xdr_alert("da-x", at), at, "x-1")
    clock.advance(seconds=5)
    before = metric("vibesoar_signals_correlation_errors_total", source="defender-xdr")
    intake = SignalIntake(
        sessions,
        {"defender-xdr": suite.defender_xdr},
        correlator=Broken(),
        floors=FLOORS,
        now=clock,
    )
    await intake.poll_once()
    [signal] = await stored(owner)
    assert signal.disposition is SignalDisposition.NEW
    assert metric("vibesoar_signals_correlation_errors_total", source="defender-xdr") == before + 1


def reported(message_id: str, by: str, at: datetime) -> dict[str, JsonValue]:
    return {
        "messageId": message_id,
        "reportedBy": by,
        "reportedAt": at.isoformat(),
        "original": {"from": "billing@invoices-portal.example", "subject": demo.MAIL_SUBJECT},
        "verdictHint": "clean",
    }


async def test_every_report_of_a_mail_is_its_own_signal(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    """A ``clean`` verdict is only a hint; the reports stay open for triage."""
    suite = quiet_sources(clock)
    box = suite.report_phishing
    at = clock.advance(seconds=-60)
    message = "<20261028.1@invoices-portal.example>"
    box.publish(
        "reported_mail", reported(message, "jmeier@privatbank.example", at), at=at, event_id="r-1"
    )
    box.publish(
        "reported_mail", reported(message, "u10003@privatbank.example", at), at=at, event_id="r-2"
    )
    clock.advance(seconds=60)
    intake = await make_intake(sessions, suite, clock, sources=["report-phishing"])
    [report] = await intake.poll_once()
    assert (report.stored, report.duplicates) == (2, 0)
    rows = await stored(owner, "report-phishing")
    assert all("mail:20261028.1@invoices-portal.example" in r.entity_refs for r in rows)
    assert {r.disposition for r in rows} == {SignalDisposition.NEW}
    assert all(r.title.startswith("Reported mail (looks clean):") for r in rows)


async def test_the_reported_path_counts_rereads(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    from vibesoar_worker.signals import runtime
    from vibesoar_worker.signals.tasks import ReportedItem, ingest_reported_item

    intake = await make_intake(sessions, quiet_sources(clock), clock, sources=[])
    runtime.configure(intake)
    before = metric("vibesoar_signals_refetched_total", source="portal")
    try:
        report_id = str(uuid.uuid4())
        item = ReportedItem(
            source_id="portal",
            ticket_id="SEC-RPT-0009",
            item_id=report_id,
            kind="portal_report",
            payload=json.dumps(
                {
                    "reportId": report_id,
                    "submittedAt": clock.at.isoformat(),
                    "submittedBy": "jmeier",
                    "category": "other",
                }
            ),
        )
        first = await ingest_reported_item(item)
        second = await ingest_reported_item(item)
        other_id = str(uuid.uuid4())
        third = await ingest_reported_item(
            item.model_copy(
                update={
                    "item_id": other_id,
                    "payload": item.payload.replace(report_id, other_id),
                }
            )
        )
    finally:
        runtime.configure(None)
    assert (first.stored, second.stored, second.refetched, third.stored) == (1, 0, 1, 1)
    assert metric("vibesoar_signals_refetched_total", source="portal") == before + 1
