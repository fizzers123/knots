"""The signal intake against a real database, as ``app_rw`` under row level security."""

import json
import uuid
from datetime import UTC, datetime, timedelta

from prometheus_client import REGISTRY
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert

from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.sources.mock import SignalSourceMock
from vibesoar_contracts.signals import SignalDisposition
from vibesoar_db.models import AssignmentGroup, OutboxEvent, Ticket
from vibesoar_worker.signals.intake import IntakeSettings
from vibesoar_worker.signals.tasks import ReportedItem, ingest_reported_item

from .conftest import (
    WEDNESDAY,
    Clock,
    Sessions,
    counters,
    make_intake,
    quiet_sources,
    stored,
    tickets,
)


def metric(name: str, **labels: str) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


def xdr_alert(
    alert_id: str, at: datetime, *, severity: str = "high", **extra: object
) -> dict[str, object]:
    payload: dict[str, object] = {
        "id": alert_id,
        "title": "Credential stealer activity detected",
        "severity": severity,
        "category": "CredentialAccess",
        "firstActivityDateTime": at.isoformat(),
        "createdDateTime": at.isoformat(),
        "mitreTechniques": ["T1555.003"],
        "evidence": [
            {
                "@odata.type": "#microsoft.graph.security.deviceEvidence",
                "deviceDnsName": demo.LAPTOP_FQDN,
            },
            {
                "@odata.type": "#microsoft.graph.security.userEvidence",
                "userAccount": {"accountName": "jmeier", "domainName": "PRIVATBANK"},
            },
        ],
    }
    payload.update(extra)
    return payload


def publish(
    source: SignalSourceMock, payload: dict[str, object], at: datetime, event_id: str
) -> None:
    source.publish("alert", json.loads(json.dumps(payload)), at=at, event_id=event_id)


async def test_malformed_signal_is_rejected_counted_and_never_reaches_a_work_item(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    """The good alert opens an incident; nothing of the rejected ones reaches a work item."""
    suite = quiet_sources(clock)
    xdr = suite.defender_xdr
    at = clock.advance(seconds=-30)
    broken = xdr_alert("da-broken-1", at)
    del broken["severity"]
    publish(xdr, xdr_alert("da-good-1", at), at, "x-1")
    publish(xdr, broken, at, "x-2")
    publish(xdr, xdr_alert("da-huge-1", at, padding="x" * 70_000), at, "x-3")
    publish(xdr, xdr_alert("da-future-1", at + timedelta(hours=2)), at, "x-4")
    clock.advance(seconds=30)
    before = metric("vibesoar_signals_rejected_total", source="defender-xdr", reason="schema")

    intake = await make_intake(sessions, suite, clock, sources=["defender-xdr"])
    [report] = await intake.poll_once()

    assert (report.stored, report.rejected) == (1, 3)
    assert report.rejections == {"schema": 1, "oversize": 1, "future": 1}
    assert await counters(owner, "defender-xdr") == (3, 0)
    assert (
        metric("vibesoar_signals_rejected_total", source="defender-xdr", reason="schema")
        == before + 1
    )
    [signal] = await stored(owner, "defender-xdr")
    assert signal.external_id == "da-good-1"
    [incident] = await tickets(owner)
    assert signal.ticket_id == incident.id
    assert signal.disposition is SignalDisposition.CORRELATED
    async with owner() as session:
        payloads = [e.payload for e in await session.scalars(select(OutboxEvent))]
    text_of_outbox = json.dumps(payloads)
    for rejected_id in ("da-broken-1", "da-huge-1", "da-future-1"):
        assert rejected_id not in text_of_outbox


async def test_duplicates_are_counted_and_rereads_are_not(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    """A restarted intake reads nothing again: the cursor lives in the database."""
    suite = quiet_sources(clock)
    at = clock.advance(seconds=-60)
    low = xdr_alert("da-dup-1", at, severity="low")
    publish(suite.defender_xdr, low, at, "x-1")
    publish(suite.defender_xdr, low, at + timedelta(seconds=20), "x-1-again")
    clock.advance(seconds=60)
    intake = await make_intake(sessions, suite, clock, sources=["defender-xdr"])

    [first] = await intake.poll_once()
    [second] = await intake.poll_once()
    restarted = await make_intake(sessions, suite, clock, sources=["defender-xdr"])
    [third] = await restarted.poll_once()

    assert (first.stored, first.duplicates) == (1, 1)
    assert (second.stored, second.duplicates) == (0, 0)
    assert (third.stored, third.duplicates) == (0, 0)
    assert await counters(owner, "defender-xdr") == (0, 1)
    assert len(await stored(owner, "defender-xdr")) == 1


async def test_a_source_outage_shows_as_errors_and_lag_and_spares_the_others(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    """Polls every 60 seconds from 09:00 to 10:48. The others keep delivering while
    FortiAnalyzer is down. After the outage the backlog arrives late, part of it truncated
    (rejected); Sentinel rejects at most the product's own rare malformed item."""
    suite = build_sources(now=clock)
    faz = suite.fortianalyzer
    assert faz.scheduled_outages_on(WEDNESDAY.date()) == []
    outage_start = WEDNESDAY + timedelta(minutes=20)
    outage_end = outage_start + timedelta(minutes=40)
    faz.add_outage(outage_start, outage_end, truncated_ratio=0.5)
    intake = await make_intake(
        sessions, suite, clock, sources=["fortianalyzer", "defender-xdr", "sentinel"]
    )
    errors_before = metric("vibesoar_signal_source_errors_total", source="fortianalyzer")
    others_before = metric("vibesoar_signal_source_errors_total", source="defender-xdr")

    during: dict[str, int] = {"fortianalyzer": 0, "defender-xdr": 0, "sentinel": 0}
    failed = 0
    for _ in range(12 * 9):
        clock.advance(seconds=60)
        for report in await intake.poll_once():
            if outage_start <= clock.at < outage_end:
                during[report.source_id] += report.stored
                if report.error is not None:
                    assert report.source_id == "fortianalyzer"
                    failed += 1
        if outage_start + timedelta(minutes=10) <= clock.at < outage_end:
            poll_lag = metric("vibesoar_signal_source_poll_lag_seconds", source="fortianalyzer")
            assert poll_lag >= 600

    assert failed == 40
    assert metric("vibesoar_signal_source_errors_total", source="fortianalyzer") == (
        errors_before + 40
    )
    assert metric("vibesoar_signal_source_errors_total", source="defender-xdr") == others_before
    assert during["fortianalyzer"] == 0
    assert during["defender-xdr"] > 5
    assert during["sentinel"] > 2

    rows = await stored(owner, "fortianalyzer")
    backlog = [r for r in rows if outage_start <= r.observed_at < outage_end]
    assert backlog
    assert min((r.received_at - r.observed_at).total_seconds() for r in backlog) > 0
    assert max((r.received_at - r.observed_at).total_seconds() for r in backlog) > 30 * 60
    faz_rejected, _ = await counters(owner, "fortianalyzer")
    assert faz_rejected > 0
    sentinel_rejected, _ = await counters(owner, "sentinel")
    assert sentinel_rejected <= 1
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        stats = {
            row[0]: row
            for row in await session.execute(
                text(
                    "SELECT source_id, sum(received), sum(rejected), max(lag_median_seconds) "
                    "FROM signal_stats(:f, :t, 'day') GROUP BY source_id"
                ),
                {"f": WEDNESDAY - timedelta(days=1), "t": WEDNESDAY + timedelta(days=1)},
            )
        }
    assert stats["fortianalyzer"][2] > 0
    assert stats["defender-xdr"][2] == 0
    assert stats["defender-xdr"][3] < 300


async def test_suppression_and_correlation_record_the_disposition(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    suite = quiet_sources(clock)
    at = clock.advance(seconds=-120)
    publish(suite.defender_xdr, xdr_alert("da-case-1", at), at, "x-1")
    publish(
        suite.defender_xdr,
        xdr_alert(
            "da-av-1", at, severity="informational", title="Antivirus detected and removed a threat"
        ),
        at,
        "x-2",
    )
    suite.report_phishing.publish(
        "reported_mail",
        {
            "messageId": "<m-1@invoices-portal.example>",
            "reportedBy": "jmeier@privatbank.example",
            "reportedAt": (at + timedelta(minutes=1)).isoformat(),
            "original": {"from": "billing@invoices-portal.example", "subject": demo.MAIL_SUBJECT},
            "verdictHint": "phish",
        },
        at=at + timedelta(minutes=1),
        event_id="r-1",
    )
    suite.report_phishing.publish(
        "reported_mail",
        {
            "messageId": "<m-2@other.example>",
            "reportedBy": "u10002@privatbank.example",
            "reportedAt": (at + timedelta(minutes=1)).isoformat(),
            "original": {"from": "x@other.example", "subject": "Lunch"},
            "verdictHint": "unknown",
        },
        at=at + timedelta(minutes=1),
        event_id="r-2",
    )
    clock.advance(seconds=120)
    intake = await make_intake(sessions, suite, clock, sources=["defender-xdr", "report-phishing"])

    xdr, mail = await intake.poll_once()

    assert (xdr.stored, xdr.correlated, xdr.suppressed) == (2, 1, 1)
    assert (mail.stored, mail.correlated) == (2, 1)
    rows = await stored(owner)
    by_id = {s.external_id: s for s in rows}
    by_mail = {ref: s for s in rows for ref in s.entity_refs if ref.startswith("mail:")}
    [incident] = await tickets(owner)
    assert incident.source == "defender-xdr"
    assert by_id["da-case-1"].ticket_id == incident.id
    assert by_id["da-av-1"].disposition is SignalDisposition.SUPPRESSED
    assert by_id["da-av-1"].ticket_id is None
    reported_while_her_incident_is_open = by_mail["mail:m-1@invoices-portal.example"]
    assert reported_while_her_incident_is_open.ticket_id == incident.id
    someone_elses_low_report_for_triage = by_mail["mail:m-2@other.example"]
    assert someone_elses_low_report_for_triage.disposition is SignalDisposition.NEW
    async with owner() as session:
        attached = await session.scalar(
            select(func.count())
            .select_from(OutboxEvent)
            .where(OutboxEvent.event_type == "detection.alert_attached")
        )
    assert attached == 1


async def test_dlp_signals_never_go_below_their_floor(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    suite = quiet_sources(clock)
    at = clock.advance(seconds=-10)
    suite.dlp_gateway.publish(
        "alert",
        {
            "incident_id": "DLP-2026-0000001",
            "detected_at": "2026-10-28 09:59:50 +0100",
            "policy_name": "Client data - external mail",
            "action": "blocked",
            "severity": 2,
            "classification_tag": "client_data",
        },
        at=at,
    )
    suite.dlp_gateway.publish(
        "alert",
        {
            "incident_id": "DLP-2026-0000002",
            "detected_at": "2026-10-28 09:59:50 +0100",
            "policy_name": "Source code - web upload",
            "action": "blocked",
            "severity": 2,
            "classification_tag": "internal",
        },
        at=at,
    )
    clock.advance(seconds=10)
    intake = await make_intake(sessions, suite, clock, sources=["dlp-gateway"])
    await intake.poll_once()
    classes = {s.external_id: s.classification.value for s in await stored(owner)}
    assert classes == {"DLP-2026-0000001": "cid", "DLP-2026-0000002": "confidential"}


async def test_volume_per_poll_is_bounded_and_the_rest_waits(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    suite = quiet_sources(clock)
    start = clock.advance(seconds=-100)
    for i in range(25):
        payload = xdr_alert(f"da-flood-{i}", start, severity="low")
        publish(suite.defender_xdr, payload, start + timedelta(seconds=i), f"f-{i:02d}")
    clock.advance(seconds=100)
    intake = await make_intake(
        sessions, suite, clock, sources=["defender-xdr"], settings=IntakeSettings(max_batch=10)
    )
    reports = [(await intake.poll_once())[0] for _ in range(4)]
    assert [r.stored for r in reports] == [10, 10, 5, 0]
    assert [r.deferred for r in reports] == [True, True, False, False]
    assert len(await stored(owner)) == 25


async def test_portal_reports_are_linked_to_their_work_item(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    from vibesoar_worker.signals import runtime

    async with owner() as session, session.begin():
        await session.execute(
            insert(AssignmentGroup)
            .values(id="soc-l1", name="SOC L1", capability="detection")
            .on_conflict_do_nothing()
        )
        session.add(
            Ticket(
                id="SEC-RPT-0001",
                type="security_report",
                title="Security report",
                state="new",
                priority="medium",
                classification="internal",
                assignment_group_id="soc-l1",
            )
        )
    intake = await make_intake(sessions, quiet_sources(clock), clock, sources=[])
    runtime.configure(intake)
    try:
        report_id = str(uuid.uuid4())
        item = ReportedItem(
            source_id="portal",
            ticket_id="SEC-RPT-0001",
            item_id=report_id,
            kind="portal_report",
            payload=json.dumps(
                {
                    "reportId": report_id,
                    "submittedAt": datetime.now(UTC).isoformat(),
                    "submittedBy": "jmeier",
                    "category": "phishing",
                }
            ),
        )
        result = await ingest_reported_item(item)
        again = await ingest_reported_item(item)
    finally:
        runtime.configure(None)
    assert (result.stored, result.correlated, again.stored, again.duplicates) == (1, 1, 0, 0)
    [signal] = await stored(owner, "portal")
    assert (signal.ticket_id, signal.disposition) == ("SEC-RPT-0001", SignalDisposition.CORRELATED)
    assert signal.title == "Security report: suspected phishing"
