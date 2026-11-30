"""KNOTS Simple Phishing Triage at the intake (SM-014): every live reported mail gets a
``phishing_triage`` request with a context of KNOTS data only, and a recorded verdict
gives one system note on the work item the report belongs to."""

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import JsonValue
from sqlalchemy import select, text

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connectors_mock import demo
from vibesoar_contracts.decisions import Decision, DecisionStatus
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import DecisionPoint, FlowStage
from vibesoar_contracts.signals import Signal
from vibesoar_db import models as db
from vibesoar_worker.signals import phishing_triage as triage

from .conftest import Clock, Sessions, make_intake, quiet_sources, stored

ZIP = "9e2b7c41d8a35f60b1e4c7a92d5f8036b9c1e7a4d2f5b8c0e3a6d9f1b4c7e2a5"
FAILED: dict[str, JsonValue] = {"spf": "fail", "dkim": "none", "dmarc": "fail"}


def report(login: str, at: datetime, **original: JsonValue) -> dict[str, JsonValue]:
    return {
        "messageId": "<7f3c2a91.4b6e@invoices-portal.example>",
        "reportedBy": f"{login}@privatbank.example",
        "reportedAt": at.isoformat(),
        "original": {
            "from": "billing@invoices-portal.example",
            "subject": "Offene Rechnung 2026-10 / Outstanding invoice",
            "urls": ["https://invoices-portal.example/pay?id=4711", "not a url", "https://"],
            "attachments": [{"name": "Rechnung_2026-10.zip", "sha256": ZIP}],
            "authResults": FAILED,
            **original,
        },
        "verdictHint": "phish",
    }


async def seed_graph(owner: Sessions) -> None:
    async with owner() as session, session.begin():
        await session.execute(text("DELETE FROM decisions"))
        session.add_all(
            [
                db.Entity(
                    id="domain:invoices-portal.example",
                    kind="domain",
                    display_name="invoices-portal.example",
                    attributes={"labels": ["phishing", "Bad Label!"], "confidence": 75},
                ),
                db.Entity(
                    id=f"file:{ZIP}",
                    kind="file",
                    display_name="Rechnung_2026-10.zip",
                    attributes={"verdict": "malicious"},
                ),
            ]
        )


async def contexts(owner: Sessions) -> dict[str, dict[str, object]]:
    async with owner() as session:
        rows = await session.scalars(
            select(db.Decision).where(db.Decision.point == DecisionPoint.PHISHING_TRIAGE)
        )
        found: dict[str, dict[str, object]] = {}
        for row in rows:
            context = (row.input or {}).get("context")
            if row.status is DecisionStatus.PENDING and isinstance(context, dict):
                found[row.subject] = context
        return found


async def test_each_live_report_requests_a_verdict_with_knots_data_only(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    """Incomplete authentication results are left out: the flow fails closed (unknown).
    The context never holds the subject line, a file name or a URL path."""
    await seed_graph(owner)
    suite = quiet_sources(clock)
    at = clock.advance(seconds=-120)
    suite.report_phishing.publish(
        "reported_mail", report("jmeier", at), at=at, event_id="rp-jmeier"
    )
    suite.report_phishing.publish(
        "reported_mail",
        report("msteiner", at + timedelta(seconds=40), authResults={"spf": "pass"}),
        at=at + timedelta(seconds=40),
        event_id="rp-msteiner",
    )
    clock.advance(seconds=120)
    intake = await make_intake(sessions, suite, clock, sources=["report-phishing"])

    [mail] = await intake.poll_once()

    assert mail.stored == 2
    by_reporter = {
        next(r for r in s.entity_refs if r.startswith("user:")): s
        for s in await stored(owner, "report-phishing")
    }
    found = await contexts(owner)
    jmeier = found[f"signal:{by_reporter['user:jmeier'].id}"]
    assert jmeier == {
        "mail": "mail:7f3c2a91.4b6e@invoices-portal.example",
        "reportedBy": "user:jmeier",
        "authResults": FAILED,
        "sender": "domain:invoices-portal.example",
        "senderReputation": {"labels": ["phishing"], "confidence": 75},
        "urls": [{"domain": "domain:invoices-portal.example", "labels": ["phishing"]}],
        "attachments": [{"file": f"file:{ZIP}", "sandboxVerdict": "malicious", "extension": "zip"}],
        "campaign": {"otherReports": 1, "otherReporters": 1},
    }
    msteiner = found[f"signal:{by_reporter['user:msteiner'].id}"]
    assert "authResults" not in msteiner
    assert "Rechnung" not in str(found)
    assert "4711" not in str(found)


async def test_history_and_canary_signals_get_no_triage(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    await seed_graph(owner)
    intake = await make_intake(sessions, quiet_sources(clock), clock, sources=["report-phishing"])
    history = ConnectorEvent(
        id="rp-history",
        kind="reported_mail",
        occurred_at=clock.at - timedelta(days=3),
        payload=json.loads(json.dumps(report("jmeier", clock.at - timedelta(days=3)))),
    )
    done = await intake.ingest(
        "report-phishing", [history], received_at=lambda e: e.occurred_at, correlate=False
    )
    assert done.stored == 1
    assert await contexts(owner) == {}
    assert not triage.wanted(
        Signal.model_validate(
            {
                "id": str(uuid.uuid4()),
                "sourceId": "report-phishing",
                "externalId": "rpt-canary",
                "kind": "reported_mail",
                "severity": "medium",
                "title": "Reported mail",
                "observedAt": clock.at.isoformat(),
                "receivedAt": clock.at.isoformat(),
                "disposition": "new",
                "testing": True,
            }
        )
    )


async def test_a_failing_context_never_blocks_the_signal(
    sessions: Sessions, owner: Sessions, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    await seed_graph(owner)

    async def broken(*_args: object) -> dict[str, object]:
        msg = "boom"
        raise RuntimeError(msg)

    monkeypatch.setattr(triage, "build_context", broken)
    suite = quiet_sources(clock)
    at = clock.advance(seconds=-60)
    suite.report_phishing.publish("reported_mail", report("jmeier", at), at=at, event_id="rp-x")
    clock.advance(seconds=60)
    intake = await make_intake(sessions, suite, clock, sources=["report-phishing"])

    [mail] = await intake.poll_once()

    assert mail.stored == 1
    assert await contexts(owner) == {}


def test_the_context_helpers() -> None:
    assert triage.authentication(None) is None
    assert triage.authentication({"SPF": " Pass ", "dkim": "pass", "dmarc": "pass"}) == {
        "spf": "pass",
        "dkim": "pass",
        "dmarc": "pass",
    }
    assert triage.authentication({"spf": "pass", "dkim": "pass", "dmarc": "maybe"}) is None
    assert triage.extension("Rechnung_2026-10.PDF.zip") == "zip"
    assert triage.extension(".zip") is None
    assert triage.extension("no-suffix") is None
    assert triage.extension("x.<script>") is None
    assert triage.url_domain("https://Login.Secure.example:8443/x") == "domain:login.secure.example"
    assert triage.url_domain("http://[::1") is None
    assert triage.url_domain("mailto:") is None


def test_the_note_names_the_flow_version_or_why_it_failed_closed() -> None:
    subject = "signal:" + str(uuid.uuid4())
    at = datetime(2026, 10, 28, 9, tzinfo=UTC)
    base = {
        "id": str(uuid.uuid4()),
        "point": DecisionPoint.PHISHING_TRIAGE,
        "capability": Capability.DETECTION,
        "stage": FlowStage.TRIAGE,
        "subject": subject,
        "requestedAt": at,
        "decidedAt": at,
    }
    decided = Decision.model_validate(
        {
            **base,
            "status": "decided",
            "decidedBy": {"flowId": "simple-phishing-triage", "version": 2, "commitSha": "a" * 40},
            "verdict": {"subject": subject, "verdict": "malicious"},
        }
    )
    assert triage.note_object(decided) == "malicious, flow simple-phishing-triage v2"
    fell_back = Decision.model_validate(
        {
            **base,
            "status": "fallback",
            "fallbackReason": "run_failed",
            "verdict": {"subject": subject, "verdict": "unknown"},
        }
    )
    assert triage.note_object(fell_back) == "unknown, fail closed, the flow run failed"
    pending = Decision.model_validate({**base, "status": "pending", "decidedAt": None})
    assert triage.note_object(pending) is None


async def test_a_recorded_verdict_gives_one_note_on_the_reports_work_item(
    sessions: Sessions, owner: Sessions, clock: Clock
) -> None:
    """A report not decided yet gets no note."""
    await seed_graph(owner)
    suite = quiet_sources(clock)
    at = clock.advance(seconds=-120)
    suite.defender_xdr.publish("alert", stealer_alert(at), at=at, event_id="x-n")
    later = at + timedelta(minutes=1)
    suite.report_phishing.publish(
        "reported_mail", report("jmeier", later), at=later, event_id="rp-n"
    )
    clock.advance(seconds=120)
    intake = await make_intake(sessions, suite, clock, sources=["defender-xdr", "report-phishing"])
    await intake.poll_once()
    [signal] = await stored(owner, "report-phishing")
    assert signal.ticket_id is not None
    assert await triage.write_notes(sessions, clock.at) == 0
    async with owner() as session, session.begin():
        row = await session.scalar(
            select(db.Decision).where(db.Decision.subject == f"signal:{signal.id}")
        )
        assert row is not None
        row.status = DecisionStatus.DECIDED
        row.decided_at = clock.at
        row.flow_id, row.flow_version, row.commit_sha = "simple-phishing-triage", 1, "b" * 40
        row.record = {"subject": f"signal:{signal.id}", "verdict": "malicious", "findings": []}
        row.input = None

    assert await triage.write_notes(sessions, clock.at) == 1
    assert await triage.write_notes(sessions, clock.at) == 0
    assert await triage.write_notes(sessions, clock.at + timedelta(hours=2)) == 0
    async with owner() as session:
        [event] = list(
            await session.scalars(
                select(db.OutboxEvent).where(db.OutboxEvent.event_type == triage.NOTE_EVENT)
            )
        )
    assert event.aggregate_type == "ticket"
    assert event.aggregate_id == signal.ticket_id
    assert event.actor_id is None
    assert event.payload["object"] == "malicious, flow simple-phishing-triage v1"
    assert event.payload["verb"] == "triaged the reported mail as"
    assert event.payload["via"] == "phishing-triage"
    assert event.payload["entityRef"] == "mail:7f3c2a91.4b6e@invoices-portal.example"


def stealer_alert(at: datetime) -> dict[str, JsonValue]:
    """A high Defender XDR alert on Jana Meier: it opens her incident."""
    return {
        "id": "da-note-1",
        "title": "Credential stealer activity detected",
        "severity": "high",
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
