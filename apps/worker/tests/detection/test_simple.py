"""KNOTS Simple Detection (SM-013): the rules as a decision flow, the KNOTS default, the
wiring into the VS-020 poll and its volume limits."""

import json
import subprocess
import sys
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from knots.testing import Flow, decision_item
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

from vibesoar_connector_sdk import ConnectorEvent, ConnectorRegistry
from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.scenario import SEEDED_STARTS, run_scenario
from vibesoar_contracts.decisions import (
    MAX_CONTEXT_BYTES,
    DecisionInput,
    DecisionStatus,
    DetectionRecord,
    FallbackReason,
)
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.signals import SignalSeverity
from vibesoar_db import models as db
from vibesoar_db.models import Ticket
from vibesoar_worker.detection import (
    DetectionService,
    DetectionSettings,
    IngestAction,
    flow_rules,
    simple,
)
from vibesoar_worker.detection.sigma import packaged_rules
from vibesoar_worker.detection.simple import SimpleDetection
from vibesoar_worker.flows import decisions

from .support import FLOW, Sessions, decision_runner, flows_repository, promote

START = SEEDED_STARTS["sec-inc-48213"]
POINT = DecisionPoint.DETECTION_RULES
RULES_DIR = Path(simple.__file__).with_name("rules")


async def story_events() -> list[tuple[str, ConnectorEvent]]:
    """The events of SEC-INC-48213 the rules read, as the poll sees them."""
    suite = build_suite()
    await run_scenario("sec-inc-48213", suite=suite, start=START)
    found: list[tuple[str, ConnectorEvent]] = []
    for mock in (suite.defender_endpoint, suite.entra_id):
        found.extend((mock.connector_id, e) for e in await mock.fetch_events(START - timedelta(1)))
    return found


def item(subject: str, context: Mapping[str, object]) -> DecisionInput:
    return DecisionInput.model_validate(
        {
            "id": str(uuid.uuid4()),
            "point": POINT.value,
            "subject": subject,
            "context": context,
            "requestedAt": START.isoformat(),
        }
    )


def test_the_flow_runs_the_packaged_rules() -> None:
    """The flow's parameters cell, its rules/*.yaml and the KNOTS default are one rule set."""
    flow_rules.check(FLOW)
    packaged = [yaml.safe_load(p.read_text()) for p in sorted(RULES_DIR.glob("*.yaml"))]
    assert flow_rules.folder_rules(FLOW) == json.loads(json.dumps(packaged))
    assert [r.id for r in packaged_rules()] == [
        "vs-builtin-0001",
        "vs-builtin-0002",
        "vs-builtin-0003",
    ]


def test_writing_the_parameters_cell_from_changed_files(tmp_path: Path) -> None:
    folder = tmp_path / "simple-detection"
    (folder / "rules").mkdir(parents=True)
    (folder / "flow.ipynb").write_bytes((FLOW / "flow.ipynb").read_bytes())
    for path in (FLOW / "rules").glob("*.yaml"):
        (folder / "rules" / path.name).write_text(path.read_text())
    off = folder / "rules" / "vs-builtin-0003-risky-sign-in.yaml"
    off.write_text(off.read_text().replace("level: medium", "level: high"))
    assert flow_rules.main([str(folder), "--check"]) == 1
    assert flow_rules.main([str(folder)]) == 0
    assert flow_rules.main([str(folder), "--check"]) == 0
    rules = flow_rules.notebook_rules((folder / "flow.ipynb").read_bytes())
    assert isinstance(rules[2], dict)
    assert rules[2]["level"] == "high"
    (folder / "rules" / off.name).unlink()
    for path in (folder / "rules").glob("*.yaml"):
        path.unlink()
    assert flow_rules.main([str(folder)]) == 1


async def test_flow_and_default_agree_on_the_story() -> None:
    events = await story_events()
    batch = [
        decision_item(
            simple.subject_of(c, e.id), simple.context_of(c, e), point=POINT.value, number=n
        )
        for n, (c, e) in enumerate(events, start=1)
    ]
    from_flow = Flow.load(FLOW / "flow.ipynb").run(batch).detections
    from_default = [
        d.model_dump(mode="json", by_alias=True)
        for c, e in events
        for d in simple.default_detections(
            item(simple.subject_of(c, e.id), simple.context_of(c, e))
        )
        or ()
    ]
    assert [(d["subject"], d["ruleId"]) for d in from_default] == [
        ("signal:defender-endpoint:mde-evt-00001", "vs-builtin-0001"),
        ("signal:defender-endpoint:mde-evt-00003", "vs-builtin-0002"),
        ("signal:entra-id:entra-signin-00001", "vs-builtin-0003"),
    ]
    assert [DetectionRecord.model_validate(d) for d in from_flow] == [
        DetectionRecord.model_validate(d) for d in from_default
    ]


async def test_the_scenario_payloads_are_the_story() -> None:
    """The scenarios fire on the demo's real events (KNOTS' own context of them)."""
    contexts = {e.id: simple.context_of(c, e) for c, e in await story_events()}
    payloads = FLOW / "scenarios" / "payloads"
    for name, event_id in (
        ("motw-story", "mde-evt-00001"),
        ("credential-story", "mde-evt-00003"),
        ("sign-in-story", "entra-signin-00001"),
    ):
        assert json.loads((payloads / f"{name}.json").read_text()) == contexts[event_id], name


def test_a_fresh_process_discovers_the_spec() -> None:
    """Like the scenario child: nothing of detection imported, ``spec_for`` finds it."""
    code = (
        "from vibesoar_contracts.flows import DecisionPoint\n"
        "from vibesoar_worker.flows import decisions\n"
        "spec = decisions.spec_for(DecisionPoint.DETECTION_RULES)\n"
        "print(spec.default.__name__ if spec.default else None)\n"
    )
    done = subprocess.run(  # noqa: S603 - fixed argv, this interpreter
        [sys.executable, "-I", "-c", code], capture_output=True, check=True, timeout=120
    )
    assert done.stdout.decode().split()[-1] == "default_detections"


def test_the_detection_service_registers_its_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Even if the registry was replaced after the spec module was first imported."""
    monkeypatch.setattr(decisions, "_REGISTRY", {})
    monkeypatch.setattr(decisions, "_discovered", True)
    DetectionService(async_sessionmaker(), ConnectorRegistry())
    spec = decisions.spec_for(POINT)
    assert spec.default is simple.default_detections
    synthetic = decisions.synthetic_items(POINT)
    assert [i.subject for i in synthetic] == [
        "signal:defender-endpoint:synthetic-motw",
        "signal:entra-id:synthetic-sign-in",
    ]
    assert [len(simple.default_detections(i) or ()) for i in synthetic] == [1, 0]


def test_contexts_and_subjects() -> None:
    at = datetime(2026, 10, 28, 9, tzinfo=UTC)
    long_id = "x" * 250
    event = ConnectorEvent(
        id=long_id, kind="device_event", occurred_at=at, entity_ids=["device:WS-1", "odd:x"]
    )
    subject = simple.subject_of("defender-endpoint", long_id)
    assert subject.startswith("signal:defender-endpoint:sha256-")
    assert simple.subject_of("entra-id", "a b").startswith("signal:entra-id:sha256-")
    context = simple.context_of("defender-endpoint", event)
    assert context["entityRefs"] == ["device:ws-1"]
    assert simple.event_of(context) == (
        "defender-endpoint",
        event.model_copy(update={"entity_ids": ["device:ws-1"]}),
    )
    for broken in ({}, {**context, "occurredAt": "yesterday"}, {**context, "kind": ""}):
        assert simple.event_of(broken) is None
    assert simple.default_detections(item(subject, {"sourceId": "x"})) is None


def test_alerts_of_detections_keep_knots_rules() -> None:
    at = datetime(2026, 10, 28, 9, tzinfo=UTC)
    event = ConnectorEvent(
        id="evt-1", kind="risk_detection", occurred_at=at, entity_ids=["user:jmeier"]
    )
    detection = DetectionRecord(
        rule_id="vs-builtin-0003",
        subject="signal:entra-id:evt-1",
        severity=SignalSeverity.MEDIUM,
        title="High-risk sign-in attempt",
        entity_refs=["user:jmeier", "device:somewhere-else"],
        techniques=["T1078"],
    )
    alert = simple.alert_of(detection, "entra-id", event)
    assert alert is not None
    assert alert.key == "builtin:vs-builtin-0003:entra-id:evt-1", "the alert id of before"
    assert alert.entity_ids == ["user:jmeier"], "no entity outside the event"
    assert alert.capability is Capability.IDENTITY, "the packaged rule routes"
    assert alert.category == "detection"
    own = simple.alert_of(
        detection.model_copy(update={"rule_id": "customer-rule"}), "entra-id", event
    )
    assert own is not None
    assert own.capability is Capability.DETECTION
    assert simple.alert_of(detection.model_copy(update={"rule_id": "9.dotted"}), "x", event) is None


def builtin_service(
    sessions: Sessions, registry: ConnectorRegistry, deferred: list[DecisionPoint], **settings: int
) -> DetectionService:
    async def defer(point: DecisionPoint) -> bool:
        deferred.append(point)
        return True

    config = DetectionSettings.model_validate(settings)
    return DetectionService(
        sessions,
        registry,
        settings=config,
        simple=SimpleDetection(
            sessions,
            now=lambda: datetime.now(UTC),
            sources=simple.default_sources(),
            requests_per_poll=config.decision_requests_per_poll,
            defer=defer,
        ),
    )


async def builtin_world(owner: Sessions) -> ConnectorRegistry:
    async with owner() as session, session.begin():
        await session.execute(
            text(
                "INSERT INTO step_providers (capability, step, provider) "
                "VALUES ('detection', 'detect', 'builtin')"
            )
        )
    suite = build_suite()
    await run_scenario("sec-inc-48213", suite=suite)
    registry = ConnectorRegistry()
    await suite.register(registry)
    return registry


async def decision_rows(owner: Sessions) -> list[db.Decision]:
    async with owner() as session:
        return list(await session.scalars(select(db.Decision).order_by(db.Decision.subject)))


async def test_the_promoted_flow_decides_and_the_story_is_unchanged(
    sessions: Sessions, owner: Sessions, tmp_path: Path
) -> None:
    repository, commit = flows_repository(tmp_path, with_flow=True)
    assert commit is not None
    await promote(owner, repository, commit)
    deferred: list[DecisionPoint] = []
    detection = builtin_service(sessions, await builtin_world(owner), deferred)
    assert (await detection.poll_once()).outcomes == []
    assert deferred == [POINT]
    assert await decision_runner(sessions, tmp_path, repository).decide_pending(POINT) == 5
    rows = await decision_rows(owner)
    assert {(r.status, r.flow_id, r.flow_version) for r in rows} == {
        (DecisionStatus.DECIDED, "simple-detection", 1)
    }
    report = await detection.poll_once()
    assert [(o.alert_key.split(":")[1], o.action) for o in report.outcomes] == [
        ("vs-builtin-0001", IngestAction.CREATED),
        ("vs-builtin-0002", IngestAction.ATTACHED),
        ("vs-builtin-0003", IngestAction.ATTACHED),
    ]
    async with owner() as session:
        (ticket,) = list(await session.scalars(select(Ticket)))
        created = await session.scalar(
            select(db.OutboxEvent).where(db.OutboxEvent.event_type == "ticket.created")
        )
    assert ticket.assignment_group_id == "soc-l1"
    assert "Decided by: KNOTS Simple Detection, flow `simple-detection` v1" in ticket.description_md
    assert created is not None
    assert created.payload["decidedBy"] == {
        "flowId": "simple-detection",
        "version": 1,
        "commitSha": commit,
    }
    deferred.clear()
    await detection.poll_once()
    assert deferred == [], "decided events are never asked again"
    assert len(await decision_rows(owner)) == 5


async def test_a_poll_requests_at_most_its_budget(sessions: Sessions, owner: Sessions) -> None:
    deferred: list[DecisionPoint] = []
    detection = builtin_service(
        sessions, await builtin_world(owner), deferred, decision_requests_per_poll=2
    )
    await detection.poll_once()
    assert [r.subject for r in await decision_rows(owner)] == [
        "signal:defender-endpoint:mde-evt-00001",
        "signal:defender-endpoint:mde-evt-00002",
    ], "oldest first"
    await detection.poll_once()
    await detection.poll_once()
    assert len(await decision_rows(owner)) == 5
    assert all(r.status is DecisionStatus.PENDING for r in await decision_rows(owner))


async def test_an_oversized_event_is_decided_by_the_default_in_the_poll(
    sessions: Sessions, owner: Sessions
) -> None:
    at = datetime.now(UTC) - timedelta(minutes=5)
    big = ConnectorEvent(
        id="mde-evt-big",
        kind="device_event",
        occurred_at=at,
        entity_ids=["device:laptop-zh-0412"],
        payload={
            "actionType": "FileCreated",
            "fileName": "Rechnung.exe",
            "initiatingProcessFileName": "7zG.exe",
            "zoneIdentifierPropagated": False,
            "padding": "x" * MAX_CONTEXT_BYTES,
        },
    )
    deferred: list[DecisionPoint] = []
    detection = builtin_service(sessions, ConnectorRegistry(), deferred)
    alerts = await detection.simple.alerts([("defender-endpoint", big)])
    assert [a.rule_id for a in alerts] == ["vs-builtin-0001"]
    assert alerts[0].decision_id is None
    assert await decision_rows(owner) == []
    assert deferred == []


async def test_a_failed_decision_raises_no_alert(sessions: Sessions, owner: Sessions) -> None:
    deferred: list[DecisionPoint] = []
    detection = builtin_service(sessions, ConnectorRegistry(), deferred)
    at = datetime.now(UTC) - timedelta(minutes=5)
    event = ConnectorEvent(id="evt-x", kind="device_event", occurred_at=at)
    subject = simple.subject_of("defender-endpoint", event.id)
    async with owner() as session, session.begin():
        session.add(
            db.Decision(
                id=uuid.uuid4(),
                point=POINT,
                subject=subject,
                status=DecisionStatus.FAILED,
                requested_at=at,
                decided_at=at,
                fallback_reason=FallbackReason.NO_FLOW,
                attempts=1,
                testing=False,
            )
        )
    assert await detection.simple.alerts([("defender-endpoint", event)]) == []
    async with owner() as session:
        count = await session.scalar(select(func.count()).select_from(db.Decision))
    assert count == 1
    assert deferred == []


@pytest.mark.parametrize("value", ["defender-endpoint", "Defender/x", "a/b c"])
def test_rule_sources_are_validated(value: str) -> None:
    with pytest.raises(ValueError, match="rule source"):
        DetectionSettings(rule_sources=frozenset({value}))
