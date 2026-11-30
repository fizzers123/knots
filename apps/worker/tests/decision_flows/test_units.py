"""SM-001 without a database: records, shadow diffs, the fallback, canary definitions."""

import uuid
from datetime import UTC, datetime

import pytest
from knots.protocol import RecordKind
from pydantic import JsonValue, ValidationError

from vibesoar_contracts.decisions import (
    AssessmentRecord,
    DecisionInput,
    DetectionRecord,
    FallbackReason,
    ScoreRecord,
    Verdict,
)
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.signals import SignalSeverity
from vibesoar_worker.canary.definitions import CanaryDefinition, default_catalog
from vibesoar_worker.flows import decisions
from vibesoar_worker.flows.records import JsonObject, RunSink
from vibesoar_worker.flows.shadow import compare, snapshot

AT = datetime(2026, 10, 31, 9, tzinfo=UTC)


def item(subject: str, number: int = 1, point: str = "sample_score") -> JsonObject:
    return {
        "id": f"00000000-0000-4000-8000-{number:012d}",
        "kind": "decision",
        "point": point,
        "subject": subject,
        "context": {},
        "requestedAt": AT.isoformat(),
    }


def score(subject: str, points: float, verdict: str = "low_risk") -> JsonObject:
    factor: JsonObject = {
        "name": "failed_sign_ins",
        "weight": 100.0,
        "value": points,
        "points": points,
    }
    return {"subject": subject, "score": round(points), "factors": [factor], "verdict": verdict}


def test_the_sink_keeps_one_record_per_subject_and_names_failing_fields() -> None:
    sink = RunSink.for_batch([item("user:a", 1), item("user:b", 2)])
    assert sink.accept(RecordKind.SCORE, score("user:a", 10), None)
    second_for_the_same_subject = score("user:a", 20)
    assert not sink.accept(RecordKind.SCORE, second_for_the_same_subject, None)
    assert not sink.accept(RecordKind.SCORE, score("user:elsewhere", 10), None)
    broken: JsonObject = {**score("user:b", 10), "score": "10"}
    assert not sink.accept(RecordKind.SCORE, broken, None)
    assert set(sink.decisions) == {"00000000-0000-4000-8000-000000000001"}
    assert sink.rejected_items["00000000-0000-4000-8000-000000000002"] == ("score",)
    assert sink.reasons == {"repeated_item": 1, "unknown_item": 1, "record_schema": 1}


def test_detections_fire_once_per_rule_and_item() -> None:
    """The title is kept as plain text, without markup or control characters."""
    sink = RunSink.for_batch([item("signal:s-1", point="detection_rules")])
    detection: JsonObject = {
        "ruleId": "c2-beacon",
        "subject": "signal:s-1",
        "severity": "high",
        "title": "Beacon <b>to</b>\x07 C2",
    }
    assert sink.accept(RecordKind.DETECTION, detection, None)
    assert not sink.accept(RecordKind.DETECTION, detection, None)
    [fired] = sink.detections["00000000-0000-4000-8000-000000000001"]
    assert fired.title == "Beacon b to /b C2"


def test_a_shadow_diff_names_verdict_and_bucket_never_the_score() -> None:
    """Scores 12 and 14 share a bucket, so they count as the same."""
    batch = [item("user:a", 1), item("user:b", 2), item("user:c", 3)]
    ids = [str(i["id"]) for i in batch]
    prod, candidate = RunSink.for_batch(batch), RunSink.for_batch(batch)
    for sink, (a, b) in ((prod, (12.0, 52.0)), (candidate, (14.0, 52.0))):
        sink.accept(RecordKind.SCORE, score("user:a", a), None)
        sink.accept(
            RecordKind.SCORE, score("user:b", b, "low_risk" if sink is prod else "review"), None
        )
    candidate.skip(ids[2], None, [])
    diff = compare(snapshot(prod, ids), snapshot(candidate, ids))
    assert (diff.same, diff.changed) == (1, 2)
    assert dict(diff.fields) == {"verdict": 1, "status": 1}


@pytest.fixture
def isolated_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    """A copy of the registry (after discovery) for a test that registers its own specs,
    so the real capability specs are back afterwards."""
    monkeypatch.setattr(decisions, "_REGISTRY", decisions.registered())


@pytest.mark.usefixtures("isolated_registry")
def test_a_broken_default_fails_closed() -> None:
    def broken(_item: DecisionInput) -> ScoreRecord:
        raise RuntimeError

    def wrong_subject(_item: DecisionInput) -> AssessmentRecord:
        return AssessmentRecord(
            subject="ticket:FW-CHG-1", verdict=Verdict.ACCEPTABLE, risk_class=RiskClass.LOW
        )

    point = DecisionPoint.VULNERABILITY_PRIORITY
    request = DecisionInput(
        id=str(uuid.uuid4()), point=point, subject="ticket:SEC-VUL-48236", requested_at=AT
    )
    for default in (broken, wrong_subject):
        decisions.register(decisions.DecisionSpec(point, default=default))
        found = decisions.fallback_record(request, FallbackReason.NO_FLOW)
        assert isinstance(found, AssessmentRecord)
        assert (found.verdict, found.risk_class) == (Verdict.UNKNOWN, RiskClass.HIGH)


@pytest.mark.usefixtures("isolated_registry")
def test_a_detection_default_may_return_several_detections() -> None:
    point = DecisionPoint.DETECTION_RULES
    request = DecisionInput(
        id=str(uuid.uuid4()), point=point, subject="signal:s-1", requested_at=AT
    )

    def rules(found: DecisionInput) -> list[DetectionRecord]:
        return [
            DetectionRecord(rule_id=r, subject=found.subject, severity=SignalSeverity.HIGH, title=r)
            for r in ("a", "b")
        ]

    decisions.register(decisions.DecisionSpec(point, default=rules))
    resolved = decisions.fall_back(request, FallbackReason.NO_FLOW)
    assert [d.rule_id for d in resolved.detections] == ["a", "b"]


def test_the_sample_canary_is_a_decision_canary_in_the_namespace() -> None:
    definition = default_catalog().for_flow("simple-sample-score")
    assert definition is not None
    run = uuid.uuid4()
    assert definition.canary_entity_ids(run) == [f"user:canary-sample-{run.hex[:12]}"]
    assert definition.signal_ids(run) == []
    assert definition.render(run, AT) == []


@pytest.mark.parametrize(
    "change",
    [
        {"subject": "user:jmeier"},
        {"context": {"note": "mail from someone@elsewhere.example"}},
    ],
    ids=["real-subject", "real-domain"],
)
def test_a_decision_canary_stays_in_the_namespace(change: dict[str, JsonValue]) -> None:
    raw: dict[str, JsonValue] = {
        "id": "flow-x",
        "name": "x",
        "flowId": "x",
        "decision": {"point": "sample_score", "subject": "user:canary-x-{run}", **change},
    }
    with pytest.raises(ValidationError):
        CanaryDefinition.model_validate(raw)
