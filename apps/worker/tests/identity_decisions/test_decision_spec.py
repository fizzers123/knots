"""KNOTS Simple Identity Governance in the worker (SM-012): the specs of ``identity_sod``
and ``identity_jml``, their defaults, the catalog and the fail-closed fallback."""

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from knots.testing import Flow
from pydantic import JsonValue

from vibesoar_contracts.decisions import (
    AssessmentRecord,
    DecisionInput,
    FallbackReason,
    Verdict,
)
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_worker.flows import decisions
from vibesoar_worker.identity import decision_spec

ROOT = Path(__file__).resolve().parents[4]
FLOWS = ROOT / "flows"
AT = datetime(2026, 10, 31, 9, tzinfo=UTC)


def item(point: DecisionPoint, subject: str, context: dict[str, JsonValue]) -> DecisionInput:
    return DecisionInput(
        id=str(uuid.uuid4()), point=point, subject=subject, context=context, requested_at=AT
    )


def payload(flow: str, name: str) -> dict[str, JsonValue]:
    loaded = json.loads((FLOWS / flow / "scenarios" / "payloads" / name).read_text())
    assert isinstance(loaded, dict)
    return loaded


def kinds(record: AssessmentRecord) -> list[str]:
    return [f.kind for f in record.findings]


def test_both_points_are_registered_with_their_catalog() -> None:
    sod = decisions.spec_for(DecisionPoint.IDENTITY_SOD)
    jml = decisions.spec_for(DecisionPoint.IDENTITY_JML)
    assert sod.default is decision_spec.sod_default
    assert jml.default is decision_spec.jml_default
    assert "sod_conflict" in sod.finding_kinds
    assert {"grant_proposed", "removal_proposed"} <= jml.finding_kinds
    assert all(k.startswith("identity.sod.") for k in sod.message_keys)
    assert all(k.startswith("identity.jml.") for k in jml.message_keys)
    assert len(decisions.synthetic_items(DecisionPoint.IDENTITY_SOD)) == 2
    assert len(decisions.synthetic_items(DecisionPoint.IDENTITY_JML)) == 2


@pytest.mark.parametrize(
    "point", [DecisionPoint.IDENTITY_SOD, DecisionPoint.IDENTITY_JML], ids=lambda p: p.value
)
def test_both_points_fail_closed_and_never_use_the_default(point: DecisionPoint) -> None:
    subject = "ticket:ACC-REQ-900009"
    context = payload("simple-sod", "viewer-for-finance-staff.json")
    record = decisions.fallback_record(item(point, subject, context), FallbackReason.NO_FLOW)
    assert isinstance(record, AssessmentRecord)
    assert (record.verdict, record.risk_class) == (Verdict.UNKNOWN, RiskClass.HIGH)
    assert [f.message_key for f in record.findings] == ["decision.fallback.no_flow"]


def test_the_sod_default_is_todays_catalog_rule() -> None:
    held = item(
        DecisionPoint.IDENTITY_SOD,
        "ticket:ACC-REQ-900001",
        payload("simple-sod", "release-for-payments-initiator.json"),
    )
    record = decision_spec.sod_default(held)
    assert (record.verdict, record.risk_class) == (Verdict.REJECT, RiskClass.HIGH)
    assert kinds(record) == ["sod_conflict", "privileged_entitlement"]
    assert record.findings[0].fields == {
        "entitlementId": "payments-release",
        "conflictsWith": "payments-entry",
        "heldSince": "2026-09-01T07:00:00Z",
    }
    requested = decision_spec.sod_default(
        item(
            DecisionPoint.IDENTITY_SOD,
            "ticket:ACC-REQ-900002",
            payload("simple-sod", "release-requested-alongside-entry.json"),
        )
    )
    assert requested.verdict is Verdict.REVIEW
    assert requested.findings[0].message_key == "identity.sod.conflict_requested"
    clean = decision_spec.sod_default(
        item(
            DecisionPoint.IDENTITY_SOD,
            "ticket:ACC-REQ-900003",
            payload("simple-sod", "viewer-for-finance-staff.json"),
        )
    )
    assert (clean.verdict, clean.risk_class, clean.findings) == (
        Verdict.ACCEPTABLE,
        RiskClass.LOW,
        [],
    )
    privileged = decision_spec.sod_default(
        item(
            DecisionPoint.IDENTITY_SOD,
            "ticket:ACC-REQ-900004",
            {
                "entitlementId": "gg-zh-soc",
                "riskClass": "high",
                "holdings": [{"heldSince": None}],
                "catalogConflicts": [],
            },
        )
    )
    assert (privileged.verdict, kinds(privileged)) == (Verdict.REVIEW, ["privileged_entitlement"])
    broken = decision_spec.sod_default(
        item(DecisionPoint.IDENTITY_SOD, "ticket:ACC-REQ-900005", {"riskClass": "high"})
    )
    assert (broken.verdict, kinds(broken)) == (Verdict.UNKNOWN, ["input_missing"])


def test_the_jml_default_is_todays_plan() -> None:
    joiner = decision_spec.jml_default(
        item(
            DecisionPoint.IDENTITY_JML,
            "ticket:ACC-JNR-900001",
            payload("simple-jml", "joiner-finance-accountant.json"),
        )
    )
    assert joiner.verdict is Verdict.REVIEW
    assert [f.fields["entitlementId"] for f in joiner.findings] == [
        "gg-fs-zh01-finance-rw",
        "gg-zh-finance",
        "gg-zh-office-users",
        "sg-m365-finance-apps",
    ]
    mover = decision_spec.jml_default(
        item(
            DecisionPoint.IDENTITY_JML,
            "ticket:ACC-MVR-900001",
            payload("simple-jml", "mover-client-advisory-to-finance.json"),
        )
    )
    assert [(f.kind, f.fields["entitlementId"]) for f in mover.findings][-1] == (
        "removal_proposed",
        "gg-zh-client-advisory",
    )
    leaver = decision_spec.jml_default(
        item(
            DecisionPoint.IDENTITY_JML,
            "ticket:ACC-LVR-900001",
            payload("simple-jml", "leaver-it-operations.json"),
        )
    )
    assert set(kinds(leaver)) == {"removal_proposed"}
    assert len(leaver.findings) == 4
    nothing = decision_spec.jml_default(
        item(
            DecisionPoint.IDENTITY_JML, "ticket:ACC-LVR-900002", {"lifecycle": "leaver", "held": []}
        )
    )
    assert (nothing.risk_class, kinds(nothing)) == (RiskClass.LOW, ["nothing_to_change"])
    many = decision_spec.jml_default(
        item(
            DecisionPoint.IDENTITY_JML,
            "ticket:ACC-LVR-900003",
            {
                "lifecycle": "leaver",
                "held": [{"entitlementId": f"gg-team-{n:03d}"} for n in range(55)],
            },
        )
    )
    assert len(many.findings) == 50
    assert many.findings[-1].fields == {"count": 6}
    unreadable: list[dict[str, JsonValue]] = [
        {"lifecycle": "retiree", "held": []},
        {"lifecycle": "joiner", "held": []},
    ]
    for broken in unreadable:
        record = decision_spec.jml_default(
            item(DecisionPoint.IDENTITY_JML, "ticket:ACC-JNR-900009", broken)
        )
        assert (record.verdict, kinds(record)) == (Verdict.UNKNOWN, ["input_missing"])


@pytest.mark.parametrize(
    ("flow", "point", "subject", "name"),
    [
        (
            "simple-sod",
            DecisionPoint.IDENTITY_SOD,
            "ticket:ACC-REQ-1",
            "release-for-payments-initiator.json",
        ),
        (
            "simple-sod",
            DecisionPoint.IDENTITY_SOD,
            "ticket:ACC-REQ-2",
            "release-requested-alongside-entry.json",
        ),
        (
            "simple-sod",
            DecisionPoint.IDENTITY_SOD,
            "ticket:ACC-REQ-3",
            "viewer-for-finance-staff.json",
        ),
        ("simple-sod", DecisionPoint.IDENTITY_SOD, "ticket:ACC-REQ-4", "unreadable-request.json"),
        ("simple-jml", DecisionPoint.IDENTITY_JML, "ticket:ACC-LVR-1", "leaver-it-operations.json"),
        (
            "simple-jml",
            DecisionPoint.IDENTITY_JML,
            "ticket:ACC-MVR-1",
            "mover-client-advisory-to-finance.json",
        ),
    ],
)
def test_the_shipped_flow_stays_inside_the_catalog_and_agrees_with_the_default(
    flow: str, point: DecisionPoint, subject: str, name: str
) -> None:
    """What the shipped flow emits passes the point and the catalog; for SoD it gives the
    default's verdict and findings (the flow's matrix is the catalog's rule)."""
    context = payload(flow, name)
    decision = item(point, subject, context)
    notebook = Flow.load(FLOWS / flow / "flow.ipynb")
    emitted = notebook.run([decision.model_dump(mode="json", by_alias=True)]).decision_for(subject)
    assert emitted is not None
    record = AssessmentRecord.model_validate(emitted)
    assert decisions.catalog_problems(decisions.spec_for(point), record) == ()
    if point is DecisionPoint.IDENTITY_SOD:
        default = decision_spec.sod_default(decision)
        assert (record.verdict, record.risk_class, kinds(record)) == (
            default.verdict,
            default.risk_class,
            kinds(default),
        )
