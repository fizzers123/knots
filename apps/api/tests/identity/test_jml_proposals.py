"""SM-012: joiner, mover and leaver work items ask KNOTS Simple Identity Governance for a
proposal (``identity_jml``). The proposal is noted on the work item for the approver;
nothing is granted or removed by it, the plan and the approvals stay as they are."""

import uuid
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.identity.assessments import (
    ProposalRecord,
    jml_sentence,
    proposal_record_id,
    sod_sentence,
)
from vibesoar_api.identity.decisions import (
    Assessment,
    DecisionRequestError,
    latest,
    request,
)
from vibesoar_contracts.decisions import (
    AssessmentRecord,
    DecisionInput,
    DecisionRef,
    DecisionStatus,
    FallbackReason,
    Verdict,
)
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_db.models import ActionRun, Decision, Entity
from vibesoar_worker.identity.decision_spec import jml_default

from .conftest import JANA, JANA_GROUPS, NOW, Caller, Deferred, create_ticket, run_reconciler

POINT = DecisionPoint.IDENTITY_JML


async def pending(session: AsyncSession, ticket_id: str) -> Decision:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        row = await session.scalar(
            select(Decision).where(
                Decision.point == POINT, Decision.subject == f"ticket:{ticket_id}"
            )
        )
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    assert row is not None
    return row


async def decide(session: AsyncSession, row: Decision, *, fail: bool = False) -> None:
    """Stands in for the worker: the shipped flow's rule as ``simple-jml`` v2, or fail
    closed without a flow."""
    item = DecisionInput.model_validate(
        {
            "id": str(row.id),
            "point": POINT.value,
            "subject": row.subject,
            "context": (row.input or {})["context"],
            "requestedAt": row.requested_at.isoformat(),
        }
    )
    if fail:
        record = AssessmentRecord(
            subject=row.subject, verdict=Verdict.UNKNOWN, risk_class=RiskClass.HIGH
        )
        row.status, row.fallback_reason = DecisionStatus.FALLBACK, FallbackReason.RUN_FAILED
    else:
        record = jml_default(item)
        row.status = DecisionStatus.DECIDED
        row.flow_id, row.flow_version, row.commit_sha = "simple-jml", 2, "7" * 40
    row.record = record.model_dump(mode="json", by_alias=True)
    row.input, row.decided_at = None, max(NOW, row.requested_at)
    await session.flush()


async def notes(client: httpx.AsyncClient, caller: Caller, ticket_id: str) -> list[str]:
    caller.use("lhofer")
    response = await client.get(f"/tickets/{ticket_id}/activity")
    assert response.status_code == 200, response.text
    return [str(e["textMd"]) for e in response.json()["items"] if "proposal" in e["textMd"]]


async def test_a_joiner_proposal_is_noted_and_grants_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    """A pending proposal has nothing to note yet. Once noted, nothing was granted: the
    memberships wait for the approval, no run was queued."""
    ticket = await create_ticket(client, caller, "lhofer", "joiner")
    caller.use("lhofer")
    response = await client.post(
        "/identity/joiners",
        json={
            "ticketId": ticket,
            "userId": "lbrunner",
            "displayName": "Lea Brunner",
            "templateId": "finance-accountant",
        },
    )
    assert response.status_code == 201, response.text
    row = await pending(session, ticket)
    assert row.status is DecisionStatus.PENDING
    assert row.requested_by == "lhofer"
    assert row.input == {
        "context": {
            "lifecycle": "joiner",
            "held": [],
            "templateId": "finance-accountant",
            "templateGroupIds": [
                "gg-zh-office-users",
                "gg-zh-finance",
                "gg-fs-zh01-finance-rw",
                "sg-m365-finance-apps",
            ],
        }
    }
    report = await run_reconciler(session, deferred)
    assert "assessments_noted" not in report.counts

    await decide(session, row)
    report = await run_reconciler(session, deferred)
    assert report.counts["assessments_noted"] == 1
    assert "assessments_noted" not in (await run_reconciler(session, deferred)).counts
    await process_pending(session, limit=1000)
    [line] = await notes(client, caller, ticket)
    assert line == (
        "KNOTS assessed the joiner proposal of this work item: grant gg-fs-zh01-finance-rw, "
        "gg-zh-finance, gg-zh-office-users, sg-m365-finance-apps. Verdict review, risk low. "
        "Nothing is granted or removed until a person approves via KNOTS Simple Identity "
        "Governance, flow simple-jml v2"
    )
    runs = await session.scalars(select(ActionRun).where(ActionRun.ticket_id == ticket))
    assert list(runs) == []
    caller.use("aweber")
    states = {
        m["groupId"]: m["state"]
        for m in (await client.get("/identity/users/lbrunner")).json()["memberships"]
    }
    assert set(states.values()) == {"requested"}
    marker = await session.scalar(select(Entity).where(Entity.id == proposal_record_id(ticket)))
    assert marker is not None
    assert ProposalRecord.model_validate(marker.attributes).noted_decision_id == str(row.id)


async def test_a_leaver_proposal_lists_every_entitlement(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    ticket = await create_ticket(client, caller, "lhofer", "leaver")
    caller.use("lhofer")
    response = await client.post(
        "/identity/leavers",
        json={
            "ticketId": ticket,
            "userId": JANA,
            "effectiveAt": (NOW + timedelta(days=1)).isoformat(),
        },
    )
    assert response.status_code == 201, response.text
    row = await pending(session, ticket)
    assert row.input is not None
    assert row.input["context"] == {
        "lifecycle": "leaver",
        "held": [{"entitlementId": g, "kind": "directory_group"} for g in sorted(JANA_GROUPS)],
    }
    await decide(session, row)
    await run_reconciler(session, deferred)
    await process_pending(session, limit=1000)
    [line] = await notes(client, caller, ticket)
    assert line.startswith(
        "KNOTS assessed the leaver proposal of this work item: remove gg-fs-zh01-finance-rw, "
        "gg-zh-client-advisory, gg-zh-office-users. Verdict review, risk medium."
    )


async def test_a_mover_proposal_names_the_old_role(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    from .test_lifecycle import _give_template

    await _give_template(session, JANA, "client-advisor")
    ticket = await create_ticket(client, caller, "lhofer", "mover")
    caller.use("lhofer")
    response = await client.post(
        "/identity/movers",
        json={"ticketId": ticket, "userId": JANA, "templateId": "finance-accountant"},
    )
    assert response.status_code == 201, response.text
    row = await pending(session, ticket)
    assert row.input is not None
    context = row.input["context"]
    assert isinstance(context, dict)
    assert (context["lifecycle"], context["fromTemplateId"], context["toTemplateId"]) == (
        "mover",
        "client-advisor",
        "finance-accountant",
    )
    assert context["fromTemplateGroupIds"] == ["gg-zh-client-advisory", "gg-zh-office-users"]
    await decide(session, row)
    await run_reconciler(session, deferred)
    await process_pending(session, limit=1000)
    [line] = await notes(client, caller, ticket)
    assert "grant gg-zh-finance, sg-m365-finance-apps; remove gg-zh-client-advisory" in line


async def test_a_failed_run_is_noted_as_not_assessed(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    ticket = await create_ticket(client, caller, "lhofer", "leaver")
    caller.use("lhofer")
    await client.post(
        "/identity/leavers",
        json={
            "ticketId": ticket,
            "userId": JANA,
            "effectiveAt": (NOW + timedelta(days=1)).isoformat(),
        },
    )
    await decide(session, await pending(session, ticket), fail=True)
    await run_reconciler(session, deferred)
    await process_pending(session, limit=1000)
    [line] = await notes(client, caller, ticket)
    assert line == (
        "KNOTS could not assess the leaver proposal of this work item (the flow run failed). "
        "Fail closed: verdict unknown, risk high; decide without the flow's assessment via "
        "KNOTS Simple Identity Governance"
    )


async def test_requests_are_reused_while_pending_and_bounded(session: AsyncSession) -> None:
    first = await request(
        session,
        POINT,
        "ACC-LVR-90001",
        {"lifecycle": "leaver", "held": []},
        now=NOW,
        requested_by="lhofer",
    )
    again = await request(
        session,
        POINT,
        "ACC-LVR-90001",
        {"lifecycle": "leaver", "held": [{"entitlementId": "x"}]},
        now=NOW,
        requested_by="lhofer",
    )
    assert first == again
    found = await latest(session, POINT, ["ACC-LVR-90001", "ACC-LVR-90002"])
    assert list(found) == ["ACC-LVR-90001"]
    assert found["ACC-LVR-90001"].pending
    for context in ({"big": "x" * 70_000}, {"nan": float("nan")}):
        with pytest.raises(DecisionRequestError):
            await request(session, POINT, "ACC-LVR-90003", context, now=NOW, requested_by=None)
    with pytest.raises(DecisionRequestError, match="subject"):
        await request(session, POINT, "ACC LVR 1", {}, now=NOW, requested_by=None)


def test_the_sentences_cap_long_lists_and_never_judge_without_input() -> None:
    record = AssessmentRecord.model_validate(
        {
            "subject": "ticket:ACC-LVR-1",
            "verdict": "unknown",
            "riskClass": "high",
            "findings": [
                {
                    "kind": "removal_proposed",
                    "severity": "medium",
                    "messageKey": "identity.jml.removal_leaver",
                    "fields": {"entitlementId": f"gg-{n}"},
                }
                for n in range(9)
            ],
        }
    )
    assessment = Assessment(
        decision_id=uuid.uuid4(),
        ticket_id="ACC-LVR-1",
        point=POINT,
        status=DecisionStatus.DECIDED,
        record=record,
        decided_by=DecisionRef(flow_id="simple-jml", version=3, commit_sha="8" * 40),
        fallback_reason=None,
        decided_at=NOW,
    )
    assert "remove gg-0, gg-1, gg-2, gg-3, gg-4, gg-5 and 3 more; the flow could not judge it" in (
        jml_sentence(assessment, "leaver")
    )
    sod = Assessment(
        decision_id=uuid.uuid4(),
        ticket_id="ACC-REQ-1",
        point=DecisionPoint.IDENTITY_SOD,
        status=DecisionStatus.DECIDED,
        record=AssessmentRecord(
            subject="ticket:ACC-REQ-1", verdict=Verdict.UNKNOWN, risk_class=RiskClass.HIGH
        ),
        decided_by=DecisionRef(flow_id="simple-sod", version=1, commit_sha="9" * 40),
        fallback_reason=None,
        decided_at=NOW,
    )
    assert "this request: the flow could not judge it. Verdict unknown" in sod_sentence(sod)
