"""Per-ticket obligations: suggestion, human decision, clocks and recorded submissions."""

import os
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import httpx
from pydantic import TypeAdapter
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.compliance import (
    ComputedDeadline,
    ObligationMaskedField,
    ReportingObligation,
)
from vibesoar_contracts.enums import AssessmentStatus
from vibesoar_db.models import User
from vibesoar_policy import CID_MASK

from .conftest import (
    CID_INCIDENT,
    FW_REQ,
    INCIDENT,
    OLD_INCIDENT,
    Caller,
    outbox_count,
    outbox_since,
)

OBLIGATIONS: TypeAdapter[list[ReportingObligation]] = TypeAdapter(list[ReportingObligation])
FINMA = {
    "applies": True,
    "criteriaMet": ["successful-attack"],
    "rationale": "Credential stealer reached C2 203.0.113.47.",
}
SUBMISSION = {
    "ruleId": "initial",
    "submittedAt": "2026-10-28T06:30:00Z",
    "authorityReference": "FINMA-2026-10-0042",
}


def utc(year: int, month: int, day: int, hour: int = 0, minute: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=UTC)


async def obligations(
    client: httpx.AsyncClient, ticket: str = INCIDENT
) -> dict[str, ReportingObligation]:
    response = await client.get(f"/tickets/{ticket}/reporting")
    assert response.status_code == 200, response.text
    return {o.regime_id: o for o in OBLIGATIONS.validate_python(response.json())}


def deadlines(item: ReportingObligation) -> dict[str, ComputedDeadline]:
    return {d.rule_id: d for d in item.deadlines}


async def decide(
    client: httpx.AsyncClient,
    body: Mapping[str, object],
    regime: str = "finma",
    ticket: str = INCIDENT,
) -> httpx.Response:
    return await client.put(f"/tickets/{ticket}/reporting/{regime}/assessment", json=body)


async def submit(
    client: httpx.AsyncClient,
    body: Mapping[str, object],
    regime: str = "finma",
    ticket: str = INCIDENT,
) -> httpx.Response:
    return await client.post(f"/tickets/{ticket}/reporting/{regime}/submissions", json=body)


async def test_pending_obligations_with_suggestions(client: httpx.AsyncClient) -> None:
    items = await obligations(client)
    assert sorted(items) == ["ch-isg", "dora", "finma"]
    finma = items["finma"]
    assert finma.assessment.status is AssessmentStatus.PENDING
    assert finma.assessment.decided_by is None
    suggestion = finma.assessment.suggestion
    assert suggestion is not None
    assert suggestion.applies
    assert "successful-attack" in suggestion.criteria_met
    refs = {link.ref for link in suggestion.evidence}
    assert {"ip:203.0.113.47", "vulnerability:cve-2025-0411"} <= refs
    assert deadlines(finma)["initial"] == ComputedDeadline(
        rule_id="initial", due_at=utc(2026, 10, 28, 7, 42), met_at=None
    )
    assert deadlines(finma)["full"].due_at == utc(2026, 10, 30, 7, 42)
    dora = items["dora"]
    assert dora.assessment.suggestion is not None
    assert not dora.assessment.suggestion.applies
    assert deadlines(dora)["initial"].due_at == utc(2026, 10, 28, 7, 42)
    assert deadlines(dora)["intermediate"].due_at is None
    assert deadlines(items["ch-isg"])["completion"].due_at is None


async def test_evidence_never_points_to_cid_entities(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Even a caller cleared for CID gets no CID entity in the evidence."""
    caller.use("skaufmann")
    items = await obligations(client)
    for item in items.values():
        assert item.assessment.suggestion is not None
        for link in item.assessment.suggestion.evidence:
            assert "mandates" not in link.ref
            assert "Muster" not in link.label


async def test_ticket_types_without_regimes(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("lmeier")
    assert await obligations(client, FW_REQ) == {}


async def test_hidden_and_unknown_tickets_answer_404(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """lmeier is not in the SOC group and cleared below cid; tadmin reads no business
    data."""
    caller.use("lmeier")
    assert (await client.get(f"/tickets/{INCIDENT}/reporting")).status_code == 404
    caller.use("tadmin")
    assert (await client.get(f"/tickets/{INCIDENT}/reporting")).status_code == 404
    caller.use("lmeier")
    assert (await client.get(f"/tickets/{CID_INCIDENT}/reporting")).status_code == 404
    assert (await client.get("/tickets/SEC-INC-99999/reporting")).status_code == 404


async def test_anonymous(anonymous: httpx.AsyncClient) -> None:
    assert (await anonymous.get(f"/tickets/{INCIDENT}/reporting")).status_code == 401
    assert (await decide(anonymous, FINMA)).status_code == 401
    assert (await submit(anonymous, SUBMISSION)).status_code == 401


async def test_decide_applies(client: httpx.AsyncClient, session: AsyncSession) -> None:
    before = await outbox_count(session)
    response = await decide(client, FINMA)
    assert response.status_code == 200, response.text
    item = ReportingObligation.model_validate(response.json())
    assert item.assessment.status is AssessmentStatus.APPLIES
    assert item.assessment.criteria_met == ["successful-attack"]
    assert item.assessment.decided_by == "rkeller"
    assert item.assessment.decided_at == utc(2026, 10, 30, 9)
    assert item.assessment.rationale == FINMA["rationale"]
    assert item.assessment.suggestion is not None
    (event,) = await outbox_since(session, before)
    assert event.event_type == "reporting.assessed"
    assert event.aggregate_id == INCIDENT
    assert event.payload["status"] == "applies"
    assert "rationale" not in event.payload

    stored = await obligations(client)
    assert stored["finma"].assessment.status is AssessmentStatus.APPLIES


async def test_same_decision_twice_emits_nothing(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    assert (await decide(client, FINMA)).status_code == 200
    before = await outbox_count(session)
    assert (await decide(client, FINMA)).status_code == 200
    assert await outbox_since(session, before) == []


async def test_dora_classification_starts_the_4h_clock(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.now = utc(2026, 10, 27, 9)
    body = {"applies": True, "criteriaMet": ["critical-services"], "rationale": "Major."}
    response = await decide(client, body, regime="dora")
    assert response.status_code == 200, response.text
    item = ReportingObligation.model_validate(response.json())
    assert deadlines(item)["initial"].due_at == utc(2026, 10, 27, 13)

    caller.now = utc(2026, 10, 27, 10)
    again = await decide(client, {**body, "rationale": "Major, confirmed."}, regime="dora")
    item = ReportingObligation.model_validate(again.json())
    assert deadlines(item)["initial"].due_at == utc(2026, 10, 27, 13), "first classification"


async def test_not_applicable_and_back_keeps_the_first_classification(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """AN-090: deciding "not applicable" and then "applies" again never restarts a clock
    that runs from the classification, so DORA's 4-hour initial report cannot be moved
    later (and so out of the reasons for a delay) by toggling the decision."""
    caller.now = utc(2026, 10, 27, 9)
    body = {"applies": True, "criteriaMet": ["critical-services"], "rationale": "Major."}
    assert (await decide(client, body, regime="dora")).status_code == 200
    caller.now = utc(2026, 10, 27, 15)
    off = await decide(client, {"applies": False, "rationale": "Not major."}, regime="dora")
    assert off.status_code == 200, off.text
    caller.now = utc(2026, 10, 27, 15, 1)
    again = await decide(client, {**body, "rationale": "Major after all."}, regime="dora")
    item = ReportingObligation.model_validate(again.json())
    assert deadlines(item)["initial"].due_at == utc(2026, 10, 27, 13), "first classification"
    caller.now = utc(2026, 10, 27, 16)
    late = await submit(
        client,
        {**SUBMISSION, "submittedAt": "2026-10-27T16:00:00Z", "authorityReference": "DORA-1"},
        regime="dora",
    )
    assert late.status_code == 422, late.text
    assert late.json()["details"]["reason"] == "delay_reason_required"


async def test_not_applicable_stops_the_clocks(client: httpx.AsyncClient) -> None:
    body = {"applies": False, "rationale": "Swiss entity only; DORA not in scope."}
    response = await decide(client, body, regime="dora")
    item = ReportingObligation.model_validate(response.json())
    assert item.assessment.status is AssessmentStatus.NOT_APPLICABLE
    assert item.deadlines == []


async def test_decision_validation(client: httpx.AsyncClient) -> None:
    unknown = await decide(client, {**FINMA, "criteriaMet": ["major"]})
    assert unknown.status_code == 422
    assert unknown.json()["details"]["field"] == "criteriaMet"
    without = await decide(client, {**FINMA, "criteriaMet": []})
    assert without.status_code == 422
    empty = await decide(client, {**FINMA, "rationale": ""})
    assert empty.status_code == 422
    extra = await decide(client, {**FINMA, "status": "applies"})
    assert extra.status_code == 422


async def test_unknown_regime_and_wrong_ticket_type(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    assert (await decide(client, FINMA, regime="sec")).status_code == 404
    caller.use("lmeier")
    assert (await decide(client, FINMA, ticket=FW_REQ)).status_code == 404


async def test_only_ticket_workers_decide(client: httpx.AsyncClient, caller: Caller) -> None:
    """The auditor reads, never writes."""
    caller.use("aweber")
    assert (await client.get(f"/tickets/{INCIDENT}/reporting")).status_code == 200
    response = await decide(client, FINMA)
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "no_rule"
    assert (await submit(client, SUBMISSION)).status_code == 403
    draft = await client.post(
        f"/tickets/{INCIDENT}/reporting/finma/drafts", json={"ruleId": "initial"}
    )
    assert draft.status_code == 403
    caller.use("lmeier")
    assert (await decide(client, FINMA)).status_code == 404


async def test_cid_rationale_needs_need_to_know(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("skaufmann")
    body = {"applies": True, "criteriaMet": ["critical-assets"], "rationale": "Client Muster hit."}
    assert (await decide(client, body, ticket=CID_INCIDENT)).status_code == 200
    shown = (await obligations(client, CID_INCIDENT))["finma"]
    assert shown.assessment.rationale == body["rationale"]
    assert shown.masked_fields == []

    cleared_for_cid_without_need_to_know = "aweber"
    caller.use(cleared_for_cid_without_need_to_know)
    before = await outbox_count(session)
    masked = await obligations(client, CID_INCIDENT)
    assert masked["finma"].assessment.rationale == CID_MASK
    assert masked["finma"].masked_fields == [ObligationMaskedField.ASSESSMENT_RATIONALE]
    reads = await outbox_since(session, before)
    assert [(e.event_type, e.aggregate_id) for e in reads] == [("ticket.read", CID_INCIDENT)]


async def test_submission_needs_a_positive_decision(client: httpx.AsyncClient) -> None:
    response = await submit(client, SUBMISSION)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "assessment_not_applies"
    await decide(client, {"applies": False, "rationale": "Not material."})
    assert (await submit(client, SUBMISSION)).status_code == 409


async def test_record_submission(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await decide(client, FINMA)
    caller.use("newcomer")
    before = await outbox_count(session)
    response = await submit(client, SUBMISSION)
    assert response.status_code == 201, response.text
    item = ReportingObligation.model_validate(response.json())
    (submission,) = item.submissions
    assert submission.authority_reference == "FINMA-2026-10-0042"
    assert submission.submitted_by == "newcomer"
    assert deadlines(item)["initial"].met_at == utc(2026, 10, 28, 6, 30)
    assert deadlines(item)["full"].met_at is None
    (event,) = await outbox_since(session, before)
    assert event.event_type == "reporting.submitted"
    assert event.payload["authorityReference"] == "FINMA-2026-10-0042"
    assert await session.scalar(select(User.id).where(User.id == "newcomer")) == "newcomer"


async def test_recorded_submission_survives_a_reload(client: httpx.AsyncClient) -> None:
    """GP-005: the obligation a reload fetches carries the submission, its time and actor."""
    await decide(client, FINMA)
    created = await submit(client, {**SUBMISSION, "authorityReference": "FINMA-DEMO-0001"})
    assert created.status_code == 201, created.text
    returned = ReportingObligation.model_validate(created.json())
    reloaded = (await obligations(client))["finma"]
    assert reloaded.submissions == returned.submissions
    (submission,) = reloaded.submissions
    assert (submission.rule_id, submission.authority_reference) == ("initial", "FINMA-DEMO-0001")
    assert submission.submitted_at == utc(2026, 10, 28, 6, 30)
    assert submission.submitted_by == "rkeller"
    assert deadlines(reloaded)["initial"].met_at == utc(2026, 10, 28, 6, 30)


async def test_submission_validation(client: httpx.AsyncClient) -> None:
    await decide(client, FINMA)
    unknown_rule = await submit(client, {**SUBMISSION, "ruleId": "final"})
    assert unknown_rule.status_code == 422
    assert unknown_rule.json()["details"]["field"] == "ruleId"
    future = await submit(client, {**SUBMISSION, "submittedAt": "2026-10-30T10:00:00Z"})
    assert future.status_code == 422
    assert future.json()["details"]["field"] == "submittedAt"
    naive = await submit(client, {**SUBMISSION, "submittedAt": "2026-10-28T06:30:00"})
    assert naive.status_code == 422
    missing = await submit(client, {"ruleId": "initial", "submittedAt": "2026-10-28T06:30:00Z"})
    assert missing.status_code == 422
    assert (await submit(client, SUBMISSION)).status_code == 201
    duplicate = await submit(client, {**SUBMISSION, "authorityReference": "finma-2026-10-0042"})
    assert duplicate.status_code == 409
    assert duplicate.json()["details"]["reason"] == "duplicate_submission"


async def test_submissions_block_a_negative_decision(client: httpx.AsyncClient) -> None:
    await decide(client, FINMA)
    await submit(client, SUBMISSION)
    response = await decide(client, {"applies": False, "rationale": "Changed my mind."})
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "submissions_recorded"


async def test_dora_chain_of_reports(client: httpx.AsyncClient) -> None:
    """Wednesday 06:30 UTC + 72 h is a Saturday, so the intermediate is due Monday 12:00
    Berlin; Thursday 29 Oct + 1 month is Sunday 29 Nov, so the final is due Monday 12:00
    Berlin."""
    body = {"applies": True, "criteriaMet": ["critical-services"], "rationale": "Major."}
    await decide(client, body, regime="dora")
    intermediate = {**SUBMISSION, "ruleId": "intermediate", "authorityReference": "EU-1"}
    early = await submit(client, intermediate, regime="dora")
    assert early.status_code == 409
    assert early.json()["details"]["reason"] == "previous_submission_missing"

    initial = {**SUBMISSION, "submittedAt": "2026-10-28T06:30:00Z", "authorityReference": "EU-0"}
    response = await submit(client, initial, regime="dora")
    item = ReportingObligation.model_validate(response.json())
    assert deadlines(item)["intermediate"].due_at == utc(2026, 11, 2, 11)
    assert deadlines(item)["final"].due_at is None

    response = await submit(
        client, {**intermediate, "submittedAt": "2026-10-29T08:00:00Z"}, regime="dora"
    )
    item = ReportingObligation.model_validate(response.json())
    assert deadlines(item)["final"].due_at == utc(2026, 11, 30, 11)


async def test_isg_completion_after_the_report(client: httpx.AsyncClient) -> None:
    body = {"applies": True, "criteriaMet": ["manipulation-or-leak"], "rationale": "Stolen."}
    await decide(client, body, regime="ch-isg")
    response = await submit(client, {**SUBMISSION, "authorityReference": "BACS-1"}, regime="ch-isg")
    item = ReportingObligation.model_validate(response.json())
    assert deadlines(item)["completion"].due_at == utc(2026, 11, 11, 6, 30)


async def test_deadline_overview(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("skaufmann")
    response = await client.get("/reporting/deadlines")
    assert response.status_code == 200
    rows = [(i["ticketId"], i["regimeId"], i["ruleId"], i["dueAt"]) for i in response.json()]
    assert rows == [
        (INCIDENT, "ch-isg", "initial", "2026-10-28T07:42:00Z"),
        (INCIDENT, "dora", "initial", "2026-10-28T07:42:00Z"),
        (INCIDENT, "finma", "initial", "2026-10-28T07:42:00Z"),
        (INCIDENT, "finma", "full", "2026-10-30T07:42:00Z"),
        (CID_INCIDENT, "ch-isg", "initial", "2026-10-30T13:00:00Z"),
        (CID_INCIDENT, "dora", "initial", "2026-10-30T13:00:00Z"),
        (CID_INCIDENT, "finma", "initial", "2026-10-30T13:00:00Z"),
        (CID_INCIDENT, "finma", "full", "2026-11-01T13:00:00Z"),
    ]
    assert all(r[0] != OLD_INCIDENT for r in rows), "resolved and undecided"

    await decide(client, {"applies": False, "rationale": "Not in scope."}, regime="dora")
    await decide(client, FINMA)
    await submit(client, SUBMISSION)
    remaining = [
        (i["ticketId"], i["regimeId"], i["ruleId"])
        for i in (await client.get("/reporting/deadlines")).json()
    ]
    assert (INCIDENT, "dora", "initial") not in remaining
    assert (INCIDENT, "finma", "initial") not in remaining, "met"
    assert (INCIDENT, "finma", "full") in remaining


async def test_overview_respects_visibility(client: httpx.AsyncClient, caller: Caller) -> None:
    """The soc-l2 CID incident is read masked by rkeller's group (bug 5); its clocks show."""
    caller.use("rkeller")
    tickets = {i["ticketId"] for i in (await client.get("/reporting/deadlines")).json()}
    assert tickets == {INCIDENT, CID_INCIDENT}
    caller.use("lmeier")
    assert (await client.get("/reporting/deadlines")).json() == []


async def test_changing_a_deadline_in_the_data_changes_the_clock(
    client: httpx.AsyncClient, data_dir: Path
) -> None:
    """Acceptance: edit the regime file, the next request shows the new clock."""
    assert deadlines((await obligations(client))["finma"])["initial"].due_at == utc(
        2026, 10, 28, 7, 42
    )
    path = data_dir / "regimes" / "finma.yaml"
    text = path.read_text(encoding="utf-8")
    old = "{ anchor: discovered, amount: 24, unit: hours }"
    assert old in text
    path.write_text(
        text.replace(old, "{ anchor: discovered, amount: 12, unit: hours }"), encoding="utf-8"
    )
    stat = path.stat()
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
    assert deadlines((await obligations(client))["finma"])["initial"].due_at == utc(
        2026, 10, 27, 19, 42
    )
