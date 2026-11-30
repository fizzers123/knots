"""``getUserRisk`` and ``openUserRiskCase`` against a throwaway database: masking per role
and topic, the sensitive-read audit record, the links under the read policy, the case."""

import json

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.ueba_risk.routes import CASES_PER_MINUTE
from vibesoar_contracts.enums import Capability, TicketType
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.ueba import UserRisk
from vibesoar_db.models import AssignmentGroup, Entity, OutboxEvent, Ticket

from .conftest import (
    ACTIVITY_INCIDENT,
    CID_INCIDENT,
    DECIDED_DAYS,
    DEVICE,
    OTHER_INCIDENT,
    SIGNAL_INCIDENT,
    USER,
    Caller,
)

RISK = f"{API_PREFIX}/ueba/users/u10227/risk"
CASES = f"{API_PREFIX}/ueba/users/u10227/cases"
HR_TEXTS = ("notice period", "noticePeriod", "roleChange", 'scoreWithRestricted": 78')
REASON = "Departing relationship manager: bulk export after the resignation."


async def _events(session: AsyncSession, event_type: str) -> list[OutboxEvent]:
    """Outbox events, read as the owner (the request ran as ``app_rw``)."""
    await session.execute(text("RESET ROLE"))
    rows = await session.scalars(select(OutboxEvent).where(OutboxEvent.event_type == event_type))
    found = list(rows)
    await session.execute(text("SET LOCAL ROLE app_rw"))
    return found


async def _risk(client: httpx.AsyncClient) -> UserRisk:
    response = await client.get(RISK)
    assert response.status_code == 200, response.text
    return UserRisk.model_validate(response.json())


def _hr(risk: UserRisk) -> dict[str, JsonValue]:
    (score,) = risk.scores
    (factor,) = [f for f in score.factors if f.id == "hr_signals"]
    return factor.model_dump(mode="json", by_alias=True)


@pytest.mark.parametrize("who", ["rkeller", "avogel"])
async def test_without_the_topic_the_hr_factor_is_masked_and_nothing_is_audited(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, who: str
) -> None:
    caller.use(who)
    response = await client.get(RISK)

    assert response.status_code == 200
    for value in HR_TEXTS:
        assert value not in response.text
    risk = UserRisk.model_validate(response.json())
    (score,) = risk.scores
    assert (score.score, score.band.value, score.provider) == (62, "high", "builtin")
    assert _hr(risk)["status"] == "restricted"
    assert _hr(risk)["points"] is None
    assert score.restricted is not None
    assert score.restricted.masked is True
    assert [p.score_with_restricted for p in score.history] == [None] * len(DECIDED_DAYS)
    assert await _events(session, "entity.read") == []


@pytest.mark.parametrize("who", ["pfrei", "hr_l1"])
async def test_a_holder_of_the_topic_reads_hr_with_one_sensitive_read_record(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, who: str
) -> None:
    caller.use(who)
    risk = await _risk(client)

    (score,) = risk.scores
    assert _hr(risk)["status"] == "observed"
    assert _hr(risk)["points"] == 16
    assert score.score == 62
    assert score.restricted is not None
    assert (score.restricted.masked, score.restricted.score_with_restricted) == (False, 78)
    assert [p.score_with_restricted for p in score.history] == [78] * len(DECIDED_DAYS)
    (event,) = await _events(session, "entity.read")
    assert (event.actor_id, event.aggregate_id) == (who, USER)
    assert event.payload["attribute"] == "uebaHr"
    assert event.payload["needToKnow"] == "hr"
    assert "notice" not in json.dumps(event.payload).lower()


@pytest.mark.parametrize("who", ["aweber", "tadmin", "jmeier"])
async def test_auditor_admin_and_employee_never_read_hr(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, who: str
) -> None:
    """The auditor reads the public page with HR masked, grant or not; a platform admin
    and an employee get 404, like the entity graph (KN-033 KT-F2)."""
    caller.use(who)
    response = await client.get(RISK)

    if who == "aweber":
        assert response.status_code == 200
        assert _hr(UserRisk.model_validate(response.json()))["status"] == "restricted"
    else:
        assert response.status_code == 404
        assert "u10227" not in response.text.replace("User not found", "")
    for value in HR_TEXTS:
        assert value not in response.text
    assert await _events(session, "entity.read") == []


async def test_an_unknown_user_or_another_kind_answers_404(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    assert (await client.get(f"{API_PREFIX}/ueba/users/nobody/risk")).status_code == 404
    assert (await client.get(f"{API_PREFIX}/ueba/users/laptop-zh-0322/risk")).status_code == 404
    assert (await client.get(f"{API_PREFIX}/ueba/users/U10227/risk")).status_code == 422


async def test_the_history_is_the_finished_decisions_oldest_first(
    client: httpx.AsyncClient,
) -> None:
    """The pending decision is not a score."""
    (score,) = (await _risk(client)).scores

    assert len(score.history) == len(DECIDED_DAYS)
    assert [p.at for p in score.history] == sorted(p.at for p in score.history)
    assert {p.score for p in score.history} == {62}
    assert all(p.scored_by.fallback_reason == "no_flow" for p in score.history)


async def test_linked_work_items_follow_the_read_policy(client: httpx.AsyncClient) -> None:
    """The cid incident is above the caller's clearance, the other incident names nobody;
    the linked work items come newest first."""
    risk = await _risk(client)
    linked = {t.id: t for t in risk.tickets}

    assert set(linked) == {SIGNAL_INCIDENT, ACTIVITY_INCIDENT}
    assert CID_INCIDENT not in linked
    assert OTHER_INCIDENT not in linked
    assert [v.value for v in linked[SIGNAL_INCIDENT].via] == ["signal"]
    assert [v.value for v in linked[ACTIVITY_INCIDENT].via] == ["activity"]
    assert [t.id for t in risk.tickets] == [SIGNAL_INCIDENT, ACTIVITY_INCIDENT]


async def test_linked_entities_are_one_edge_away(client: httpx.AsyncClient) -> None:
    risk = await _risk(client)

    assert [(e.id, e.edge_kind.value, e.outgoing) for e in risk.entities] == [
        (DEVICE, "logged_on_to", True)
    ]
    assert (risk.user_id, risk.entity_id) == ("u10227", USER)


async def test_a_user_without_a_score_has_no_scores(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await session.execute(text("RESET ROLE"))
    row = await session.get(Entity, USER)
    assert row is not None
    row.attributes = {"department": "Client Advisory ZH"}
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))

    risk = await _risk(client)
    assert risk.scores == []
    assert (await client.post(CASES, json={"reason": REASON})).status_code == 409


async def test_open_a_case_creates_one_incident_with_the_public_factors(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """ADR 0029 IR9 (Q6 decided A, AN-023): a possible account compromise for SOC L2, the
    first detection team; never for Insider Risk, never an insider case. Even for a holder
    of the topic (pfrei) the case carries no HR value; its creation is one audit record and
    one note."""
    caller.use("pfrei")
    response = await client.post(CASES, json={"reason": REASON})

    assert response.status_code == 201, response.text
    ticket = response.json()
    assert ticket["type"] == "incident"
    assert ticket["id"].startswith("SEC-INC-")
    assert ticket["classification"] == "confidential"
    assert ticket["assignmentGroupId"] == "soc-l2"
    assert ticket["priority"] == "high"
    assert ticket["title"] == (
        "UEBA risk: possible account compromise of Demo Employee C (u10227), scores 62 of 100 "
        "(high)"
    )
    assert "possible account compromise" in ticket["descriptionMd"]
    description = ticket["descriptionMd"]
    assert REASON in description
    assert "| Bulk downloads or staging | 24 | 24 |" in description
    assert "| HR signals | restricted | 24 |" in description
    for value in ("notice period", "16", "78"):
        assert value not in description.lower()
    created = await _events(session, "ticket.created")
    assert [e.aggregate_id for e in created] == [ticket["id"]]
    assert await _events(session, "entity.read") == []
    await session.execute(text("RESET ROLE"))
    assert await session.get(Ticket, ticket["id"]) is not None


async def test_open_a_case_with_a_priority_and_without_a_reason(
    client: httpx.AsyncClient,
) -> None:
    done = await client.post(CASES, json={"reason": REASON, "priority": "medium"})
    assert done.status_code == 201
    assert done.json()["priority"] == "medium"
    assert (await client.post(CASES, json={"reason": ""})).status_code == 422
    assert (await client.post(CASES, json={})).status_code == 422


async def test_the_risk_page_never_creates_an_insider_case(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """Whoever asks, with whatever body: the type is always ``incident`` and the team the
    first detection team; no ticket of type ``insider_case`` comes into existence. Unknown
    fields are refused outright (422), never honoured."""
    for who in ("pfrei", "rkeller"):
        caller.use(who)
        for body in (
            {"reason": REASON},
            {"reason": REASON, "priority": "critical"},
            {"reason": REASON, "type": "insider_case", "assignmentGroupId": "insider-risk"},
        ):
            response = await client.post(CASES, json=body)
            if response.status_code == 422:
                continue
            assert response.status_code == 201, (who, body, response.text)
            assert (response.json()["type"], response.json()["assignmentGroupId"]) == (
                "incident",
                "soc-l2",
            )
    await session.execute(text("RESET ROLE"))
    cases = await session.scalars(select(Ticket).where(Ticket.type == TicketType.INSIDER_CASE))
    assert list(cases) == []
    created = await _events(session, "ticket.created")
    assert created
    assert all(e.aggregate_id.startswith("SEC-INC-") for e in created)


async def test_no_case_without_the_detection_team(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """409 ``no_detection_team`` when SOC L2 does not own detection: never a fallback to the
    team that owns UEBA or insider risk."""
    await session.execute(text("RESET ROLE"))
    group = await session.get(AssignmentGroup, "soc-l2")
    assert group is not None
    group.capability = Capability.UEBA
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))
    refused = await client.post(CASES, json={"reason": REASON})
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "no_detection_team"
    assert await _events(session, "ticket.created") == []


@pytest.mark.parametrize("who", ["tadmin", "jmeier"])
async def test_no_case_without_a_business_role(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, who: str
) -> None:
    caller.use(who)
    assert (await client.post(CASES, json={"reason": REASON})).status_code == 404
    assert await _events(session, "ticket.created") == []


async def test_the_auditor_opens_no_case(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    caller.use("aweber")
    assert (await client.post(CASES, json={"reason": REASON})).status_code == 403
    assert await _events(session, "ticket.created") == []


async def test_opening_cases_is_rate_limited(client: httpx.AsyncClient) -> None:
    for _ in range(CASES_PER_MINUTE):
        assert (await client.post(CASES, json={"reason": REASON})).status_code == 201
    limited = await client.post(CASES, json={"reason": REASON})
    assert limited.status_code == 429
