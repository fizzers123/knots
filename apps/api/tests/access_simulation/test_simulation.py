"""``POST /config/rbac/simulations`` (CF-022, ADR 0017 section 3): who may simulate, what
it answers, its audit record and its limits. The candidate is the baseline without
GP-009, deployed to TEST by ``admin1``."""

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access_simulation import reads
from vibesoar_api.authz import apply_row_security
from vibesoar_contracts.config import AccessSimulation
from vibesoar_contracts.enums import Role, TicketType
from vibesoar_db import models as db
from vibesoar_db.rls import kept_scope
from vibesoar_policy import BASELINE
from vibesoar_policy.config.impact import Person

from .conftest import (
    ACCESS_REQUEST,
    FW_CONFIDENTIAL,
    FW_INTERNAL,
    INCIDENT,
    JUSTIFICATION,
    NOW,
    PEOPLE,
    TITLE,
    Caller,
    Repo,
    audit_records,
    simulated_events,
)

URL = "/config/rbac/simulations"
TICKET_PREFIXES = ("FW-REQ-", "FW-CHG-", "ACC-REQ-", "SEC-INC-", "SVC-REQ-")


async def candidate(client: httpx.AsyncClient, caller: Caller, repo: Repo) -> int:
    """The baseline without GP-009 as version 2 in TEST, deployed by admin1."""
    repo.without_gp_009()
    repo.commit("RBAC: the SOC reads firewall tickets by provenance only")
    caller.use("admin1")
    response = await client.post("/config/rbac/sync")
    assert response.status_code == 200, response.text
    [registered] = response.json()["registered"]
    assert registered["status"] == "validated", registered
    number = registered["version"]
    detail = (await client.get(f"/config/rbac/versions/{number}")).json()["version"]
    response = await client.post(
        f"/config/rbac/versions/{number}/deploy-test",
        json={"commitSha": detail["commitSha"], "justification": JUSTIFICATION, "note": "test"},
    )
    assert response.status_code == 200, response.text
    assert isinstance(number, int)
    return number


async def test_an_admin_gets_counts_only_without_ticket_ids_or_titles(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    await candidate(client, caller, repo)
    caller.use("admin2")
    response = await client.post(URL, json={"userId": "lmeier"})
    assert response.status_code == 200, response.text
    assert TITLE not in response.text
    assert not any(prefix in response.text for prefix in TICKET_PREFIXES)
    result = AccessSimulation.model_validate(response.json())
    assert result.counts_only
    assert result.ticket_probe is None
    assert (result.prod_version, result.other_version) == (1, 2)
    fw = next(t for t in result.types if t.ticket_type is TicketType.FIREWALL_REQUEST)
    with_gp_009_in_prod_both_readable = (1, 1)
    assert (fw.prod.readable.internal, fw.prod.readable.confidential) == (
        with_gp_009_in_prod_both_readable
    )
    assert (fw.other.readable.internal, fw.other.readable.confidential) == (0, 0)
    assert fw.differs
    incident = next(t for t in result.types if t.ticket_type is TicketType.INCIDENT)
    assert incident.prod.readable.internal == incident.other.readable.internal == 1
    assert not incident.differs


async def test_an_admin_never_probes_a_work_item(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    await candidate(client, caller, repo)
    caller.use("admin2")
    response = await client.post(URL, json={"userId": "lmeier", "ticketId": FW_INTERNAL})
    assert response.status_code == 404, response.text
    assert await simulated_events(session) == []


async def test_a_probe_of_an_item_the_caller_cannot_read_is_404_like_a_missing_one(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    await candidate(client, caller, repo)
    caller.use("pfrei")
    hidden = await client.post(URL, json={"userId": "lmeier", "ticketId": ACCESS_REQUEST})
    missing = await client.post(URL, json={"userId": "lmeier", "ticketId": "ACC-REQ-69999"})
    assert (hidden.status_code, missing.status_code) == (404, 404)
    assert hidden.json() == missing.json()


async def test_the_auditor_probes_an_item_it_reads_under_prod(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    await candidate(client, caller, repo)
    caller.use("aweber")
    response = await client.post(URL, json={"userId": "lmeier", "ticketId": FW_CONFIDENTIAL})
    assert response.status_code == 200, response.text
    assert TITLE not in response.text
    result = AccessSimulation.model_validate(response.json())
    assert not result.counts_only
    assert result.ticket_probe is not None
    read = next(d for d in result.ticket_probe.decisions if d.action == "ticket.read")
    assert (read.prod_allowed, read.other_allowed) == (True, False)
    assert read.other_reason == "out_of_scope"


async def test_every_simulation_writes_one_audit_record_without_results(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    number = await candidate(client, caller, repo)
    caller.use("aweber")
    for body in (
        {"userId": "lmeier"},
        {"userId": "lmeier", "version": "prod"},
        {"userId": "avogel", "version": number, "ticketId": INCIDENT, "roles": ["analyst_l1"]},
    ):
        response = await client.post(URL, json=body)
        assert response.status_code == 200, response.text
    events = await simulated_events(session)
    assert len(events) == 3
    for event in events:
        assert (event.aggregate_type, event.actor_id) == ("user", "aweber")
        assert set(event.payload) - {"actorRoles", "policyVersion"} == {
            "subjectUserId",
            "basis",
            "target",
            "prodVersion",
            "version",
            "roles",
            "probedTicketId",
            "countsOnly",
        }
        assert "readable" not in str(event.payload)
        assert await audit_records(session, event) == 1
    assert events[2].payload["probedTicketId"] == INCIDENT
    assert events[1].payload["version"] == 1
    entries = await session.scalar(
        select(db.ActivityEntry).where(db.ActivityEntry.event_ref == str(events[0].event_id))
    )
    assert entries is None


async def test_who_may_simulate(client: httpx.AsyncClient, caller: Caller, repo: Repo) -> None:
    """Nobody simulates themselves yet ("what can I do?" is later, C11), nor does an
    approver outside the owner team. Anyone of the owner team may simulate anyone; a SOC
    lead only the people of their own teams, and a person of another team is answered as
    an unknown person."""
    await candidate(client, caller, repo)
    for name, subject, status in (
        ("lmeier", "lmeier", 403),
        ("approver2", "lmeier", 403),
        ("droth", "droth", 403),
        ("sbrunner", "avogel", 200),
        ("aweber", "pfrei", 200),
        ("admin1", "aweber", 200),
        ("pfrei", "lmeier", 200),
        ("pfrei", "avogel", 404),
        ("pfrei", "nobody", 404),
    ):
        caller.use(name)
        response = await client.post(URL, json={"userId": subject})
        assert response.status_code == status, (name, subject, response.text)


async def test_refusals(client: httpx.AsyncClient, caller: Caller, repo: Repo) -> None:
    caller.use("aweber")
    response = await client.post(URL, json={"userId": "lmeier"})
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "no_candidate"
    response = await client.post(URL, json={"userId": "lmeier", "version": "prod"})
    assert response.status_code == 200, response.text
    for subject, roles in (("lmeier", ["soc_lead"]), ("aweber", ["auditor", "approver"])):
        response = await client.post(
            URL, json={"userId": subject, "version": "prod", "roles": roles}
        )
        assert response.status_code == 409, (subject, roles)
        assert response.json()["details"]["reason"] == "roles_not_eligible"
    platform_admin_alone = ["platform_admin"]
    response = await client.post(
        URL, json={"userId": "admin1", "version": "prod", "roles": platform_admin_alone}
    )
    assert response.status_code == 200, response.text
    employee_is_always_active = [["employee", "platform_admin"]]
    assert response.json()["roleSets"] == employee_is_always_active
    response = await client.post(URL, json={"userId": "lmeier", "version": 7})
    assert response.status_code == 404
    response = await client.post(URL, json={"userId": "lmeier", "extra": 1})
    assert response.status_code == 422


async def test_the_caller_keeps_its_row_security(session: AsyncSession) -> None:
    """Counting under a person's row security gives the transaction back the scope it
    had, so the request goes on as the caller: also the person it declares (else the
    caller's next event is refused as another person's, FT-080). The scope the request
    keeps for its later transactions is the caller's throughout: scoping a simulated
    person never keeps it. The caller's scope is applied as ``get_authorized_session``
    applies it."""
    caller = PEOPLE["aweber"].principal
    await apply_row_security(session, caller, keep=True)
    settings = (
        "vibesoar.max_classification",
        "vibesoar.ticket_grants",
        "vibesoar.system_scope",
        "vibesoar.actor_id",
    )

    async def current() -> list[str | None]:
        return [await session.scalar(select(func.current_setting(n, True))) for n in settings]

    before = await current()
    assert before[-1] == "aweber"
    kept = kept_scope(session)
    assert kept is not None
    person = Person("droth", frozenset({Role.EMPLOYEE}), frozenset())
    async with reads.kept_row_security(session):
        counted = await reads.tally(session, person, person.eligible, BASELINE, NOW)
        assert await current() != before
        assert kept_scope(session) is kept
    assert await current() == before
    assert kept_scope(session) == kept
    assert all(n > 0 for n in counted.values())
