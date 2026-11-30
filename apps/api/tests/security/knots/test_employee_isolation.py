"""KN-033: the whole organisation as users. An employee never receives another person's
work item, nor a SOC work item, through any route of the application (threat model
KT-P1, KT-I1, KT-I2).

The sweep calls every GET route of the app with the other people's work items, their
entities and signals; the markers are those work items' ids and titles and the signal's
title. Watches and mentions are seeded on purpose: they must grant nothing.
"""

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from .conftest import (
    ADMINS,
    EMPLOYEES,
    MARKERS,
    OTHERS_REPORT,
    OTHERS_REQUEST,
    SOC_INCIDENT,
    Caller,
    outbox_count,
    outbox_since,
)
from .routes import TICKETS, Call, get_calls

SEARCH = "/api/v1/search"


async def _get(client: httpx.AsyncClient, call: Call) -> httpx.Response:
    return await client.get(call.path.removeprefix("/api/v1"), params=call.params)


async def _leaks(client: httpx.AsyncClient, app: FastAPI, *, search: bool) -> list[str]:
    found: list[str] = []
    for call in get_calls(app):
        if (call.path == SEARCH) != search:
            continue
        response = await _get(client, call)
        assert response.status_code < 500, (call.label, response.text)
        found += [f"{call.label}: {m}" for m in MARKERS if m in response.text]
    return found


@pytest.mark.parametrize("who", EMPLOYEES)
async def test_no_route_hands_an_employee_another_persons_work_item(
    app: FastAPI, client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    """Tickets, activity, children, context, services, portal, signals, inventory, entities,
    directory, queues and lists: nothing names P. Muster's items or the SOC incident, also
    not for an employee whose IdP claim says ``cid`` or who is a line manager."""
    caller.use(who)
    assert await _leaks(client, app, search=False) == []


@pytest.mark.parametrize("who", ADMINS)
async def test_no_route_hands_a_platform_admin_business_data(
    app: FastAPI, client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    """Source statistics, flows, automations and their runs, lists, queues: no work item
    id or title and no signal title, also not with ``employee`` added (NFR-04). The admin
    watches and was mentioned on the SOC incident: that changes nothing."""
    caller.use(who)
    assert await _leaks(client, app, search=False) == []


@pytest.mark.parametrize("who", ["jmeier", "eclaim", "admin1", "adminemp", "rkeller"])
async def test_search_lists_only_work_items_the_caller_reads(
    app: FastAPI, client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    """KT-F1: search goes through the ticket read policy. Employees and admins get nothing,
    an analyst of another team (SOC L2) none of these items."""
    caller.use(who)
    assert await _leaks(client, app, search=True) == []


async def test_search_still_finds_the_callers_own_work(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Positive control: SOC L1 finds its incident and the report it triages, never the
    access request of IAM."""
    caller.use("avogel")
    found = {r["id"] for r in (await client.get("/search", params={"q": "52"})).json()}
    assert found == {SOC_INCIDENT, OTHERS_REPORT}


ENTITY_PATHS = (
    "/entities/user:pmuster",
    "/entities/user:pmuster/neighbourhood",
    "/entities/group:gg-zh-client-advisory",
    "/entities/group:gg-zh-client-advisory/provenance",
)


@pytest.mark.parametrize("who", ["jmeier", "eclaim", "admin1", "adminemp"])
async def test_the_entity_graph_is_for_staff_only(
    client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    """KT-F2, ADR 0012 and the policy: ``employee`` gets no entities, ``platform_admin`` no
    business data. People, devices, group memberships and firewall rules are staff data."""
    caller.use(who)
    for path in ENTITY_PATHS:
        assert (await client.get(path)).status_code in {403, 404}, (who, path)
    found = await client.get("/search", params={"q": "muster"})
    assert found.status_code == 403 or "user:pmuster" not in found.text


async def test_staff_still_read_the_entity_graph(client: httpx.AsyncClient, caller: Caller) -> None:
    """Positive control for the test above."""
    caller.use("lhofer")
    for path in ENTITY_PATHS:
        assert (await client.get(path)).status_code == 200, path


async def test_a_watch_or_a_mention_never_grants_read(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """jmeier watches P. Muster's report and was mentioned on the SOC incident; tmeyer
    watches P. Muster's access request. Neither reads them through any involvement route,
    and a watch kept from earlier cannot even be renewed without read access."""
    for who, ticket_id in (
        ("jmeier", OTHERS_REPORT),
        ("jmeier", SOC_INCIDENT),
        ("tmeyer", OTHERS_REQUEST),
    ):
        caller.use(who)
        for path in (
            f"/tickets/{ticket_id}",
            f"/tickets/{ticket_id}/activity",
            f"/portal/requests/{ticket_id}",
        ):
            assert (await client.get(path)).status_code == 404, (who, path)
        for path, params in (
            ("/tickets", {"involved": "me", "status": "all"}),
            ("/queues/watching/tickets", {}),
            ("/queues/involved/tickets", {}),
            ("/portal/requests", {"status": "all"}),
        ):
            response = await client.get(path, params=params)
            assert response.status_code == 200, (who, path)
            assert response.json()["items"] == [], (who, path)
        assert (await client.put(f"/tickets/{ticket_id}/watch")).status_code == 404


MUTATIONS: tuple[tuple[str, str, dict[str, object]], ...] = (
    ("PATCH", "/tickets/{id}", {"title": "Changed"}),
    ("POST", "/tickets/{id}/comments", {"textMd": "Hello", "visibility": "requester"}),
    ("PUT", "/tickets/{id}/watch", {}),
    ("POST", "/tickets/{id}/decision", {"decision": "approve", "noteMd": "ok"}),
    ("POST", "/tickets/{id}/transitions", {"toState": "closed"}),
    ("POST", "/tickets/{id}/assignment", {"assigneeId": "jmeier"}),
    (
        "POST",
        "/tickets/{id}/children",
        {
            "type": "service_request",
            "title": "Child",
            "priority": "low",
            "assignmentGroupId": "iam",
        },
    ),
    (
        "POST",
        "/tickets/{id}/action-runs",
        {"actionId": "defender.isolate_device", "idempotencyKey": "kn033-key-1"},
    ),
    ("POST", "/tickets/{id}/access-sessions", {"targetEntityId": "user:pmuster"}),
    ("POST", "/security-reports/{id}/closure", {"outcome": "no_action", "noteMd": "x"}),
)


@pytest.mark.parametrize("ticket_id", TICKETS)
async def test_an_employee_changes_nothing_on_another_persons_item(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, ticket_id: str
) -> None:
    """Every ticket-bound mutation on an item the employee does not read answers 4xx and
    emits no event on the item (so no activity entry and no notification); a refusal may
    only be audited, without naming the item: an audit-only record of the refusal (JIT
    denials are audited), already processed for the activity feed, so it never becomes a
    note on the item."""
    caller.use("jmeier")
    before = await outbox_count(session)
    for method, path, body in MUTATIONS:
        response = await client.request(method, path.format(id=ticket_id), json=body)
        assert response.status_code in {403, 404, 422}, (method, path, response.status_code)
        for event in await outbox_since(session, before):
            audit = event.payload.get("audit")
            label = (method, path, event.event_type)
            assert isinstance(audit, dict), label
            assert audit.get("outcome") == "denied", label
            assert event.aggregate_type != "ticket", label
            assert event.activity_processed_at is not None, label
        before = await outbox_count(session)


async def test_an_employee_cannot_raise_a_staff_work_item(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """``employee`` has no ``ticket.create``: only the portal routes raise work items, and
    routing sets team, priority and classification."""
    caller.use("jmeier")
    before = await outbox_count(session)
    response = await client.post(
        "/tickets",
        json={
            "type": "incident",
            "title": "Self-made incident",
            "priority": "critical",
            "assignmentGroupId": "soc-l1",
        },
    )
    assert response.status_code == 403
    assert await outbox_count(session) == before
