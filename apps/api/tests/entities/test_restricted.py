"""HR signals (``attributes.uebaHr``) on the entity API: need-to-know and read audit."""

import json

import httpx
import pytest
from fastapi import FastAPI
from pydantic import JsonValue
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_db.models import Entity, OutboxEvent
from vibesoar_policy import HR_GRANT

pytestmark = pytest.mark.usefixtures("demo")

USER = "user:jmeier"
ENVELOPE: dict[str, JsonValue] = {
    "restricted": True,
    "classification": "cid",
    "needToKnow": "hr",
    "factors": [{"id": "hr_signals", "observed": "In notice period", "points": 16}],
    "scoreWithRestricted": 30,
}
MASKED: dict[str, JsonValue] = {"restricted": True, "needToKnow": "hr", "masked": True}


@pytest.fixture(autouse=True)
async def scored_user(session: AsyncSession, demo: None) -> None:
    await session.execute(
        update(Entity)
        .where(Entity.id == USER)
        .values(attributes={"department": "Finance", "uebaHr": ENVELOPE})
    )
    await session.flush()


def _as(app: FastAPI, *roles: Role, grants: frozenset[str] = frozenset(), cid: bool = True) -> None:
    principal = Principal(
        user_id="caller",
        display_name="Caller",
        roles=frozenset(roles),
        max_classification=Classification.CID if cid else Classification.CONFIDENTIAL,
        grants=grants,
    )
    app.dependency_overrides[get_principal] = lambda: principal


async def _read_events(session: AsyncSession) -> list[OutboxEvent]:
    rows = await session.scalars(
        select(OutboxEvent).where(
            OutboxEvent.aggregate_type == "entity", OutboxEvent.aggregate_id == USER
        )
    )
    return [r for r in rows if r.event_type == "entity.read"]


async def _get_user(client: httpx.AsyncClient) -> dict[str, JsonValue]:
    response = await client.get(f"{API_PREFIX}/entities/{USER}")
    assert response.status_code == 200
    attributes = response.json()["attributes"]
    assert isinstance(attributes, dict)
    return attributes


async def _neighbourhood_user(client: httpx.AsyncClient, root: str) -> dict[str, JsonValue]:
    response = await client.get(f"{API_PREFIX}/entities/{root}/neighbourhood?depth=1")
    assert response.status_code == 200
    (user,) = [e for e in response.json()["entities"] if e["id"] == USER]
    attributes = user["attributes"]
    assert isinstance(attributes, dict)
    return attributes


@pytest.mark.parametrize(
    "role", [Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.APPROVER]
)
async def test_hr_reader_sees_the_envelope_and_the_read_is_audited(
    app: FastAPI, client: httpx.AsyncClient, session: AsyncSession, role: Role
) -> None:
    _as(app, role, grants=frozenset({HR_GRANT}))

    attributes = await _get_user(client)

    assert attributes["uebaHr"] == ENVELOPE
    events = await _read_events(session)
    assert len(events) == 1
    assert events[0].actor_id == "caller"
    assert events[0].payload["attribute"] == "uebaHr"
    assert events[0].payload["needToKnow"] == "hr"
    assert "notice" not in json.dumps(events[0].payload).lower()


async def test_neighbourhood_read_by_hr_reader_is_audited_per_envelope(
    app: FastAPI, client: httpx.AsyncClient, session: AsyncSession
) -> None:
    _as(app, Role.INCIDENT_RESPONDER, grants=frozenset({HR_GRANT}))

    attributes = await _neighbourhood_user(client, "device:laptop-zh-0412")

    assert attributes["uebaHr"] == ENVELOPE
    assert len(await _read_events(session)) == 1


NO_NEED_TO_KNOW = [
    pytest.param((Role.ANALYST_L1,), frozenset[str](), True, id="analyst_l1 without grant"),
    pytest.param((Role.ANALYST_L2,), frozenset[str](), True, id="analyst_l2 without grant"),
    pytest.param((Role.INCIDENT_RESPONDER,), frozenset[str](), True, id="responder no grant"),
    pytest.param((Role.APPROVER,), frozenset[str](), True, id="approver without grant"),
    pytest.param((Role.AUDITOR,), frozenset({HR_GRANT}), True, id="auditor with grant"),
    pytest.param((Role.ANALYST_L2,), frozenset({HR_GRANT}), False, id="grant without cid"),
    pytest.param((Role.ANALYST_L2,), frozenset({"need-to-know:finance"}), True, id="other topic"),
]


@pytest.mark.parametrize(("roles", "grants", "cid"), NO_NEED_TO_KNOW)
async def test_get_entity_masks_hr_signals_without_need_to_know(
    app: FastAPI,
    client: httpx.AsyncClient,
    session: AsyncSession,
    roles: tuple[Role, ...],
    grants: frozenset[str],
    cid: bool,
) -> None:
    _as(app, *roles, grants=grants, cid=cid)

    response = await client.get(f"{API_PREFIX}/entities/{USER}")

    assert response.status_code == 200
    assert response.json()["attributes"] == {"department": "Finance", "uebaHr": MASKED}
    assert "notice" not in response.text.lower()
    assert await _read_events(session) == []


@pytest.mark.parametrize(("roles", "grants", "cid"), NO_NEED_TO_KNOW)
async def test_neighbourhood_masks_hr_signals_without_need_to_know(
    app: FastAPI,
    client: httpx.AsyncClient,
    session: AsyncSession,
    roles: tuple[Role, ...],
    grants: frozenset[str],
    cid: bool,
) -> None:
    _as(app, *roles, grants=grants, cid=cid)

    for root in (USER, "device:laptop-zh-0412", "group:finance-staff"):
        response = await client.get(f"{API_PREFIX}/entities/{root}/neighbourhood?depth=2")
        assert response.status_code == 200
        assert "notice" not in response.text.lower()
        (user,) = [e for e in response.json()["entities"] if e["id"] == USER]
        assert user["attributes"]["uebaHr"] == MASKED
    assert await _read_events(session) == []


async def test_search_never_returns_attributes(app: FastAPI, client: httpx.AsyncClient) -> None:
    _as(app, Role.ANALYST_L2)

    response = await client.get(f"{API_PREFIX}/search?q=meier")

    assert response.status_code == 200
    assert any(r["id"] == USER for r in response.json())
    assert "notice" not in response.text.lower()
    assert "uebaHr" not in response.text


@pytest.mark.parametrize(
    "grants",
    [
        pytest.param(frozenset({HR_GRANT}), id="hr grant"),
        pytest.param(frozenset({"reveal:ticket:SEC-INC-47702"}), id="reveal grant"),
    ],
)
async def test_platform_admin_gets_no_entity_graph_whatever_the_grant(
    app: FastAPI, client: httpx.AsyncClient, session: AsyncSession, grants: frozenset[str]
) -> None:
    """The graph is staff data (KN-033 KT-F2): a reveal grant may let an admin read that
    one ticket, never the entity graph, and an HR grant changes nothing."""
    _as(app, Role.PLATFORM_ADMIN, grants=grants)

    for path in (f"/entities/{USER}", f"/entities/{USER}/neighbourhood?depth=2"):
        response = await client.get(API_PREFIX + path)
        assert response.status_code == 404, path
        assert "uebaHr" not in response.text
    assert (await client.get(f"{API_PREFIX}/search?q=meier")).json() == []
    assert await _read_events(session) == []


async def test_platform_admin_is_held_at_internal_whatever_the_token_says(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    _as(app, Role.PLATFORM_ADMIN, grants=frozenset({"share:srv-finance-payroll"}))

    hidden = await client.get(f"{API_PREFIX}/entities/share:srv-finance-payroll")
    cid_mail = await client.get(f"{API_PREFIX}/entities/mail:msg-47702-statement")

    assert hidden.status_code == 404
    assert cid_mail.status_code == 404


async def test_reveal_ticket_grant_does_not_name_an_entity(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    _as(
        app,
        Role.ANALYST_L2,
        grants=frozenset({"reveal:ticket:SEC-INC-47702", HR_GRANT}),
        cid=False,
    )

    response = await client.get(f"{API_PREFIX}/search?q=47702")

    assert response.status_code == 200
    ids = {r["id"] for r in response.json()}
    assert "SEC-INC-47702" in ids
    assert "mail:msg-47702-statement" not in ids
