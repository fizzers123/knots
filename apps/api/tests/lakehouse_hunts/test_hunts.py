"""Lakehouse hunts over the API (LY-032): who may hunt where, what is sent, what is kept,
one audit record and one system note per hunt, no free SQL through any route, outages
and the rate limit."""

from typing import Final

import httpx
import pytest
from pydantic import BaseModel
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.lakehouse_hunts import AUDIT_LAKEHOUSE_HUNT_RUN, LakehouseHuntResult
from vibesoar_contracts.routes import ROUTES
from vibesoar_db import models as db
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld

from .conftest import (
    CID_INCIDENT,
    CONNECTOR,
    HUNT,
    INCIDENT,
    REQUEST,
    Caller,
    dumps,
    outbox,
    window,
)

SIGN_INS_PARAMS: Final[dict[str, str]] = {"entityId": "user:jmeier", **window(180)}
SIGN_INS: Final[dict[str, object]] = {"templateId": "sign_ins_of_user", "params": SIGN_INS_PARAMS}
C2: Final[dict[str, object]] = {
    "templateId": "proxy_hits_to_ip",
    "params": {"entityId": "ip:203.0.113.47", **window(30)},
}


def hunts(ticket: str) -> str:
    return f"/tickets/{ticket}/lakehouse-hunts"


async def stored(session: AsyncSession) -> int:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        count = await session.scalar(select(func.count()).select_from(db.LakehouseHunt))
        return int(count or 0)
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


@pytest.mark.parametrize("name", ["avogel", "slead", "aweber", "tadmin", "sbrunner", "jmeier"])
async def test_only_responders_and_l2_analysts_hunt(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    caller.use(name)
    for ticket in (INCIDENT, "SEC-INC-99999"):
        for method, path, body in (
            ("GET", hunts(ticket), None),
            ("GET", hunts(ticket) + "/templates", None),
            ("POST", hunts(ticket), SIGN_INS),
        ):
            answer = await client.request(method, path, json=body)
            assert answer.status_code == 403, (name, method, path)
            assert answer.json()["details"] == {"reason": "no_rule"}


@pytest.mark.parametrize(
    ("name", "ticket"),
    [("lmeier", INCIDENT), ("rkeller", CID_INCIDENT), ("rkeller", "SEC-INC-99999")],
)
async def test_a_work_item_the_hunter_cannot_read_is_not_found(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, name: str, ticket: str
) -> None:
    caller.use(name)
    for method, path, body in (
        ("GET", hunts(ticket), None),
        ("GET", hunts(ticket) + "/templates", None),
        ("POST", hunts(ticket), SIGN_INS),
    ):
        assert (await client.request(method, path, json=body)).status_code == 404
    assert await stored(session) == 0


async def test_hunts_belong_to_incidents_and_threat_hunts(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    refused = await client.post(hunts(REQUEST), json=SIGN_INS)
    assert refused.status_code == 409
    assert refused.json()["details"] == {"reason": "not_a_hunt_work_item"}
    assert (await client.get(hunts(REQUEST))).json() == []
    assert (await client.get(hunts(REQUEST) + "/templates")).json() == []
    ran = await client.post(hunts(HUNT), json=C2)
    assert ran.status_code == 201, ran.text
    assert await stored(session) == 1


async def test_the_templates_name_their_entity_kind_never_their_statement(
    client: httpx.AsyncClient,
) -> None:
    answer = await client.get(hunts(INCIDENT) + "/templates")
    assert answer.status_code == 200
    assert answer.json() == [
        {
            "templateId": "proxy_hits_to_ip",
            "connectorId": CONNECTOR,
            "connectorVersion": 1,
            "entityKind": "ip",
        },
        {
            "templateId": "sign_ins_of_user",
            "connectorId": CONNECTOR,
            "connectorVersion": 1,
            "entityKind": "user",
        },
    ]
    assert "SELECT" not in answer.text
    assert answer.headers["cache-control"] == "no-store"


async def test_a_hunt_keeps_entity_ids_times_and_counts(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    caller.use("skaufmann")
    answer = await client.post(hunts(INCIDENT), json=SIGN_INS)
    assert answer.status_code == 201, answer.text
    result = LakehouseHuntResult.model_validate(answer.json())
    assert result.ticket_id == INCIDENT
    assert (result.connector_id, result.connector_version) == (CONNECTOR, 1)
    assert result.requested_by == "skaufmann"
    assert result.rows
    assert all(row.entity_ids[0] == "user:jmeier" for row in result.rows)
    assert not result.truncated
    listed = (await client.get(hunts(INCIDENT))).json()
    assert [h["id"] for h in listed] == [result.id]
    assert listed[0] == answer.json()


async def test_one_audit_record_and_one_system_note_carry_no_row_value(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    answer = await client.post(hunts(INCIDENT), json=C2)
    assert answer.status_code == 201, answer.text
    result = answer.json()
    (event,) = await outbox(session, AUDIT_LAKEHOUSE_HUNT_RUN)
    assert event.aggregate_type == "ticket"
    assert event.aggregate_id == INCIDENT
    assert event.actor_id == "rkeller"
    payload = event.payload
    assert payload["huntId"] == result["id"]
    assert payload["templateId"] == "proxy_hits_to_ip"
    assert payload["rowCount"] == len(result["rows"])
    assert payload["truncated"] is False
    assert payload["entityRef"] == "ip:203.0.113.47"
    text_of = dumps(payload)
    for row in result["rows"]:
        for entity in row["entityIds"][1:]:
            assert entity not in text_of
        assert row["at"] not in text_of


async def test_the_newest_hunt_comes_first(client: httpx.AsyncClient, caller: Caller) -> None:
    from datetime import timedelta

    first = (await client.post(hunts(INCIDENT), json=SIGN_INS)).json()
    caller.now = caller.now + timedelta(minutes=5)
    second = (await client.post(hunts(INCIDENT), json=C2)).json()
    listed = (await client.get(hunts(INCIDENT))).json()
    assert [h["id"] for h in listed] == [second["id"], first["id"]]


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ({**SIGN_INS, "templateId": "drop_the_views"}, "template_not_offered"),
        ({**SIGN_INS, "connectorId": "sentinel"}, "template_not_offered"),
        (
            {**SIGN_INS, "params": {**SIGN_INS_PARAMS, "entityId": "ip:203.0.113.47"}},
            "entity_kind_mismatch",
        ),
    ],
)
async def test_a_template_not_offered_or_for_another_entity_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, body: dict[str, object], reason: str
) -> None:
    answer = await client.post(hunts(INCIDENT), json=body)
    assert answer.status_code == 409
    assert answer.json()["details"]["reason"] == reason
    assert await stored(session) == 0


SQL_FIELDS: Final = ("statement", "sql", "query_text", "querytext", "where", "table")


def _properties(schema: object) -> set[str]:
    found: set[str] = set()
    if isinstance(schema, dict):
        for key, value in schema.items():
            if key == "properties" and isinstance(value, dict):
                found |= {str(name).lower() for name in value}
            found |= _properties(value)
    elif isinstance(schema, list):
        for item in schema:
            found |= _properties(item)
    return found


def test_no_route_takes_a_statement() -> None:
    for route in ROUTES:
        for model in (route.body, route.query):
            if model is None or not issubclass(model, BaseModel):
                continue
            names = _properties(model.model_json_schema(by_alias=True))
            assert not names & set(SQL_FIELDS), (route.operation_id, names & set(SQL_FIELDS))


@pytest.mark.parametrize(
    "body",
    [
        {**SIGN_INS, "statement": "SELECT * FROM sec_lake.hunting.sign_ins"},
        {**SIGN_INS, "templateId": "sign_ins_of_user; DROP TABLE x"},
        {**SIGN_INS, "templateId": "SELECT 1"},
        {**SIGN_INS, "params": {**SIGN_INS_PARAMS, "user": "jmeier' OR '1'='1"}},
        {**SIGN_INS, "params": {**SIGN_INS_PARAMS, "entityId": "jmeier' OR 1=1 --"}},
        {"templateId": "sign_ins_of_user", "params": {"entityId": "user:jmeier"}},
    ],
)
async def test_sql_in_a_hunt_body_is_refused_before_anything_is_sent(
    client: httpx.AsyncClient, session: AsyncSession, lakehouse: LakehouseWorld, body: object
) -> None:
    before = len(lakehouse.model._statements)
    answer = await client.post(hunts(INCIDENT), json=body)
    assert answer.status_code == 422
    assert await stored(session) == 0
    assert len(lakehouse.model._statements) == before


async def test_a_lakehouse_outage_is_503_and_keeps_nothing(
    client: httpx.AsyncClient, session: AsyncSession, lakehouse: LakehouseWorld
) -> None:
    with lakehouse.outage():
        answer = await client.post(hunts(INCIDENT), json=SIGN_INS)
    assert answer.status_code == 503
    assert answer.json()["details"] == {"reason": "connector_unavailable", "connectorId": CONNECTOR}
    assert await stored(session) == 0
    assert await outbox(session, AUDIT_LAKEHOUSE_HUNT_RUN) == []
    assert (await client.get(hunts(INCIDENT))).json() == []


async def test_hunts_are_rate_limited(client: httpx.AsyncClient) -> None:
    codes = [(await client.post(hunts(INCIDENT), json=C2)).status_code for _ in range(11)]
    assert codes == [201] * 10 + [429]
