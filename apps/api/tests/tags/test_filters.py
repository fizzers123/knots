"""Tag filters of lists, queues, queue counts and search (LV-014).

A work item tagged ``testing`` is in no list, queue count or search hit by default, and
shows with ``includeTesting=true``. ``tag`` is "any of", ``excludeTag`` "none of".
"""

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from .conftest import (
    CANARY,
    DDOS,
    INCIDENT,
    OTHER,
    REHEARSAL,
    REQUEST,
    THIRD_PARTY,
    Caller,
    tag_as_knots,
)

TESTING = {REHEARSAL, CANARY}


async def _ids(client: httpx.AsyncClient, path: str, **params: str | list[str]) -> set[str]:
    response = await client.get(path, params=params)
    assert response.status_code == 200, response.text
    return {t["id"] for t in response.json()["items"]}


async def test_lists_leave_out_testing_items_by_default(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    for name in ("rkeller", "pfrei", "aweber"):
        caller.use(name)
        assert not await _ids(client, "/tickets") & TESTING, name
        assert not await _ids(client, "/tickets", status="all") & TESTING, name
    caller.use("rkeller")
    assert await _ids(client, "/tickets", includeTesting="true") == {INCIDENT, OTHER, REHEARSAL}
    caller.use("aweber")
    shown = await _ids(client, "/tickets", includeTesting="true")
    assert shown >= TESTING | {INCIDENT, OTHER, REQUEST}
    testing_only = await _ids(client, "/tickets", includeTesting="true", tag="testing")
    assert testing_only == TESTING


async def test_tag_filters_are_any_of_and_none_of(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """Testing items stay out of a tag filter unless asked for."""
    await tag_as_knots(session, INCIDENT, THIRD_PARTY)
    assert await _ids(client, "/tickets", tag=DDOS) == {OTHER}
    assert await _ids(client, "/tickets", tag=[DDOS, THIRD_PARTY]) == {INCIDENT, OTHER}
    assert await _ids(client, "/tickets", excludeTag=DDOS) == {INCIDENT}
    assert await _ids(client, "/tickets", excludeTag=[DDOS, THIRD_PARTY]) == set()
    assert await _ids(client, "/tickets", tag="no-such-tag") == set()
    await tag_as_knots(session, REHEARSAL, DDOS)
    assert await _ids(client, "/tickets", tag=DDOS) == {OTHER}
    assert await _ids(client, "/tickets", tag=DDOS, includeTesting="true") == {OTHER, REHEARSAL}
    caller.use("aweber")
    with_testing = await _ids(
        client, "/tickets", includeTesting="true", excludeTag=DDOS, tag=["testing", THIRD_PARTY]
    )
    assert with_testing == {CANARY, INCIDENT, REQUEST}


@pytest.mark.parametrize(
    "params",
    [
        {"tag": "testing"},
        {"excludeTag": "testing", "includeTesting": "true"},
        {"tag": DDOS, "excludeTag": DDOS},
        {"tag": "Not A Slug"},
    ],
)
async def test_contradicting_tag_filters_answer_422(
    client: httpx.AsyncClient, params: dict[str, str]
) -> None:
    assert (await client.get("/tickets", params=params)).status_code == 422
    assert (await client.get("/queues/mine/tickets", params=params)).status_code == 422


async def test_queues_and_their_counts_leave_out_testing_items(
    client: httpx.AsyncClient,
) -> None:
    """R. Keller has INCIDENT and the rehearsal assigned, OTHER in the team queue. The home
    page reads the "mine" queue sorted by the next SLA deadline."""
    queues = {q["id"]: q for q in (await client.get("/queues")).json()}
    assert queues["mine"]["count"] == 1
    assert queues["soc-l2"]["count"] == 2
    assert "knots-canary" not in queues
    assert await _ids(client, "/queues/mine/tickets") == {INCIDENT}
    assert await _ids(client, "/queues/soc-l2/tickets") == {INCIDENT, OTHER}
    assert await _ids(client, "/queues/mine/tickets", includeTesting="true") == {
        INCIDENT,
        REHEARSAL,
    }
    assert await _ids(client, "/queues/soc-l2/tickets", tag=DDOS) == {OTHER}
    home = await _ids(client, "/queues/mine/tickets", sort="slaDueAt", order="asc", limit="200")
    assert home == {INCIDENT}


async def test_auditor_queue_counts_leave_out_testing_items(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("aweber")
    queues = {q["id"]: q for q in (await client.get("/queues")).json()}
    assert queues["soc-l2"]["count"] == 2
    assert "knots-canary" not in queues


async def test_search_finds_testing_items_only_with_include_testing(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    for name in ("rkeller", "aweber", "pfrei"):
        caller.use(name)
        hits = (await client.get("/search", params={"q": "canary"})).json()
        assert not {h["id"] for h in hits} & TESTING, name
        assert {h["id"] for h in (await client.get("/search", params={"q": "beacon"})).json()} == {
            OTHER
        }
    caller.use("rkeller")
    hits = (await client.get("/search", params={"q": "canary", "includeTesting": "true"})).json()
    assert {h["id"] for h in hits} == {REHEARSAL}
    caller.use("aweber")
    hits = (await client.get("/search", params={"q": "canary", "includeTesting": "true"})).json()
    assert {h["id"] for h in hits} == TESTING
    by_id = (await client.get("/search", params={"q": REHEARSAL})).json()
    assert not {h["id"] for h in by_id} & TESTING


async def test_requester_view_filters_never_reveal_team_tags(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Jana Meier's request carries the team tag third-party, which she does not see:
    filtering by it neither finds nor drops her request (no oracle)."""
    caller.use("jmeier")
    assert await _ids(client, "/tickets") == {REQUEST}
    assert await _ids(client, "/tickets", excludeTag=THIRD_PARTY) == {REQUEST}
    assert await _ids(client, "/tickets", tag=THIRD_PARTY) == set()
    [item] = (await client.get("/tickets")).json()["items"]
    assert item["tags"] == []


async def test_requester_view_still_hides_testing_by_default(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await tag_as_knots(session, REQUEST, "testing")
    caller.use("jmeier")
    assert await _ids(client, "/tickets") == set()
    assert await _ids(client, "/tickets", includeTesting="true") == {REQUEST}
    assert await _ids(client, "/queues/requested_by_me/tickets") == set()


async def test_every_listed_ticket_carries_its_tags(client: httpx.AsyncClient) -> None:
    response = await client.get("/tickets", params={"includeTesting": "true"})
    tags = {t["id"]: t["tags"] for t in response.json()["items"]}
    assert tags == {INCIDENT: [], OTHER: [DDOS], REHEARSAL: ["testing"]}
