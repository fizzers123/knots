"""listSignals and getSignal: linked signals follow their ticket, unlinked ones need the
policy, and nobody gets unlinked signals by setting the session flag themselves."""

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import OutboxEvent

from .conftest import CID_INCIDENT, FW_REQ, INCIDENT, SIGNALS, Caller, by_key


async def _keys(client: httpx.AsyncClient, query: str = "") -> set[str]:
    response = await client.get(f"/signals{query}")
    assert response.status_code == 200, response.text
    ids = {item["id"] for item in response.json()["items"]}
    return {s.key for s in SIGNALS if s.id in ids}


async def test_an_analyst_sees_linked_and_unlinked_signals_within_clearance(
    client: httpx.AsyncClient,
) -> None:
    """rkeller: analyst_l2 in SOC L2, cleared for confidential. GP-009 (a decided rule
    change): "request" is linked to FW-REQ-31402, which every SOC role reads."""
    assert await _keys(client) == {
        "request",
        "linked",
        "unlinked",
        "unlinked-conf",
        "suppressed",
        "old",
        "dlp-conf",
    }


async def test_unlinked_signals_need_a_detection_team(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """lmeier is an analyst too, but in Network Security (capability firewall_policy): she
    sees the linked signal of her own team's request only."""
    caller.use("lmeier")
    assert await _keys(client) == {"request"}
    assert (await client.get(f"/signals/{by_key('unlinked').id}")).status_code == 404


async def test_a_cid_cleared_responder_also_sees_cid_signals_and_each_read_is_audited(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Every cid signal is audited, and the confidential one of the DLP gateway."""
    caller.use("skaufmann")
    assert {"unlinked-cid", "linked-cid"} <= await _keys(client)
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    events = list(
        await session.scalars(select(OutboxEvent).where(OutboxEvent.event_type == "signal.read"))
    )
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    assert {e.aggregate_id for e in events} == {
        by_key("unlinked-cid").id,
        by_key("linked-cid").id,
        by_key("dlp-conf").id,
    }
    assert all(e.actor_id == "skaufmann" and e.aggregate_type == "signal" for e in events)
    linked = next(e for e in events if e.aggregate_id == by_key("linked-cid").id)
    assert linked.payload["ticketId"] == CID_INCIDENT
    assert "title" not in linked.payload


async def test_an_auditor_sees_linked_signals_only(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("aweber")
    assert await _keys(client) == {"linked", "request", "linked-cid"}


async def test_an_approver_sees_signals_of_what_waits_for_them(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("msteiner")
    assert await _keys(client) == {"request"}


@pytest.mark.parametrize("name", ["aweber", "msteiner"])
async def test_setting_the_flag_yourself_reveals_no_unlinked_signal(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, name: str
) -> None:
    """The connection carries the flag for the whole session (not just this transaction)."""
    caller.use(name)
    await session.execute(text("SELECT set_config('vibesoar.unlinked_signals', 'on', false)"))
    keys = await _keys(client)
    assert not keys & {"unlinked", "unlinked-conf", "unlinked-cid", "suppressed", "old", "dlp-conf"}
    for key in ("unlinked", "unlinked-cid"):
        response = await client.get(f"/signals/{by_key(key).id}")
        assert response.status_code == 404


async def test_the_flag_cannot_be_passed_as_a_parameter(client: httpx.AsyncClient) -> None:
    response = await client.get("/signals?unlinkedSignals=on")
    assert response.status_code == 422


@pytest.mark.parametrize("name", ["tadmin", "jmeier"])
async def test_platform_admins_and_employees_read_no_signal(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, name: str
) -> None:
    caller.use(name)
    await session.execute(text("SELECT set_config('vibesoar.unlinked_signals', 'on', false)"))
    assert (await client.get("/signals")).status_code == 403
    assert (await client.get(f"/signals/{by_key('unlinked').id}")).status_code == 403
    assert (await client.get(f"/signals/{by_key('linked').id}")).status_code == 403


async def test_get_signal(client: httpx.AsyncClient, caller: Caller) -> None:
    """A signal above the analyst's clearance answers as if it did not exist."""
    response = await client.get(f"/signals/{by_key('linked').id}")
    assert response.status_code == 200
    body = response.json()
    assert body["ticketId"] == INCIDENT
    assert body["disposition"] == "correlated"
    assert body["sourceId"] == "defender-xdr"
    assert body["entityRefs"] == ["device:laptop-zh-0412"]
    assert (await client.get(f"/signals/{by_key('unlinked-cid').id}")).status_code == 404
    assert (await client.get(f"/signals/{by_key('linked-cid').id}")).status_code == 404
    unknown = "00000000-0000-4000-8000-000000000000"
    assert (await client.get(f"/signals/{unknown}")).status_code == 404
    assert (await client.get("/signals/not-a-uuid")).status_code == 422


async def test_filters_and_pagination(client: httpx.AsyncClient) -> None:
    """GP-009: the SOC reads the firewall request's signal; the cid incident is above the
    analyst's clearance."""
    assert await _keys(client, "?sourceId=fortianalyzer") == {"suppressed", "old"}
    assert await _keys(client, "?disposition=new") == {"unlinked", "unlinked-conf", "dlp-conf"}
    assert await _keys(client, f"?ticketId={INCIDENT}") == {"linked"}
    assert await _keys(client, f"?ticketId={FW_REQ}") == {"request"}
    assert await _keys(client, f"?ticketId={CID_INCIDENT}") == set()
    assert await _keys(client, "?receivedFrom=2026-10-30T08:00:00Z") == {
        "linked",
        "unlinked",
        "unlinked-conf",
        "suppressed",
        "dlp-conf",
    }
    seen: list[str] = []
    cursor = ""
    for _ in range(5):
        response = await client.get(f"/signals?limit=2{cursor}")
        assert response.status_code == 200
        page = response.json()
        seen += [item["id"] for item in page["items"]]
        if page.get("nextCursor") is None:
            break
        cursor = f"&cursor={page['nextCursor']}"
    newest_first = sorted(
        (
            s
            for s in SIGNALS
            if s.key
            in {"request", "linked", "unlinked", "unlinked-conf", "suppressed", "old", "dlp-conf"}
        ),
        key=lambda s: s.received_at,
        reverse=True,
    )
    assert seen == [s.id for s in newest_first]
    assert (await client.get("/signals?cursor=bogus")).status_code == 422
    assert (await client.get("/signals?limit=500")).status_code == 422
    assert (
        await client.get(
            "/signals?receivedFrom=2026-10-30T10:00:00Z&receivedTo=2026-10-30T09:00:00Z"
        )
    ).status_code == 422


async def test_listing_signals_is_rate_limited(client: httpx.AsyncClient) -> None:
    codes = [(await client.get("/signals?limit=1")).status_code for _ in range(61)]
    assert codes[:60] == [200] * 60
    assert codes[60] == 429
