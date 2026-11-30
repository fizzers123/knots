"""AN-022: a hold over a case holds its trigger, never the other way (the case's entry in
``legal_holds.collect.LINK_SOURCES``); the case shows its holds; every read of a case is one
``insider.case_read``, and a reveal holder's read one more ``insider.subject_read``."""

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from .conftest import DLP, REASON, Caller, frozen_now, open_case, outbox_count, outbox_since, world

HOLD_REASON = "Legal ordered the evidence of the DLP incident and the case to be kept."


async def _hold(client: httpx.AsyncClient, caller: Caller, tickets: list[str]) -> dict[str, object]:
    caller.use("ylang")
    ordered = await client.post(
        "/legal-holds",
        json={"legalReference": "LH-2026-019", "reason": HOLD_REASON, "ticketIds": tickets},
    )
    assert ordered.status_code == 201, ordered.text
    body = ordered.json()
    assert isinstance(body, dict)
    return body


async def test_a_hold_over_the_case_holds_its_trigger_never_the_reverse(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        case_id = (await open_case(client, caller)).json()["ticketId"]
        over_case = await _hold(client, caller, [case_id])
        assert over_case["ticketIds"] == sorted([case_id, DLP])
        over_incident = await _hold(client, caller, [DLP])
        held = over_incident["ticketIds"]
        assert isinstance(held, list)
        assert case_id not in held
        caller.use("pfrei")
        case = (await client.get(f"/insider-cases/{case_id}")).json()
        assert case["legalHoldIds"] == [over_case["id"]]


async def test_every_read_is_audited_and_a_reveal_holder_reads_twice_over(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.now = frozen_now()
    with world():
        case_id = (await open_case(client, caller)).json()["ticketId"]
        for path in ("", "/activity", "/evidence"):
            before = await outbox_count(session)
            assert (await client.get(f"/insider-cases/{case_id}{path}")).status_code == 200
            kinds = [e.event_type for e in await outbox_since(session, before)]
            assert kinds == ["insider.case_read"], path
        before = await outbox_count(session)
        assert (await client.get(f"/insider-cases/{case_id}/stub")).status_code == 200
        assert await outbox_since(session, before) == [], "a stub is no read of the case"

        reveal = await client.post(
            f"/insider-cases/{case_id}/reveals", json={"reason": REASON, "readers": []}
        )
        reveal_id = reveal.json()["id"]
        for who in ("hbaer", "ylang"):
            caller.use(who)
            decided = await client.post(
                f"/insider-cases/{case_id}/reveals/{reveal_id}/decision",
                json={"decision": "approve"},
            )
            assert decided.status_code == 200, decided.text
        caller.use("pfrei")
        for path in ("", "/activity", "/evidence"):
            before = await outbox_count(session)
            assert (await client.get(f"/insider-cases/{case_id}{path}")).status_code == 200
            kinds = [e.event_type for e in await outbox_since(session, before)]
            assert kinds == ["insider.case_read", "insider.subject_read"], path
            assert all("u10227" not in str(e.payload) for e in await outbox_since(session, before))
