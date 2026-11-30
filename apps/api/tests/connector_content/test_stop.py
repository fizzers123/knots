"""The emergency stop and resume (K18): any platform admin or SOC lead stops at once with
a reason, one activation row, a banner; resuming needs a second person."""

from datetime import timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from .conftest import Caller, outbox_count, outbox_since
from .helpers import XDR


async def _stop(client: httpx.AsyncClient, reason: str = "suspected tampering") -> httpx.Response:
    return await client.post(f"/connectors/{XDR}/emergency-stop", json={"reason": reason})


async def test_a_soc_lead_stops_and_another_person_resumes(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """The activations answer "was it stopped at that time" for internal audit."""
    for who in ("lmeier", "aweber", "sbrunner"):
        caller.use(who)
        assert (await _stop(client)).status_code == 403, who
    caller.use("pfrei")
    before = await outbox_count(session)
    stopped = await _stop(client)
    assert stopped.status_code == 200, stopped.text
    state = stopped.json()["stopped"]
    assert state["stoppedBy"] == "pfrei"
    [event] = await outbox_since(session, before)
    assert event.event_type == "connector.emergency_stopped"
    assert event.payload["banner"] is True
    again = await _stop(client)
    assert again.status_code == 409
    assert again.json()["details"]["reason"] == "already_stopped"

    body = {"stopActivationId": state["activationId"], "reason": "the product is fine"}
    same = await client.post(f"/connectors/{XDR}/resume", json=body)
    assert same.status_code == 403
    assert same.json()["details"]["reason"] == "same_person"
    caller.use("pkeller")
    wrong = await client.post(
        f"/connectors/{XDR}/resume",
        json={"stopActivationId": "00000000-0000-0000-0000-000000000001", "reason": "x"},
    )
    assert wrong.status_code == 409
    assert wrong.json()["details"]["reason"] == "stop_mismatch"
    caller.later(minutes=5)
    resumed = await client.post(f"/connectors/{XDR}/resume", json=body)
    assert resumed.status_code == 200, resumed.text
    assert resumed.json()["stopped"] is None

    caller.use("aweber")
    during = await client.get(
        f"/connectors/{XDR}/as-of", params={"at": (caller.now - timedelta(minutes=1)).isoformat()}
    )
    assert during.status_code == 200, during.text
    assert (during.json()["stopped"], during.json()["version"]) == (True, 1)
    after = await client.get(f"/connectors/{XDR}/as-of", params={"at": caller.now.isoformat()})
    assert after.json()["stopped"] is False


async def test_resume_without_a_stop_is_refused(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("admin1")
    response = await client.post(
        f"/connectors/{XDR}/resume",
        json={"stopActivationId": "00000000-0000-0000-0000-000000000001", "reason": "x"},
    )
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "not_stopped"
