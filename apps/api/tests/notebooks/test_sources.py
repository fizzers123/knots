"""The emergency stop of a source and its resume (K18) through the notebook routes, with
the connector routes' refusals (``connector_content/test_stop.py``): one stop stops every
request of the source, the connector definition's too."""

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from .conftest import JUSTIFICATION, Caller, outbox_count, outbox_since, records_and_notes
from .content import INTAKE
from .helpers import nb, sync

STOP = "/capabilities/detection/sources/defender-xdr/stop"
RESUME = "/capabilities/detection/sources/defender-xdr/resume"


def _reason(response: httpx.Response) -> str:
    reason = response.json()["details"]["reason"]
    assert isinstance(reason, str)
    return reason


async def test_stop_and_resume(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    """The same stop is the connector definition's: one stop per source."""
    await sync(client)
    caller.use("lmeier")
    assert (await client.post(STOP, json={"justification": JUSTIFICATION})).status_code == 403
    caller.use("aweber")
    assert (await client.post(STOP, json={"justification": JUSTIFICATION})).status_code == 403
    caller.use("pfrei")
    short = await client.post(STOP, json={"justification": "now"})
    assert short.status_code == 422
    before = await outbox_count(session)
    stopped = await client.post(STOP, json={"justification": JUSTIFICATION})
    assert stopped.status_code == 200, stopped.text
    body = stopped.json()
    assert (body["stopped"], body["stop"]["stoppedBy"]) == (True, "pfrei")
    events = await outbox_since(session, before)
    assert await records_and_notes(session, events) == [("source.stopped", 0, 1)]
    assert events[0].payload["justification"] == JUSTIFICATION
    caller.use("admin1")
    definitions = (await client.get("/connectors/definitions")).json()
    xdr = next(d for d in definitions if d["connectorId"] == "defender-xdr")
    assert xdr["stopped"]["activationId"] == body["stop"]["activationId"]
    assert (await client.get(nb(INTAKE))).json()["stopped"] is True
    caller.use("pkeller")
    twice = await client.post(STOP, json={"justification": JUSTIFICATION})
    assert (twice.status_code, _reason(twice)) == (409, "already_stopped")
    caller.use("pfrei")
    own = await client.post(
        RESUME,
        json={"stopActivationId": body["stop"]["activationId"], "justification": JUSTIFICATION},
    )
    assert (own.status_code, _reason(own)) == (403, "same_person")
    caller.use("pkeller")
    other = await client.post(
        RESUME,
        json={
            "stopActivationId": "00000000-0000-4000-8000-000000000000",
            "justification": JUSTIFICATION,
        },
    )
    assert (other.status_code, _reason(other)) == (409, "stop_mismatch")
    resumed = await client.post(
        RESUME,
        json={"stopActivationId": body["stop"]["activationId"], "justification": JUSTIFICATION},
    )
    assert resumed.status_code == 200, resumed.text
    assert resumed.json()["stopped"] is False
    again = await client.post(
        RESUME,
        json={"stopActivationId": body["stop"]["activationId"], "justification": JUSTIFICATION},
    )
    assert (again.status_code, _reason(again)) == (409, "not_stopped")


async def test_a_source_the_capability_does_not_hold(
    client: httpx.AsyncClient, caller: Caller, legacy: list[str]
) -> None:
    caller.use("pfrei")
    unknown = await client.post(
        "/capabilities/detection/sources/unknown-edr/stop", json={"justification": JUSTIFICATION}
    )
    assert unknown.status_code == 404
    elsewhere = await client.post(
        "/capabilities/identity/sources/defender-xdr/stop", json={"justification": JUSTIFICATION}
    )
    assert elsewhere.status_code == 404


async def test_nothing_in_prod_nothing_to_stop(client: httpx.AsyncClient, caller: Caller) -> None:
    """After the sync there are notebooks, but no version in PROD and no connector
    definition."""
    await sync(client)
    caller.use("pfrei")
    response = await client.post(STOP, json={"justification": JUSTIFICATION})
    assert (response.status_code, _reason(response)) == (409, "not_in_prod")
