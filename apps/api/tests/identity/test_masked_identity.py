"""AN-107: identity answers what cannot be masked only to a reader who reads it unmasked.

- A membership's approvals carry the approvers' notes and when they decided, a moment of
  the request ticket's dates: on a ``cid`` request a masked reader gets none, as
  ``getEntityProvenance`` decides (``readable_unmasked``); the request ticket id stays.
- The identity runs of a ticket carry run parameters, results and approval notes: they
  answer exactly as the generic ``listActionRuns`` does, 404 for a masked read.
"""

from typing import Final

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import Classification, Role

from .conftest import INCIDENT, JANA, JANA_GROUPS, PRINCIPALS, Caller, make_principal

ADVISORY: Final = "gg-zh-client-advisory"
REQUEST: Final = JANA_GROUPS[ADVISORY]
IAM_CLEARED: Final = make_principal(
    "lhofer", Role.ANALYST_L1, groups=("iam",), clearance=Classification.CID
)
SOC_CLEARED: Final = make_principal(
    "skaufmann", Role.INCIDENT_RESPONDER, groups=("soc-l2",), clearance=Classification.CID
)
AUDITOR: Final = PRINCIPALS["aweber"]


async def _make_cid(session: AsyncSession, ticket_id: str) -> None:
    await session.execute(text("RESET ROLE"))
    await session.execute(
        text("UPDATE tickets SET classification = 'cid' WHERE id = :i"), {"i": ticket_id}
    )
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def _approvals(client: httpx.AsyncClient) -> dict[str, list[object]]:
    response = await client.get(f"/identity/users/{JANA}")
    assert response.status_code == 200, response.text
    return {
        m["groupId"]: m["provenance"]["approvals"]
        for m in response.json()["memberships"]
        if m["provenance"]["requestTicketId"] == JANA_GROUPS[m["groupId"]]
    }


async def test_a_masked_reader_gets_no_approvals_of_a_cid_request(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.principal = IAM_CLEARED
    before = await _approvals(client)
    await _make_cid(session, REQUEST)
    caller.principal = AUDITOR
    masked = await _approvals(client)

    assert masked[ADVISORY] == []
    assert before[ADVISORY]
    assert {g: a for g, a in masked.items() if g != ADVISORY} == {
        g: a for g, a in before.items() if g != ADVISORY
    }


async def test_a_cleared_reader_keeps_the_approvals_of_a_cid_request(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.principal = IAM_CLEARED
    before = await _approvals(client)
    await _make_cid(session, REQUEST)

    assert await _approvals(client) == before


READERS: Final = {"cleared": (SOC_CLEARED, 200), "masked": (AUDITOR, 404)}


@pytest.mark.parametrize("reader", list(READERS))
async def test_identity_runs_answer_as_the_generic_run_list(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, reader: str
) -> None:
    caller.use("avogel")
    removal = await client.post(
        "/identity/temporary-removals",
        json={"ticketId": INCIDENT, "userId": JANA, "groupIds": [ADVISORY], "reason": "x"},
    )
    assert removal.status_code in {200, 201, 202}, removal.text
    await _make_cid(session, INCIDENT)
    principal: Principal
    principal, expected = READERS[reader]
    caller.principal = principal
    identity = await client.get(f"/identity/tickets/{INCIDENT}/action-runs")
    generic = await client.get(f"/tickets/{INCIDENT}/action-runs")

    assert (identity.status_code, generic.status_code) == (expected, expected)
    if expected == 404:
        assert identity.json() == generic.json()


async def test_the_entity_provenance_already_gives_a_masked_reader_no_approvals(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Row 7 of AN-107's design: kept as it is, ``getEntityProvenance`` decides with
    ``readable_unmasked`` since bug 3; the request ticket id stays."""
    route = f"/entities/group:{ADVISORY}:member:{JANA}/provenance"
    await _make_cid(session, REQUEST)
    caller.principal = IAM_CLEARED
    cleared = await client.get(route)
    caller.principal = AUDITOR
    masked = await client.get(route)

    assert cleared.status_code == masked.status_code == 200
    assert cleared.json()["approvals"]
    assert masked.json()["approvals"] == []
    assert masked.json()["requestTicketId"] == REQUEST
