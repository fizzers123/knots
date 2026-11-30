"""AN-107 row 4: an exception's ``approvedAt`` is the ``updatedAt`` of its approval, and it
stays as it is, because ``getExceptionDetails`` already answers a masked reader 404.

SEC-EXC-48600 is reclassified ``cid`` with its dates in ``cidFields``. Internal audit reads
the work item masked but gets no details at all, so no ``approvedAt``; the GRC analyst who
works it, cleared ``cid``, reads them as before.
"""

from typing import Final

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.ticket_details import ExceptionDetails

from .conftest import EXCEPTION, PRINCIPALS, Caller, make_principal

GRC_CLEARED: Final = make_principal(
    "agrc", Role.ANALYST_L2, groups=("grc", "vuln-mgmt"), clearance=Classification.CID
)


async def _cid_dates(session: AsyncSession) -> None:
    await session.execute(text("RESET ROLE"))
    await session.execute(
        text(
            "UPDATE tickets SET classification = 'cid', cid_fields = :f, updated_at = updated_at "
            "WHERE id = :i"
        ),
        {"f": ["updatedAt", "closedAt"], "i": EXCEPTION},
    )
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def test_a_masked_reader_gets_no_exception_details(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.principal = GRC_CLEARED
    before = await client.get(f"/exceptions/{EXCEPTION}")
    assert before.status_code == 200, before.text
    approved = ExceptionDetails.model_validate(before.json()).approved_at
    assert approved is not None
    await _cid_dates(session)

    cleared = await client.get(f"/exceptions/{EXCEPTION}")
    caller.principal = PRINCIPALS["aweber"]
    ticket = await client.get(f"/tickets/{EXCEPTION}")
    masked = await client.get(f"/exceptions/{EXCEPTION}")

    assert cleared.text == before.text
    assert ticket.status_code == 200
    assert "updatedAt" in ticket.json()["maskedFields"]
    assert masked.status_code == 404
    assert approved.strftime("%Y-%m-%dT%H:%M") not in masked.text
