"""AN-105: a masked date takes the SLA clocks with it (``DATE_NEIGHBOURS``).

A met clock stops at the transition that met it, so its ``metAt`` is the ``closedAt`` and
bounds the ``updatedAt``. With only a date in ``cidFields``, an uncleared reader of the
``cid`` incident (R. Keller, ``confidential`` clearance) gets ``sla`` withheld (``[]``)
and named; S. Kaufmann (``cid`` clearance, SOC L2) gets every clock, byte for byte as
without the masked date. Lists that sort or filter on the SLA leave the ticket out for the
uncleared reader, as for any masked sort field (AN-085)."""

import json
from datetime import timedelta
from typing import Final

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.tickets import Ticket
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketSlaClock

from .conftest import CID_INCIDENT, Caller
from .masked_support import CLOSED, UPDATED, fill

CLEARED: Final = "skaufmann"
UNCLEARED: Final = "rkeller"
MET: Final = CLOSED - timedelta(minutes=17)
"""The containment clock met earlier than the close: its time is the clock's alone."""
SECRET: Final = MET.strftime("%Y-%m-%dT%H:%M")
DATES: Final = ["updatedAt", "closedAt"]


async def _with_met_clock(session: AsyncSession, cid_fields: list[str]) -> None:
    await fill(session, cid_fields, closed=True)
    session.add(
        TicketSlaClock(
            ticket_id=CID_INCIDENT,
            name="containment",
            due_at=MET + timedelta(hours=1),
            met_at=MET,
            breached=False,
        )
    )
    await session.flush()


async def _set_cid_fields(session: AsyncSession, names: list[str]) -> None:
    """Only ``cidFields`` changes: ``tickets_track_changes`` keeps an ``updatedAt`` the
    writer changes, so it is moved away and back."""
    await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    for updated in (UPDATED + timedelta(seconds=1), UPDATED):
        await session.execute(
            update(TicketRow)
            .where(TicketRow.id == CID_INCIDENT)
            .values(cid_fields=names, updated_at=updated)
        )
    await session.flush()


async def _read(client: httpx.AsyncClient, caller: Caller, name: str) -> httpx.Response:
    caller.use(name)
    response = await client.get(f"/tickets/{CID_INCIDENT}")
    assert response.status_code == 200, response.text
    Ticket.model_validate(response.json())
    return response


def _listed(value: JsonValue) -> list[JsonValue]:
    assert isinstance(value, list), value
    return value


@pytest.mark.parametrize("dates", [["updatedAt"], ["closedAt"], DATES])
@pytest.mark.parametrize("cleared", [False, True], ids=["uncleared", "cleared"])
async def test_the_sla_follows_a_masked_date(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    dates: list[str],
    *,
    cleared: bool,
) -> None:
    await _with_met_clock(session, dates)
    body = (await _read(client, caller, CLEARED if cleared else UNCLEARED)).json()
    masked = _listed(body["maskedFields"])
    if cleared:
        assert masked == []
        clocks = _listed(body["sla"])
        assert {c["name"] for c in clocks if isinstance(c, dict)} == {"containment", "resolution"}
        assert SECRET in json.dumps(body["sla"])
    else:
        assert "sla" in masked
        assert body["sla"] == []
        assert SECRET not in json.dumps(body)


async def test_the_cleared_reader_gets_the_ticket_as_without_the_masked_date(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _with_met_clock(session, DATES)
    masked = (await _read(client, caller, CLEARED)).json()
    await _set_cid_fields(session, [])
    plain = (await _read(client, caller, CLEARED)).json()
    assert {k: v for k, v in masked.items() if k != "cidFields"} == {
        k: v for k, v in plain.items() if k != "cidFields"
    }


async def test_without_a_masked_date_the_uncleared_reader_keeps_the_sla(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _with_met_clock(session, ["priority"])
    body = (await _read(client, caller, UNCLEARED)).json()
    assert "sla" not in _listed(body["maskedFields"])
    assert len(_listed(body["sla"])) == 2


async def _listed_ids(client: httpx.AsyncClient, **params: str) -> list[str]:
    response = await client.get("/tickets", params={"status": "all", **params})
    assert response.status_code == 200, response.text
    return [str(item["id"]) for item in response.json()["items"]]


@pytest.mark.parametrize(
    "params",
    [{"sort": "slaDueAt"}, {"slaStatus": "ok"}],
    ids=["sort-slaDueAt", "filter-slaStatus"],
)
@pytest.mark.parametrize("cleared", [False, True], ids=["uncleared", "cleared"])
async def test_a_list_on_the_sla_leaves_the_ticket_out_for_the_uncleared_reader(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    params: dict[str, str],
    *,
    cleared: bool,
) -> None:
    await _with_met_clock(session, ["closedAt"])
    caller.use(CLEARED if cleared else UNCLEARED)
    assert (CID_INCIDENT in await _listed_ids(client, **params)) == cleared
