"""AN-107: a lineage withholds its times where its work item's dates are masked.

SEC-INC-48213 is reclassified ``cid`` with ``updatedAt`` or ``closedAt`` in its
``cidFields``. Attaching an alert moved its ``updatedAt`` in the same instant, so the
alerts', signals', items', decisions' and sections' times would give the masked date
away. Internal audit (aweber) and a responder who reads the work item by a plain read
grant (granted) read it masked: every time withheld and named, no raw item to open, and
the raw view answers 404 as for a signal that is not linked. S. Kaufmann works it with
``cid`` clearance: cleared, the answer of before.
"""

from typing import Final

import httpx
import pytest
import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.layers import BronzeLineage, Lineage

from .conftest import INCIDENT, Caller, by_key, outbox

UNCLEARED: Final = ("aweber", "granted")
DATES: Final = (["updatedAt"], ["closedAt"])


async def _reclassify(session: AsyncSession, cid_fields: list[str]) -> None:
    await session.execute(text("RESET ROLE"))
    await session.execute(
        text("UPDATE tickets SET classification = 'cid', cid_fields = :f WHERE id = :i"),
        {"f": cid_fields, "i": INCIDENT},
    )
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def _lineage(client: httpx.AsyncClient) -> tuple[Lineage, dict[str, JsonValue]]:
    response = await client.get(f"/tickets/{INCIDENT}/lineage")
    assert response.status_code == 200, response.text
    body: dict[str, JsonValue] = response.json()
    return Lineage.model_validate(body), body


def _minutes(found: Lineage) -> set[str]:
    """Every time of the lineage but the read's own, to the minute."""
    bronze: list[BronzeLineage] = [
        *(s.bronze for s in found.signals),
        *(a.bronze for a in found.alerts),
    ]
    times = [
        *(t for s in found.signals for t in (s.received_at, s.observed_at)),
        *(b.retained_until for b in bronze),
        *(
            t
            for b in bronze
            if b.item is not None
            for t in (b.item.received_at, b.item.occurred_at, b.item.held_at)
        ),
        *(a.attached_at for a in found.alerts),
        *(d.decided_at for d in found.decisions),
        *(c.fetched_at for c in found.context),
    ]
    return {t.strftime("%Y-%m-%dT%H:%M") for t in times if t is not None}


def _without_read_time(body: dict[str, JsonValue]) -> str:
    return repr({k: v for k, v in body.items() if k != "generatedAt"})


@pytest.mark.parametrize("dates", DATES, ids=str)
@pytest.mark.parametrize("who", UNCLEARED)
async def test_an_uncleared_reader_gets_no_time_of_the_lineage(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    who: str,
    dates: list[str],
) -> None:
    caller.use("skaufmann")
    cleared, cleared_body = await _lineage(client)
    secrets = _minutes(cleared)
    assert cleared.alerts
    assert cleared.decisions
    assert cleared.context
    assert secrets
    await _reclassify(session, dates)
    caller.use(who)
    reads = len(await outbox(session, "ticket.read"))
    with structlog.testing.capture_logs() as logs:
        found, body = await _lineage(client)

    assert set(found.masked_fields) == _timed_paths(cleared_body)
    assert _minutes(found) == set()
    assert not any(s.raw_viewable for s in found.signals)
    assert [s.signal_id for s in found.signals] == [s.signal_id for s in cleared.signals]
    assert [s.bronze.state for s in found.signals] == [s.bronze.state for s in cleared.signals]
    shown = _without_read_time(body)
    events = (await outbox(session, "ticket.read"))[reads:]
    assert events, "a cid work item's lineage is an audited read"
    for secret in secrets:
        assert secret not in shown
        assert secret not in repr(logs)
        assert all(secret not in repr(e.payload) for e in events)


TIME_SUFFIXES: Final = ("At", "Until")
READ_TIME: Final = "generatedAt"


def _timed_paths(value: JsonValue, path: str = "") -> set[str]:
    """The dotted paths (lists without an index) of every time that holds a value, but the
    read's own: what an uncleared reader's ``maskedFields`` must name."""
    if isinstance(value, list):
        return {p for child in value for p in _timed_paths(child, path)}
    if not isinstance(value, dict):
        return set()
    found: set[str] = set()
    for key, child in value.items():
        named = f"{path}.{key}" if path else key
        if key.endswith(TIME_SUFFIXES) and key != READ_TIME and child is not None:
            found.add(named)
        found |= _timed_paths(child, named)
    return found


@pytest.mark.parametrize("dates", DATES, ids=str)
async def test_a_cleared_reader_sees_every_time_as_before(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, dates: list[str]
) -> None:
    caller.use("skaufmann")
    await _reclassify(session, [])
    _, before = await _lineage(client)
    await _reclassify(session, dates)
    found, after = await _lineage(client)

    assert after == before
    assert found.masked_fields == []


@pytest.mark.parametrize("dates", DATES, ids=str)
async def test_the_raw_view_answers_404_like_an_unlinked_signal(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, dates: list[str]
) -> None:
    """The responder reads the cid work item by a plain grant: without masked dates the
    raw item is shown with every value masked; with them, 404, before any row is read, so
    no ``bronze.raw_viewed`` record is written."""
    caller.use("granted")
    signal = by_key("sealed").id
    await _reclassify(session, [])
    shown = await client.get(f"/signals/{signal}/raw")
    assert shown.status_code == 200, shown.text
    await _reclassify(session, dates)
    viewed = len(await outbox(session, "bronze.raw_viewed"))
    hidden = await client.get(f"/signals/{signal}/raw")
    unlinked = await client.get(f"/signals/{by_key('unlinked').id}/raw")

    assert hidden.status_code == 404
    assert hidden.json() == unlinked.json()
    assert len(await outbox(session, "bronze.raw_viewed")) == viewed
