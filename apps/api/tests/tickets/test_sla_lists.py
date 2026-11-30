"""UX-0: the SLA in lists (``slaDueAt`` sort, ``slaStatus`` filter, queue SLA counts) and
the server-rendered ``descriptionHtml``.

Clocks relative to ``NOW`` (Friday 09:00 UTC); the at-risk window is 60 minutes.
"""

from datetime import UTC, datetime, timedelta
from typing import Final

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification, Priority, Role, TicketType
from vibesoar_contracts.platform import Queue
from vibesoar_db.models import Ticket, TicketSlaClock, User
from vibesoar_markdown import render
from vibesoar_policy import CID_MASK

from .conftest import CID_INCIDENT, FW_REQ, INCIDENT, NOW, Caller, make_principal

BREACHED: Final = "SEC-INC-2001"
"""Open clock past due."""
MET_LATE: Final = "SEC-INC-2002"
"""Only clock met after its due time: breached, no open deadline."""
AT_RISK: Final = "SEC-INC-2003"
"""Open clock due in 30 minutes."""
LATER: Final = "SEC-INC-2004"
"""Open clock due tomorrow, another one met in time."""
NO_CLOCK: Final = "SEC-INC-2005"
TIE: Final = "SEC-INC-2006"
"""Same open deadline as ``LATER``: the ID breaks the tie."""
CID_SLA: Final = "SEC-INC-2007"
"""CID with the SLA itself a CID field and an at-risk clock: hidden from rkeller."""
REPORT: Final = "SEC-RPT-2008"
"""Raised by emp1, breached: emp1 reads it in the requester view, without SLA."""

EMP1 = make_principal("emp1", Role.EMPLOYEE)
XSS = (
    "Hello <script>alert(1)</script> **bold** <img src=x onerror=alert(2)> "
    "[link](javascript:alert(3))"
)


def _ticket(ticket_id: str, created_hour: int, **extra: object) -> Ticket:
    ticket_type = TicketType.SECURITY_REPORT if ticket_id.startswith("SEC-RPT") else None
    return Ticket(
        id=ticket_id,
        type=ticket_type or TicketType.INCIDENT,
        title=f"Work item {ticket_id}",
        state="new",
        priority=Priority.HIGH,
        classification=extra.pop("classification", Classification.INTERNAL),
        assignment_group_id="soc-l2",
        created_at=datetime(2026, 10, 29, created_hour, tzinfo=UTC),
        **extra,
    )


def _clock(
    ticket_id: str, name: str, due: timedelta, met: timedelta | None = None
) -> TicketSlaClock:
    return TicketSlaClock(
        ticket_id=ticket_id,
        name=name,
        due_at=NOW + due,
        met_at=None if met is None else NOW + met,
    )


@pytest.fixture
async def clocks(session: AsyncSession) -> None:
    await session.execute(text("SET LOCAL ROLE NONE"))
    session.add(User(id="emp1", display_name="Emp1", roles=["employee"]))
    await session.flush()
    session.add_all(
        [
            _ticket(BREACHED, 1),
            _ticket(MET_LATE, 2),
            _ticket(AT_RISK, 3, description_md=XSS),
            _ticket(LATER, 4),
            _ticket(NO_CLOCK, 5),
            _ticket(TIE, 6),
            _ticket(
                CID_SLA,
                7,
                classification=Classification.CID,
                cid_fields=["sla"],
            ),
            _ticket(REPORT, 8, requester_id="emp1", created_by="emp1", description_md=XSS),
        ]
    )
    await session.flush()
    session.add_all(
        [
            _clock(BREACHED, "containment", -timedelta(hours=2)),
            _clock(MET_LATE, "containment", -timedelta(hours=3), met=-timedelta(hours=1)),
            _clock(AT_RISK, "containment", timedelta(minutes=30)),
            _clock(LATER, "containment", timedelta(hours=-5), met=-timedelta(hours=6)),
            _clock(LATER, "resolution", timedelta(days=1)),
            _clock(TIE, "resolution", timedelta(days=1)),
            _clock(CID_SLA, "containment", timedelta(minutes=10)),
            _clock(REPORT, "analyst-review", -timedelta(hours=1)),
        ]
    )
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))


type Params = list[tuple[str, str | int | float | bool | None]]


async def _page(
    client: httpx.AsyncClient, params: Params, path: str = "/tickets"
) -> dict[str, JsonValue]:
    response = await client.get(path, params=params)
    assert response.status_code == 200, response.text
    body = response.json()
    assert isinstance(body, dict)
    return body


async def _ids(client: httpx.AsyncClient, params: Params, path: str = "/tickets") -> list[str]:
    items = (await _page(client, params, path))["items"]
    assert isinstance(items, list)
    return [str(i["id"]) for i in items if isinstance(i, dict)]


async def _paged(client: httpx.AsyncClient, params: Params) -> list[str]:
    ids: list[str] = []
    cursor: str | None = None
    for _ in range(20):
        body = await _page(
            client, [*params, ("limit", 2), *([("cursor", cursor)] if cursor else [])]
        )
        items = body["items"]
        assert isinstance(items, list)
        ids += [str(i["id"]) for i in items if isinstance(i, dict)]
        cursor = body["nextCursor"] if isinstance(body["nextCursor"], str) else None
        if cursor is None:
            return ids
    raise AssertionError("pagination did not end")


MINE = {BREACHED, MET_LATE, AT_RISK, LATER, NO_CLOCK, TIE, CID_SLA, REPORT, INCIDENT, CID_INCIDENT}


@pytest.mark.usefixtures("clocks")
async def test_sla_sort_orders_by_the_next_open_deadline_nulls_last(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """skaufmann has CID clearance and so sees the CID ticket's SLA. A ticket without an
    open clock (met late, none at all) comes last, by ID."""
    caller.use("skaufmann")
    asc: Params = [("sort", "slaDueAt"), ("order", "asc")]
    expected = [BREACHED, REPORT, CID_SLA, AT_RISK, LATER, TIE]
    ids = await _ids(client, asc)
    assert ids[: len(expected)] == expected
    without_open_clock = ids[len(expected) :]
    assert without_open_clock == sorted(without_open_clock)
    assert MET_LATE in without_open_clock
    assert NO_CLOCK in without_open_clock
    assert await _paged(client, asc) == ids
    desc: Params = [("sort", "slaDueAt"), ("order", "desc")]
    ids_desc = await _ids(client, desc)
    assert ids_desc[:6] == [TIE, LATER, AT_RISK, CID_SLA, REPORT, BREACHED]
    assert ids_desc[6:] == sorted(ids_desc[6:], reverse=True)
    assert await _paged(client, desc) == ids_desc


@pytest.mark.usefixtures("clocks")
async def test_sla_sort_leaves_out_tickets_whose_sla_is_hidden(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """rkeller reads CID_SLA masked and the SLA is a CID field: the sort leaves it out, but
    the list carries it."""
    ids = await _ids(client, [("sort", "slaDueAt"), ("order", "asc"), ("limit", 200)])
    assert CID_SLA not in ids
    assert BREACHED in ids
    assert CID_SLA in await _ids(client, [("limit", 200)])


@pytest.mark.usefixtures("clocks")
async def test_sla_cursor_of_another_sort_is_refused(client: httpx.AsyncClient) -> None:
    body = await _page(client, [("sort", "slaDueAt"), ("limit", 1)])
    cursor = body["nextCursor"]
    assert isinstance(cursor, str)
    response = await client.get("/tickets", params=[("sort", "dueAt"), ("cursor", cursor)])
    assert response.status_code == 422


@pytest.mark.usefixtures("clocks")
@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        (["breached"], {BREACHED, MET_LATE, REPORT}),
        (["at_risk"], {AT_RISK, CID_SLA}),
        (["at_risk", "breached"], {BREACHED, MET_LATE, REPORT, AT_RISK, CID_SLA}),
        (["ok"], {LATER, NO_CLOCK, TIE, INCIDENT, CID_INCIDENT, FW_REQ}),
    ],
)
async def test_sla_status_filter(
    client: httpx.AsyncClient, caller: Caller, statuses: list[str], expected: set[str]
) -> None:
    """GP-009 (decided rule change): skaufmann (SOC) reads every firewall ticket, so the
    request without clocks is "ok" too."""
    caller.use("skaufmann")
    params: Params = [("limit", 200), *(("slaStatus", s) for s in statuses)]
    assert set(await _ids(client, params)) == expected


@pytest.mark.usefixtures("clocks")
async def test_sla_status_filter_never_matches_a_hidden_sla(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """rkeller reads CID_SLA masked (the SLA is a CID field): it is not at risk for him. The
    requester sees her report, but never through its SLA."""
    assert set(await _ids(client, [("slaStatus", "at_risk")])) == {AT_RISK}
    caller.principal = EMP1
    assert await _ids(client, [("status", "all")]) == [REPORT]
    for status in ("breached", "ok", "at_risk"):
        assert await _ids(client, [("slaStatus", status)]) == []
    assert await _ids(client, [("sort", "slaDueAt")]) == []


async def test_sla_status_filter_is_validated(client: httpx.AsyncClient) -> None:
    response = await client.get("/tickets", params=[("slaStatus", "late")])
    assert response.status_code == 422


async def _queues(client: httpx.AsyncClient) -> dict[str, Queue]:
    response = await client.get("/queues")
    assert response.status_code == 200
    return {q["id"]: Queue.model_validate(q) for q in response.json()}


@pytest.mark.usefixtures("clocks")
async def test_queue_sla_counts_follow_the_reader(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """For rkeller CID_SLA counts, but its hidden SLA does not. The counts agree with the
    filtered lists."""
    caller.use("skaufmann")
    team = (await _queues(client))["soc-l2"]
    assert team.count == len(MINE)
    assert (team.sla_counts.at_risk, team.sla_counts.breached) == (2, 3)
    caller.use("rkeller")
    team = (await _queues(client))["soc-l2"]
    assert team.count == len(MINE)
    assert (team.sla_counts.at_risk, team.sla_counts.breached) == (1, 3)
    at_risk = await _ids(
        client, [("slaStatus", "at_risk"), ("limit", 200)], "/queues/soc-l2/tickets"
    )
    assert len(at_risk) == team.sla_counts.at_risk


@pytest.mark.usefixtures("clocks")
async def test_requester_queue_counts_carry_no_sla(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The requester's queue counts her breached report, but no SLA."""
    caller.principal = EMP1
    mine = (await _queues(client))["requested_by_me"]
    assert mine.count == 1
    assert (mine.sla_counts.at_risk, mine.sla_counts.breached) == (0, 0)


@pytest.mark.usefixtures("clocks")
async def test_queue_lists_take_the_sla_filter_and_sort(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("skaufmann")
    path = "/queues/soc-l2/tickets"
    assert set(await _ids(client, [("slaStatus", "breached")], path)) == {
        BREACHED,
        MET_LATE,
        REPORT,
    }
    ids = await _ids(client, [("sort", "slaDueAt"), ("order", "asc")], path)
    assert ids[:2] == [BREACHED, REPORT]


def _html(body: dict[str, JsonValue]) -> str:
    html = body["descriptionHtml"]
    assert isinstance(html, str)
    return html


@pytest.mark.usefixtures("clocks")
async def test_description_html_is_rendered_and_sanitized(client: httpx.AsyncClient) -> None:
    """The script is shown as text, never markup, and the lists carry the HTML too."""
    response = await client.get(f"/tickets/{AT_RISK}")
    assert response.status_code == 200
    html = _html(response.json())
    assert "<strong>bold</strong>" in html
    lowered = html.lower()
    for payload in ("<script", "<img", 'href="javascript', 'javascript:alert(3)"'):
        assert payload not in lowered
    assert "&lt;script&gt;" in html
    assert html == render(XSS)
    items = (await _page(client, [("q", AT_RISK)]))["items"]
    assert isinstance(items, list)
    assert isinstance(items[0], dict)
    assert _html(items[0]) == html


@pytest.mark.usefixtures("clocks")
async def test_description_html_is_masked_with_the_description(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Only skaufmann, with need to know, gets it unmasked."""
    body = (await client.get(f"/tickets/{CID_INCIDENT}")).json()
    assert body["descriptionMd"] == CID_MASK
    assert _html(body) == render(CID_MASK)
    assert "Muster" not in _html(body)
    caller.use("skaufmann")
    body = (await client.get(f"/tickets/{CID_INCIDENT}")).json()
    assert "Muster" in _html(body)


@pytest.mark.usefixtures("clocks")
async def test_requester_gets_description_html_where_she_gets_the_description(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.principal = EMP1
    body = (await client.get(f"/tickets/{REPORT}")).json()
    assert body["descriptionMd"] == XSS
    assert _html(body) == render(XSS)
    assert body["sla"] == []
