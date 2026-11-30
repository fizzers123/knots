"""AN-060: the register's filters run on the server, paged by cursor.

The controller, open or closed, the state, the period of awareness, a regime decided as
applying, the rating of the current revision (or none) and reported or not are SQL
conditions: a filtered page never loads the breaches it leaves out (the statement count
does not grow with them). ``deadline`` is decided per breach from the register entry, by
AN-059's rule (a clock not required is neither overdue nor late), in bounded batches with
a cursor that goes on. Everything is fictional.
"""

from datetime import datetime, timedelta

import httpx
import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.breaches import register
from vibesoar_api.breaches.records import Breach
from vibesoar_api.kernel.principal import Principal
from vibesoar_compliance import Catalog
from vibesoar_contracts.breaches import BreachRegisterEntry

from . import helpers as h
from .conftest import NOW, Caller, outbox_count, outbox_since
from .test_closure import fadp_reported
from .test_no_notice_clocks import NOT_NEEDED

type Params = dict[str, str | int | bool]


async def ids(client: httpx.AsyncClient, params: Params) -> set[str]:
    response = await client.get("/breaches/register", params=params)
    assert response.status_code == 200, (params, response.text)
    return {i["ticketId"] for i in response.json()["items"]}


async def test_the_sql_filters_choose_the_breaches(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    signed = (await h.signed_off_breach(client, caller)).ticket_id
    reported = await fadp_reported(client, caller, {"subjectInformationNeeded": "yes"})
    fresh = await h.create(client, caller)
    eu = await h.create(client, caller, by="dpo-eu-1", controller="eu-subsidiary", parent=None)
    caller.use("dpo-ch-1")
    assert await ids(client, {}) == {signed, reported, fresh}
    assert await ids(client, {"state": "notifying"}) == {reported}
    assert await ids(client, {"state": "new"}) == {fresh}
    assert await ids(client, {"regimeId": "fadp-art24"}) == {reported}
    assert await ids(client, {"regimeId": "gdpr-art33"}) == set(), "decided as not applying"
    assert await ids(client, {"reported": True}) == {reported}
    assert await ids(client, {"reported": False}) == {signed, fresh}
    assert await ids(client, {"riskRating": "high"}) == {signed, reported}
    assert await ids(client, {"riskRating": "none"}) == {fresh}
    assert await ids(client, {"riskRating": "unlikely"}) == set()
    aware = h.AWARE.isoformat()
    assert await ids(client, {"discoveredFrom": aware}) == {signed, reported, fresh}
    assert await ids(client, {"discoveredTo": aware}) == set(), "the end is exclusive"
    later = (h.AWARE + timedelta(seconds=1)).isoformat()
    assert await ids(client, {"discoveredFrom": later}) == set()
    assert await ids(client, {"state": "notifying", "riskRating": "high", "reported": True}) == {
        reported
    }
    caller.use("aweber")
    assert await ids(client, {"state": "new"}) == {fresh, eu}
    assert await ids(client, {"state": "new", "controllerId": "eu-subsidiary"}) == {eu}

    caller.use("dpo-ch-1")
    before = await outbox_count(session)
    assert await ids(client, {"state": "notifying", "deadline": "late"}) == set()
    (record,) = await outbox_since(session, before)
    assert record.event_type == "breach_register.read"
    assert record.payload["filters"] == {"state": "notifying", "deadline": "late"}


@pytest.mark.parametrize(
    "params",
    [
        {"state": "in_progress"},
        {"deadline": "missed"},
        {"riskRating": "medium"},
        {"discoveredFrom": "2026-10-28T00:00:00Z", "discoveredTo": "2026-10-27T00:00:00Z"},
        {"discoveredFrom": "2026-10-28T00:00:00"},
    ],
)
async def test_a_filter_outside_the_vocabulary_is_refused(
    client: httpx.AsyncClient, caller: Caller, params: Params
) -> None:
    caller.use("dpo-ch-1")
    response = await client.get("/breaches/register", params=params)
    assert response.status_code == 422, (params, response.text)


async def test_overdue_is_the_action_list_and_late_the_audit_list(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """``open``: the FADP report submitted on time, the persons to be informed and no
    notice sent, so the data-subject clock runs out. ``met_late``: the report submitted 80
    hours after awareness, the persons not informed (a dispensation): its clock is not
    required. Long after both: ``open`` is overdue and late; ``met_late`` is late only."""
    open_ = await fadp_reported(client, caller, {"subjectInformationNeeded": "yes"})
    caller.now = h.AWARE + timedelta(hours=80)
    met_late = await fadp_reported(client, caller, NOT_NEEDED)
    caller.now = h.AWARE + timedelta(hours=200)
    caller.use("dpo-ch-1")
    assert await ids(client, {"deadline": "overdue"}) == {open_}
    assert await ids(client, {"deadline": "late"}) == {open_, met_late}
    response = await client.get("/breaches/register", params={"deadline": "late"})
    entries = [BreachRegisterEntry.model_validate(i) for i in response.json()["items"]]
    (dispensed,) = [e for e in entries if e.ticket_id == met_late]
    for obligation in dispensed.obligations:
        for deadline in obligation.deadlines:
            if deadline.not_required is not None:
                assert deadline.late is False
            elif deadline.rule_id == "report":
                assert (deadline.met_at is not None, deadline.late) == (True, True)
    assert h.AWARE + timedelta(hours=72) > NOW, "at NOW, no clock is past due"
    caller.now = NOW
    assert await ids(client, {"deadline": "overdue"}) == set()
    assert await ids(client, {"deadline": "late"}) == {met_late}, "met late stays late"


async def statements(
    client: httpx.AsyncClient, session: AsyncSession, params: Params
) -> tuple[int, set[str]]:
    """The SQL statements one register page runs, and the breaches it shows."""
    counted = 0

    def count(*_: object) -> None:
        nonlocal counted
        counted += 1

    connection = (await session.connection()).sync_connection
    assert connection is not None
    event.listen(connection, "before_cursor_execute", count)
    try:
        shown = await ids(client, params)
    finally:
        event.remove(connection, "before_cursor_execute", count)
    return counted, shown


async def test_a_filtered_page_runs_the_same_statements_however_many_breaches_it_leaves_out(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    wanted = await h.create(client, caller)
    await h.assign(client, caller, wanted, "dpo-ch-1")
    assert (await h.transition(client, wanted, "assessing")).status_code == 200
    for _ in range(3):
        await h.create(client, caller)
    caller.use("dpo-ch-1")
    params: Params = {"state": "assessing", "limit": 5}
    few, shown = await statements(client, session, params)
    assert shown == {wanted}
    for _ in range(12):
        await h.create(client, caller)
    caller.use("dpo-ch-1")
    many, shown = await statements(client, session, params)
    assert shown == {wanted}
    assert many == few, "the breaches the filter leaves out are never loaded"
    unfiltered, everything = await statements(client, session, {"limit": 200})
    assert len(everything) == 16
    assert unfiltered > many


@pytest.fixture
def small_batches(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Batches of 2 and at most 4 breaches examined per page; the ids whose entry (and so
    whose clocks) a page computed."""
    built: list[str] = []
    original = register.entry

    async def counting(
        session: AsyncSession,
        principal: Principal,
        breach: Breach,
        catalog: Catalog,
        now: datetime,
    ) -> BreachRegisterEntry:
        found = await original(session, principal, breach, catalog, now)
        built.append(found.ticket_id)
        return found

    monkeypatch.setattr(register, "DEADLINE_BATCH", 2)
    monkeypatch.setattr(register, "DEADLINE_MAX_EXAMINED", 4)
    monkeypatch.setattr(register, "entry", counting)
    return built


async def test_a_deadline_page_examines_a_bounded_number_and_goes_on_by_cursor(
    client: httpx.AsyncClient, caller: Caller, small_batches: list[str]
) -> None:
    """Six breaches, all late 200 hours after awareness (the FADP report of an undecided
    regime counts 72 hours): a page examines four, then a cursor goes on."""
    created = {await h.create(client, caller, parent=None, by="dpo-ch-1") for _ in range(6)}
    caller.now = h.AWARE + timedelta(hours=200)
    caller.use("dpo-ch-1")
    first = await client.get("/breaches/register", params={"deadline": "late", "limit": 50})
    assert first.status_code == 200, first.text
    page = first.json()
    assert len(small_batches) == 4, "one page examined at most four breaches"
    cursor = page["nextCursor"]
    assert cursor is not None
    seen = [i["ticketId"] for i in page["items"]]
    small_batches.clear()
    second = await client.get(
        "/breaches/register", params={"deadline": "late", "limit": 50, "cursor": cursor}
    )
    assert second.status_code == 200, second.text
    assert len(small_batches) == 2
    assert second.json()["nextCursor"] is None
    seen += [i["ticketId"] for i in second.json()["items"]]
    assert sorted(seen) == sorted(created), "every breach once, none twice"


async def test_a_deadline_page_ends_at_its_limit_with_a_cursor(
    client: httpx.AsyncClient, caller: Caller, small_batches: list[str]
) -> None:
    created = {await h.create(client, caller, parent=None, by="dpo-ch-1") for _ in range(3)}
    caller.now = h.AWARE + timedelta(hours=200)
    caller.use("dpo-ch-1")
    first = await client.get("/breaches/register", params={"deadline": "late", "limit": 1})
    page = first.json()
    assert len(page["items"]) == 1
    assert page["nextCursor"] is not None
    assert len(small_batches) == 2, "it stops at the batch where it found more than the limit"
    rest = await client.get(
        "/breaches/register",
        params={"deadline": "late", "limit": 5, "cursor": page["nextCursor"]},
    )
    shown = {page["items"][0]["ticketId"]} | {i["ticketId"] for i in rest.json()["items"]}
    assert shown == created
