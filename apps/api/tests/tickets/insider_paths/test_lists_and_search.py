"""AN-023 (ADR 0029 IR3, IR4): no list, queue, count, home page number, ``involved`` filter or
search carries an insider case, for any reader, ``omni`` (every other right, the reveal
too) included; ``listTicketStubs`` is the one list of stubs, for the readers
``getInsiderCaseStub`` allows, and no person, text or tag filter ever selects one."""

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import Ticket

from .conftest import READERS, SUBJECT, Caller, no_case_in, open_revealed, system, use, world

PERSON_QUERIES: tuple[dict[str, str], ...] = (
    {},
    {"status": "all"},
    {"type": "insider_case", "status": "all"},
    {"involved": "me", "status": "all"},
    {"assigneeId": "pfrei", "status": "all"},
    {"requesterId": "pfrei", "status": "all"},
    {"assignmentGroupId": "insider-risk", "status": "all"},
    {"q": "u10227", "status": "all"},
    {"q": "Insider", "status": "all"},
    {"q": "SEC-ITP", "status": "all"},
    {"q": "Subject A", "status": "all"},
    {"q": "Demo Employee C", "status": "all"},
    {"includeTesting": "true", "status": "all"},
)
SEARCHES = ("u10227", "user:u10227", "Demo Employee C", "Insider", "SEC-ITP", "Subject A")
STUB_READERS = frozenset({"omni", "pfrei", "irt2", "irt3", "aweber", "rkeller"})
"""The stub's readers (``getInsiderCaseStub``): SOC roles, the owning team, the auditor;
``hbaer`` and ``ylang`` decided their step and are named on the case, but read no lists
(no ``ticket.read``: their row in the stub list is decided per case, see below)."""


async def _counts(client: httpx.AsyncClient) -> dict[str, tuple[int, int, int]]:
    answer = await client.get("/queues")
    if answer.status_code != 200:
        return {}
    return {
        q["id"]: (q["count"], q["slaCounts"]["atRisk"], q["slaCounts"]["breached"])
        for q in answer.json()
    }


async def test_no_list_queue_or_search_carries_the_case_for_any_reader(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        opened = await open_revealed(client, caller, session)
        for who in READERS:
            use(caller, who)
            for params in PERSON_QUERIES:
                listed = await client.get("/tickets", params=params)
                assert listed.status_code in {200, 403, 422}, (who, params, listed.text)
                assert no_case_in(listed.text, opened.case_id), (who, params)
            queues = await client.get("/queues")
            assert no_case_in(queues.text, opened.case_id), who
            for queue_id in await _counts(client):
                for params in PERSON_QUERIES:
                    listed = await client.get(f"/queues/{queue_id}/tickets", params=params)
                    assert no_case_in(listed.text, opened.case_id), (who, queue_id, params)
            for q in (*SEARCHES, opened.case_id):
                for testing in ("false", "true"):
                    found = await client.get("/search", params={"q": q, "includeTesting": testing})
                    assert found.status_code == 200, found.text
                    assert no_case_in(found.text, opened.case_id), (who, q)


async def test_queue_counts_and_the_home_page_numbers_leave_the_case_out(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A count is a path too: opening, investigating and revealing a case changes no queue
    count and no SLA number of any reader (the home page reads ``listQueues`` and
    ``listQueueTickets``)."""
    with world():
        before: dict[str, dict[str, tuple[int, int, int]]] = {}
        for who in READERS:
            use(caller, who)
            before[who] = await _counts(client)
        [tickets_before] = await system(session, select(func.count()).select_from(Ticket))
        opened = await open_revealed(client, caller, session)
        [tickets_after] = await system(session, select(func.count()).select_from(Ticket))
        assert tickets_after == tickets_before + 1, "the case is a ticket of the owning team"
        for who in READERS:
            use(caller, who)
            assert await _counts(client) == before[who], who
            for queue_id in before[who]:
                listed = await client.get(f"/queues/{queue_id}/tickets", params={"status": "all"})
                assert no_case_in(listed.text, opened.case_id), (who, queue_id)


async def test_the_stub_list_shows_the_stub_to_its_readers_only(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        opened = await open_revealed(client, caller, session)
        for who in READERS:
            use(caller, who)
            single = await client.get(f"/insider-cases/{opened.case_id}/stub")
            listed = await client.get("/ticket-stubs")
            assert listed.status_code == 200, (who, listed.text)
            items = listed.json()["items"]
            if single.status_code == 200:
                assert items == [single.json()], who
            else:
                assert items == [], who
        for who in STUB_READERS:
            use(caller, who)
            [stub] = (await client.get("/ticket-stubs")).json()["items"]
            assert set(stub) == {
                "id",
                "type",
                "state",
                "assignmentGroupId",
                "createdAt",
                "reviewAt",
                "title",
            }
            assert stub["title"] == "Insider risk case"
            assert stub["id"] == opened.case_id
            for name in ("u10227", "Demo Employee C", "Subject A", "psn-", "pfrei"):
                assert name not in str(stub), (who, name)
        use(caller, "tadmin")
        assert (await client.get("/ticket-stubs")).json()["items"] == []


@pytest.mark.parametrize(
    "params",
    [
        {"q": "u10227"},
        {"q": "Insider"},
        {"q": "SEC-ITP"},
        {"involved": "me"},
        {"assigneeId": "pfrei"},
        {"requesterId": "pfrei"},
        {"parentId": "SEC-INC-48198"},
        {"assignmentGroupId": "insider-risk"},
        {"priority": "medium"},
        {"classification": "cid"},
        {"tag": "insider"},
        {"excludeTag": "vip"},
        {"slaStatus": "ok"},
        {"type": "incident"},
        {"sort": "priority"},
        {"sort": "title"},
        {"sort": "assigneeId"},
        {"sort": "updatedAt"},
    ],
)
async def test_no_person_text_or_hidden_field_selects_a_stub(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, params: dict[str, str]
) -> None:
    with world():
        await open_revealed(client, caller, session)
        for who in ("omni", "pfrei", "rkeller", "aweber"):
            use(caller, who)
            assert len((await client.get("/ticket-stubs")).json()["items"]) == 1, who
            listed = await client.get("/ticket-stubs", params={**params, "status": "all"})
            assert listed.status_code == 200, (who, params, listed.text)
            assert listed.json()["items"] == [], (who, params)


async def test_the_stub_list_filters_by_what_a_stub_carries_and_pages(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        opened = await open_revealed(client, caller, session)
        use(caller, "rkeller")
        shown = {
            "status=all": {"status": "all"},
            "type": {"type": "insider_case"},
            "state": {"state": "investigating"},
            "sort state": {"sort": "state", "order": "asc"},
            "range": {"createdFrom": "2020-01-01T00:00:00Z", "status": "all"},
        }
        for name, params in shown.items():
            listed = (await client.get("/ticket-stubs", params=params)).json()["items"]
            assert [s["id"] for s in listed] == [opened.case_id], name
        for params in (
            {"status": "closed"},
            {"state": "open"},
            {"createdTo": "2020-01-01T00:00:00Z", "status": "all"},
        ):
            assert (await client.get("/ticket-stubs", params=params)).json()["items"] == []
        page = (await client.get("/ticket-stubs", params={"limit": 1})).json()
        assert page["nextCursor"] is None
        bad = await client.get("/ticket-stubs", params={"cursor": "not-a-cursor"})
        assert bad.status_code == 422


async def test_nothing_without_an_rbac_version_that_names_insider_case(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Outside ``world()`` the shipped baseline names no ``insider_case`` (deny by default)."""
    with world():
        await open_revealed(client, caller, session)
    for who in ("omni", "pfrei", "rkeller", "aweber"):
        use(caller, who)
        listed = await client.get("/ticket-stubs")
        assert listed.status_code == 200, listed.text
        assert listed.json()["items"] == [], who


async def test_a_subject_entity_reference_finds_the_trigger_never_the_case(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The control: the search and the list do find the trigger incident, so the case is
    left out by the rule, not by chance."""
    with world():
        opened = await open_revealed(client, caller, session)
        use(caller, "pfrei")
        found = await client.get("/search", params={"q": "SEC-INC-48198"})
        assert "SEC-INC-48198" in found.text
        listed = await client.get("/tickets", params={"status": "all"})
        assert "SEC-INC-48198" in listed.text
        assert no_case_in(listed.text, opened.case_id)
        assert SUBJECT
