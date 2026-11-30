"""A masked value never decides a list, a sort or a change (AN-085, NFR-07, KN-011).

One rule for every filter and sort of ``listTickets`` and the queues: a filter or sort that
reads a field the caller reads masked leaves the ticket out, whatever the value. Each probe
first shows that the same filter keeps the ticket while the field is not masked, then that
neither a matching nor another value keeps it once the field is masked. A change of a field
the caller reads masked is refused before it is compared, the same for every value."""

from dataclasses import dataclass

import httpx
import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Priority
from vibesoar_contracts.tickets import TicketMaskedField
from vibesoar_db.models import Ticket as TicketRow

from .conftest import CID_INCIDENT, FW_REQ, INCIDENT, Caller, outbox_count, outbox_since
from .masked_support import DEFAULT_PEOPLE, TEAM_TAG, People, fill

UNCLEARED = "rkeller"
CLEARED = "skaufmann"
OTHER_TAG = "other-team-tag"

type Params = list[tuple[str, str]]

F = TicketMaskedField


@dataclass(frozen=True)
class Probe:
    """``params`` keep the ticket while ``masked`` is visible; with it masked, neither
    they nor ``others`` do."""

    name: str
    masked: TicketMaskedField
    params: Params
    others: tuple[Params, ...] = ()
    path: str = "/tickets"
    people: People = DEFAULT_PEOPLE


AS_ASSIGNEE = People(assignee=UNCLEARED)
AS_REQUESTER = People(requester=UNCLEARED)
AS_CREATOR = People(creator=UNCLEARED)

PROBES = (
    Probe("filter priority", F.PRIORITY, [("priority", "medium")], ([("priority", "low")],)),
    Probe(
        "filter team",
        F.ASSIGNMENT_GROUP_ID,
        [("assignmentGroupId", "soc-l2")],
        ([("assignmentGroupId", "network-security")],),
    ),
    Probe(
        "filter assignee",
        F.ASSIGNEE_ID,
        [("assigneeId", "skaufmann")],
        ([("assigneeId", UNCLEARED)],),
    ),
    Probe(
        "filter requester",
        F.REQUESTER_ID,
        [("requesterId", "rhuber")],
        ([("requesterId", "jmeier")],),
    ),
    Probe("filter parent", F.PARENT_ID, [("parentId", INCIDENT)], ([("parentId", FW_REQ)],)),
    Probe("filter SLA", F.SLA, [("slaStatus", "ok")], ([("slaStatus", "breached")],)),
    Probe("filter tag", F.TAGS, [("tag", TEAM_TAG)], ([("tag", OTHER_TAG)],)),
    Probe("filter excludeTag", F.TAGS, [("excludeTag", OTHER_TAG)], ([("excludeTag", TEAM_TAG)],)),
    Probe("involved as assignee", F.ASSIGNEE_ID, [("involved", "me")], people=AS_ASSIGNEE),
    Probe("involved as requester", F.REQUESTER_ID, [("involved", "me")], people=AS_REQUESTER),
    Probe("involved as creator", F.CREATED_BY, [("involved", "me")], people=AS_CREATOR),
    Probe("sort priority", F.PRIORITY, [("sort", "priority")]),
    Probe("sort updated", F.UPDATED_AT, [("sort", "updatedAt")]),
    Probe("sort due", F.DUE_AT, [("sort", "dueAt")]),
    Probe("sort team", F.ASSIGNMENT_GROUP_ID, [("sort", "assignmentGroupId")]),
    Probe("sort assignee", F.ASSIGNEE_ID, [("sort", "assigneeId")]),
    Probe("sort SLA due", F.SLA, [("sort", "slaDueAt")]),
    Probe("queue mine", F.ASSIGNEE_ID, [], path="/queues/mine/tickets", people=AS_ASSIGNEE),
    Probe(
        "queue requested by me",
        F.REQUESTER_ID,
        [],
        path="/queues/requested_by_me/tickets",
        people=AS_REQUESTER,
    ),
    Probe(
        "queue involving me as assignee",
        F.ASSIGNEE_ID,
        [],
        path="/queues/involved/tickets",
        people=AS_ASSIGNEE,
    ),
    Probe(
        "queue involving me as creator",
        F.CREATED_BY,
        [],
        path="/queues/involved/tickets",
        people=AS_CREATOR,
    ),
)


async def _ids(client: httpx.AsyncClient, path: str, params: Params) -> list[str]:
    response = await client.get(path, params=tuple(params))
    assert response.status_code == 200, response.text
    items = response.json()["items"]
    assert isinstance(items, list)
    return [str(item["id"]) for item in items if isinstance(item, dict)]


async def _mask(session: AsyncSession, masked: TicketMaskedField) -> None:
    await session.execute(
        update(TicketRow).where(TicketRow.id == CID_INCIDENT).values(cid_fields=[masked.value])
    )
    await session.flush()
    session.expire_all()


@pytest.mark.parametrize("probe", PROBES, ids=[p.name for p in PROBES])
async def test_a_masked_value_never_decides_a_list(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, probe: Probe
) -> None:
    await fill(session, [], closed=False, people=probe.people)
    caller.use(UNCLEARED)
    assert CID_INCIDENT in await _ids(client, probe.path, probe.params), "the control"

    await _mask(session, probe.masked)
    for params in (probe.params, *probe.others):
        assert CID_INCIDENT not in await _ids(client, probe.path, params), params


async def _stored_priority(session: AsyncSession) -> Priority:
    session.expire_all()
    row = await session.scalar(select(TicketRow).where(TicketRow.id == CID_INCIDENT))
    assert row is not None
    return row.priority


async def test_a_masked_priority_is_refused_the_same_for_every_value(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await fill(session, [F.PRIORITY.value], closed=False)
    caller.use(UNCLEARED)
    before = await outbox_count(session)
    for sent in Priority:
        response = await client.patch(f"/tickets/{CID_INCIDENT}", json={"priority": sent})
        assert response.status_code == 403, sent
        assert response.json()["details"] == {"reason": "masked_field", "fields": ["priority"]}
    refusals = await outbox_since(session, before)
    assert [(e.event_type, e.activity_processed_at is not None) for e in refusals] == [
        ("ticket.update", True)
    ] * len(Priority), "one audit-only refusal record per attempt (AN-106), no change"
    assert await _stored_priority(session) is Priority.MEDIUM

    caller.use(CLEARED)
    changed = await client.patch(f"/tickets/{CID_INCIDENT}", json={"priority": "high"})
    assert changed.status_code == 200, "the control: a cleared reader changes it"
    assert await _stored_priority(session) is Priority.HIGH


async def test_a_masked_title_is_never_overwritten_blind(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await fill(session, [], closed=False)
    caller.use(UNCLEARED)
    for body in ({"title": "Client statement sent to the wrong recipient"}, {"title": "Other"}):
        response = await client.patch(f"/tickets/{CID_INCIDENT}", json=body)
        assert response.status_code == 403
        assert response.json()["details"]["reason"] == "masked_field"


@pytest.mark.parametrize("masked", [F.ASSIGNEE_ID, F.ASSIGNMENT_GROUP_ID])
async def test_a_masked_assignment_is_refused_the_same_for_every_value(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, masked: TicketMaskedField
) -> None:
    await fill(session, [masked.value], closed=False)
    caller.use(UNCLEARED)
    before = await outbox_count(session)
    answers = set()
    for body in (
        {"assigneeId": "skaufmann"},
        {"assigneeId": UNCLEARED},
        {"assignmentGroupId": "soc-l2"},
        {"assignmentGroupId": "network-security"},
    ):
        response = await client.post(f"/tickets/{CID_INCIDENT}/assignment", json=body)
        assert response.status_code == 403, body
        answers.add(response.text)
    assert len(answers) == 1, "the same answer for every value"
    assert await outbox_count(session) == before

    caller.use(CLEARED)
    taken = await client.post(f"/tickets/{CID_INCIDENT}/assignment", json={"assigneeId": UNCLEARED})
    assert taken.status_code == 200, "the control: a cleared reader assigns it"
