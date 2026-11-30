"""AN-105: when an approval step was decided is withheld where the ticket's dates are.

Jana Meier's access request: her line manager Daniel Roth approves step 1 at ``DECIDED``,
which sets the ticket's ``updatedAt``; then the SOC reclassifies it ``cid`` with dates in
its ``cidFields``. Nadia Ammann, the service owner, decides step 2 from her inbox (with
``cid`` clearance as an employee, she reads her routed step but reveals nothing); Jana
follows the request in My requests as an analyst of another team (a masked read, AN-093);
R. Huber, an approver with ``cid`` clearance who is not involved, lists decided
approvals. Each is uncleared. Cleared, each works the IAM team with ``cid`` clearance
(``cid.reveal: work``, the request's team). ``listApprovals`` leaves an uncleared
reader's view of the decided step out, except for the one who decided it."""

import json
from datetime import UTC, datetime, timedelta
from typing import Final

import httpx
import pytest
import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.actions_api import service as actions_service
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import service as tickets_service
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.inbox import ApprovalInboxItem
from vibesoar_contracts.portal import MyRequest
from vibesoar_policy import ticket_fields_to_mask

from .conftest import Caller, outbox_count, outbox_since
from .test_routed_approvals import APPROVE, _create

DECIDED: Final = datetime(2026, 10, 30, 10, 47, 13, tzinfo=UTC)
LATER: Final = datetime(2026, 10, 30, 11, 5, tzinfo=UTC)
SECRET: Final = DECIDED.strftime("%Y-%m-%dT%H:%M")
IAM: Final = "iam"


def _cleared(user_id: str, name: str) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=name,
        roles=frozenset({Role.EMPLOYEE, Role.ANALYST_L1}),
        group_ids=frozenset({IAM}),
        max_classification=Classification.CID,
    )


UNCLEARED_REQUESTER: Final = Principal(
    user_id="jmeier",
    display_name="Jana Meier",
    roles=frozenset({Role.EMPLOYEE, Role.ANALYST_L1}),
    group_ids=frozenset({"soc-l1"}),
    max_classification=Classification.CONFIDENTIAL,
)
UNCLEARED_LISTER: Final = Principal(
    user_id="rhuber",
    display_name="R. Huber",
    roles=frozenset({Role.APPROVER}),
    group_ids=frozenset({"finance"}),
    max_classification=Classification.CID,
)
CLEARED_LISTER: Final = Principal(
    user_id="lhofer",
    display_name="L. Hofer",
    roles=frozenset({Role.ANALYST_L1}),
    group_ids=frozenset({IAM}),
    max_classification=Classification.CID,
)


async def _set_cid_fields(session: AsyncSession, ticket_id: str, names: list[str]) -> None:
    """Only ``cidFields`` changes: ``tickets_track_changes`` keeps an ``updatedAt`` the
    writer changes, so it is moved away and back to the decision's."""
    await session.execute(text("SET LOCAL ROLE NONE"))
    for updated in (DECIDED + timedelta(seconds=1), DECIDED):
        await session.execute(
            text(
                "UPDATE tickets SET classification = 'cid', cid_fields = :f, updated_at = :u "
                "WHERE id = :i"
            ),
            {"f": names, "u": updated, "i": ticket_id},
        )
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def _decided_request(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    dates: list[str],
    *,
    cid: bool = True,
) -> str:
    """The request with step 1 decided at ``DECIDED``; ``cid``: then reclassified ``cid``
    with ``dates`` in its ``cidFields``, else left ``internal``."""
    ticket_id = await _create(client, caller, session)
    caller.use("droth")
    caller.now = DECIDED
    decided = await client.post(f"/tickets/{ticket_id}/decision", json=APPROVE)
    assert decided.status_code == 200, decided.text
    caller.now = LATER
    if cid:
        await _set_cid_fields(session, ticket_id, dates)
    return ticket_id


def _uncleared_approver(
    monkeypatch: pytest.MonkeyPatch, caller: Caller, cid_fields: list[str]
) -> None:
    """Nadia Ammann reads the internal request in her inbox as if its ``cid`` reading
    masked ``cid_fields`` for her. No shipped role reads a ``cid`` portal request in the
    inbox without ``cid.reveal`` (an employee never reads a ``cid`` ticket masked), so the
    test gives the inbox what ``masked_for`` returns such a reader, as AN-083's inbox test
    gives it the serialization (``test_inbox_masked``)."""
    hidden = frozenset(ticket_fields_to_mask(Classification.CID, cid_fields))

    def masked_for(_principal: Principal, _ticket: LoadedTicket) -> frozenset[str]:
        return hidden

    monkeypatch.setattr(tickets_service, "masked_for", masked_for)
    monkeypatch.setattr(actions_service, "masked_for", masked_for)
    caller.use("nammann")


async def _inbox_item(client: httpx.AsyncClient) -> tuple[ApprovalInboxItem, str]:
    response = await client.get("/approvals/inbox")
    assert response.status_code == 200, response.text
    [item] = Page[ApprovalInboxItem].model_validate(response.json()).items
    return item, response.text


async def _my_requests(client: httpx.AsyncClient, ticket_id: str) -> list[tuple[MyRequest, str]]:
    one = await client.get(f"/portal/requests/{ticket_id}")
    assert one.status_code == 200, one.text
    listed = await client.get("/portal/requests", params={"status": "all"})
    assert listed.status_code == 200, listed.text
    [from_list] = [i for i in listed.json()["items"] if i["ticketId"] == ticket_id]
    return [
        (MyRequest.model_validate(one.json()), one.text),
        (MyRequest.model_validate(from_list), json.dumps(from_list)),
    ]


DATE_SETS = [["updatedAt"], ["closedAt"], ["updatedAt", "closedAt"]]


@pytest.mark.parametrize("dates", DATE_SETS, ids=["+".join(d) for d in DATE_SETS])
@pytest.mark.parametrize("cleared", [False, True], ids=["uncleared", "cleared"])
async def test_the_inbox_withholds_when_an_earlier_step_was_decided(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    dates: list[str],
    *,
    cleared: bool,
) -> None:
    if cleared:
        ticket_id = await _decided_request(client, caller, session, dates)
        caller.principal = _cleared("nammann", "Nadia Ammann")
    else:
        ticket_id = await _decided_request(client, caller, session, [], cid=False)
        _uncleared_approver(monkeypatch, caller, dates)
    item, answer = await _inbox_item(client)
    assert item.ticket_id == ticket_id
    first = item.steps[0]
    assert (first.status.value, first.approver_id) == ("approved", "droth")
    if cleared:
        assert first.decided_at == DECIDED
        assert item.masked_fields == []
    else:
        assert first.decided_at is None
        assert "steps.decidedAt" in item.masked_fields
        assert SECRET not in answer


@pytest.mark.parametrize("dates", DATE_SETS, ids=["+".join(d) for d in DATE_SETS])
@pytest.mark.parametrize("cleared", [False, True], ids=["uncleared", "cleared"])
async def test_my_requests_withhold_when_a_step_was_decided(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    dates: list[str],
    *,
    cleared: bool,
) -> None:
    ticket_id = await _decided_request(client, caller, session, dates)
    caller.principal = _cleared("jmeier", "Jana Meier") if cleared else UNCLEARED_REQUESTER
    for item, answer in await _my_requests(client, ticket_id):
        first = item.approval_steps[0]
        assert first.status.value == "approved"
        if cleared:
            assert first.decided_at == DECIDED
            assert item.masked_fields == []
        else:
            assert first.decided_at is None
            assert "approvalSteps.decidedAt" in item.masked_fields
            assert SECRET not in json.dumps(item.approval_steps[0].model_dump(mode="json"))
            if "updatedAt" in dates:
                assert SECRET not in answer


async def test_the_cleared_readers_answers_are_byte_for_byte_as_without_masked_dates(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _decided_request(client, caller, session, ["updatedAt", "closedAt"])
    caller.principal = _cleared("nammann", "Nadia Ammann")
    inbox_masked = (await client.get("/approvals/inbox")).content
    caller.principal = _cleared("jmeier", "Jana Meier")
    request_masked = (await client.get(f"/portal/requests/{ticket_id}")).content
    await _set_cid_fields(session, ticket_id, [])
    caller.principal = _cleared("nammann", "Nadia Ammann")
    assert (await client.get("/approvals/inbox")).content == inbox_masked
    caller.principal = _cleared("jmeier", "Jana Meier")
    assert (await client.get(f"/portal/requests/{ticket_id}")).content == request_masked


async def test_a_ticket_without_masked_dates_shows_the_uncleared_reader_the_times(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _decided_request(client, caller, session, [], cid=False)
    _uncleared_approver(monkeypatch, caller, ["title"])
    item, _ = await _inbox_item(client)
    assert item.steps[0].decided_at == DECIDED
    assert "steps.decidedAt" not in item.masked_fields


async def _decided_approvals(client: httpx.AsyncClient, ticket_id: str) -> list[Approval]:
    response = await client.get("/approvals", params={"pending": "false"})
    assert response.status_code == 200, response.text
    page = Page[Approval].model_validate(response.json())
    return [a for a in page.items if a.subject_id == ticket_id]


@pytest.mark.parametrize("cleared", [False, True], ids=["uncleared", "cleared"])
async def test_list_approvals_leaves_out_a_decision_whose_time_is_withheld(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, *, cleared: bool
) -> None:
    """Who reads the ticket and is not the one who decided gets no ``decidedAt`` of it."""
    ticket_id = await _decided_request(client, caller, session, ["updatedAt", "closedAt"])
    caller.principal = CLEARED_LISTER if cleared else UNCLEARED_LISTER
    decided = await _decided_approvals(client, ticket_id)
    if cleared:
        assert [(a.approver_id, a.decided_at) for a in decided] == [("droth", DECIDED)]
    else:
        assert decided == []
    await _set_cid_fields(session, ticket_id, ["title"])
    assert [(a.approver_id, a.decided_at) for a in await _decided_approvals(client, ticket_id)] == [
        ("droth", DECIDED)
    ], "without masked dates the same reader lists the decision"


async def test_list_approvals_keeps_the_callers_own_decision(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every reader with a decide or reveal role is involved in a decision they made, so
    ``cid.reveal: involved`` clears them; the exemption is for a decider who reads the
    dates masked all the same. The internal request stands in for it with ``masked_for``
    giving every reader the dates masked: Daniel Roth lists his own decision, L. Hofer
    of the request's team does not."""
    ticket_id = await _decided_request(client, caller, session, [], cid=False)
    _uncleared_approver(monkeypatch, caller, ["updatedAt", "closedAt"])
    caller.use("droth")
    decided = await _decided_approvals(client, ticket_id)
    assert [(a.approver_id, a.decided_at) for a in decided] == [("droth", DECIDED)]
    caller.use("lhofer")
    assert await _decided_approvals(client, ticket_id) == []


async def test_no_withheld_time_reaches_a_log_line_or_an_event(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    caplog: pytest.LogCaptureFixture,
) -> None:
    ticket_id = await _decided_request(client, caller, session, ["updatedAt", "closedAt"])
    before = await outbox_count(session)
    caplog.set_level("DEBUG")
    with structlog.testing.capture_logs() as logs:
        caller.principal = UNCLEARED_REQUESTER
        await _my_requests(client, ticket_id)
        caller.principal = UNCLEARED_LISTER
        await _decided_approvals(client, ticket_id)
    await _assert_nothing_written(session, before, [repr(logs), caplog.text])


async def test_no_withheld_time_of_the_inbox_reaches_a_log_line_or_an_event(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await _decided_request(client, caller, session, [], cid=False)
    _uncleared_approver(monkeypatch, caller, ["updatedAt", "closedAt"])
    before = await outbox_count(session)
    caplog.set_level("DEBUG")
    with structlog.testing.capture_logs() as logs:
        await _inbox_item(client)
    await _assert_nothing_written(session, before, [repr(logs), caplog.text])


async def _assert_nothing_written(session: AsyncSession, before: int, logs: list[str]) -> None:
    events = await outbox_since(session, before)
    payloads = [json.dumps(e.payload) for e in events]
    for line in [*logs, *payloads]:
        assert SECRET not in line
