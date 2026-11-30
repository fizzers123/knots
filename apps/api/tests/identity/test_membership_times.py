"""AN-112: a membership's times and texts follow the tickets they come from.

A cleared reader (``cid.reveal`` on every ticket) gets the answer they got before the
tickets were reclassified, byte for byte. An uncleared reader (the auditor) gets ``null``
or the marker, named in ``maskedFields``, and no instant of a masked ticket date anywhere
in the answer.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Final

import httpx
import pytest
from sqlalchemy import Connection, event, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.identity.service import REVIEW_INTERVAL
from vibesoar_api.identity.store import (
    ensure_user,
    load_group,
    membership_entity_id,
    seed_membership,
)
from vibesoar_contracts.enums import Classification, Priority, Role, TicketType
from vibesoar_contracts.identity import Membership, MembershipMaskedField
from vibesoar_db.models import Entity, Ticket
from vibesoar_policy import CID_MASK

from .conftest import (
    INCIDENT,
    JANA,
    JANA_GROUPS,
    NOW,
    PRINCIPALS,
    Caller,
    Deferred,
    create_ticket,
    finish_runs,
    make_principal,
    outbox_count,
    outbox_since,
    run_reconciler,
)

DATES: Final = ["updatedAt", "closedAt"]
ADVISORY: Final = "gg-zh-client-advisory"
FINANCE: Final = "gg-zh-finance"
REMOVAL_REASON: Final = "Credentials stolen; keep client data out of reach until contained"
CLEARED: Final = make_principal(
    "lhofer",
    Role.INCIDENT_RESPONDER,
    Role.ANALYST_L1,
    groups=("iam", "soc-l2"),
    clearance=Classification.CID,
)
AUDITOR: Final = PRINCIPALS["aweber"]

type Json = dict[str, object]


async def _ticket_dates(session: AsyncSession, ticket_id: str) -> tuple[datetime | None, ...]:
    row = (
        await session.execute(
            select(Ticket.updated_at, Ticket.closed_at).where(Ticket.id == ticket_id)
        )
    ).one()
    return tuple(row)


async def _mask_dates(session: AsyncSession, ticket_id: str) -> None:
    """Reclassify ``cid`` with its dates in ``cidFields``. ``tickets_track_changes`` keeps an
    ``updatedAt`` the writer changes, so it is moved away and back to what it was."""
    await session.execute(text("RESET ROLE"))
    [updated] = (
        await session.execute(select(Ticket.updated_at).where(Ticket.id == ticket_id))
    ).one()
    assert updated is not None
    for at in (updated + timedelta(seconds=1), updated):
        await session.execute(
            text(
                "UPDATE tickets SET classification = 'cid', cid_fields = :f, updated_at = :u "
                "WHERE id = :i"
            ),
            {"f": DATES, "u": at, "i": ticket_id},
        )
    await session.execute(text("SET LOCAL ROLE app_rw"))


def _instants(value: object) -> set[datetime]:
    """Every time in the answer, wherever it is."""
    if isinstance(value, dict):
        return {t for v in value.values() for t in _instants(v)}
    if isinstance(value, list):
        return {t for v in value for t in _instants(v)}
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return set()
        return {parsed} if parsed.tzinfo is not None else set()
    return set()


async def _user(client: httpx.AsyncClient, caller: Caller, reader: object) -> httpx.Response:
    previous = caller.principal
    assert reader in (CLEARED, AUDITOR)
    caller.principal = CLEARED if reader is CLEARED else AUDITOR
    response = await client.get(f"/identity/users/{JANA}")
    caller.principal = previous
    assert response.status_code == 200, response.text
    return response


def _membership(response: httpx.Response, group_id: str) -> Json:
    body = response.json()
    [found] = [m for m in body["memberships"] if m["groupId"] == group_id]
    assert isinstance(found, dict)
    Membership.model_validate(found)
    return found


def _without(payload: Json, *names: str) -> Json:
    return {k: v for k, v in payload.items() if k not in names}


async def _restored(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> datetime:
    """Jana out of the advisory group for the incident, then back once it is resolved, each
    step at its own time. Returns when the incident was resolved."""
    caller.use("avogel")
    response = await client.post(
        "/identity/temporary-removals",
        json={
            "ticketId": INCIDENT,
            "userId": JANA,
            "groupIds": [ADVISORY],
            "reason": REMOVAL_REASON,
        },
    )
    assert response.status_code == 202, response.text
    [run] = response.json()["runs"]
    caller.use("skaufmann")
    decided = await client.post(
        f"/identity/action-runs/{run['run']['id']}/decision", json={"decision": "approve"}
    )
    assert decided.status_code == 200, decided.text
    await finish_runs(session, deferred)
    await run_reconciler(session, deferred, NOW + timedelta(minutes=5))
    resolved = NOW + timedelta(hours=1)
    caller.now = resolved
    caller.use("avogel")
    for state in ("eradication", "recovery", "resolved"):
        moved = await client.post(f"/tickets/{INCIDENT}/transitions", json={"toState": state})
        assert moved.status_code == 200, moved.text
    await run_reconciler(session, deferred, resolved + timedelta(seconds=5))
    await finish_runs(session, deferred)
    await run_reconciler(session, deferred, resolved + timedelta(seconds=10))
    return resolved


async def test_the_removal_follows_the_incident(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    """``restoredAt`` trails the resolution by one pass; the reason is free text of the
    incident. ``updatedAt`` is the restore. ``requestedAt`` stays: a lower bound."""
    resolved = await _restored(client, caller, session, deferred)
    cleared_before = await _user(client, caller, CLEARED)
    shown = _membership(cleared_before, ADVISORY)
    removal = shown["temporaryRemoval"]
    assert isinstance(removal, dict)
    assert removal["reason"] == REMOVAL_REASON
    restored_at = datetime.fromisoformat(str(removal["restoredAt"]))
    assert restored_at - resolved == timedelta(seconds=10)
    assert await _ticket_dates(session, INCIDENT) == (resolved, resolved)

    await _mask_dates(session, INCIDENT)
    cleared_after = await _user(client, caller, CLEARED)
    assert cleared_after.content == cleared_before.content

    before = await outbox_count(session)
    masked_response = await _user(client, caller, AUDITOR)
    assert await outbox_since(session, before) == []
    masked = _membership(masked_response, ADVISORY)
    masked_removal = masked["temporaryRemoval"]
    assert isinstance(masked_removal, dict)
    assert masked_removal["reason"] == CID_MASK
    assert masked_removal["restoredAt"] is None
    assert masked_removal["requestedAt"] == removal["requestedAt"]
    assert masked["updatedAt"] is None
    assert masked["maskedFields"] == [
        MembershipMaskedField.UPDATED_AT,
        MembershipMaskedField.TEMPORARY_REMOVAL_REASON,
        MembershipMaskedField.TEMPORARY_REMOVAL_RESTORED_AT,
    ]
    assert _without(masked, "temporaryRemoval", "updatedAt", "maskedFields") == _without(
        shown, "temporaryRemoval", "updatedAt", "maskedFields"
    )
    assert REMOVAL_REASON not in masked_response.text
    assert not _instants(masked_response.json()) & {resolved, restored_at}


async def _submitted(client: httpx.AsyncClient, caller: Caller, at: datetime) -> str:
    ticket = await create_ticket(client, caller, "rkeller", "access_request")
    caller.now = at
    caller.use("rkeller")
    response = await client.post(
        "/identity/access-requests",
        json={
            "ticketId": ticket,
            "userId": JANA,
            "groupId": FINANCE,
            "reason": "Month-end closing support",
        },
    )
    assert response.status_code == 201, response.text
    return ticket


async def test_updated_at_follows_the_request_it_was_submitted_with(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Submitting moves the request to ``waiting_for_approval`` in the same instant."""
    submitted = NOW + timedelta(hours=2)
    ticket = await _submitted(client, caller, submitted)
    assert (await _ticket_dates(session, ticket))[0] == submitted
    cleared_before = await _user(client, caller, CLEARED)
    assert _membership(cleared_before, FINANCE)["updatedAt"] == "2026-10-30T11:00:00Z"

    await _mask_dates(session, ticket)
    cleared_after = await _user(client, caller, CLEARED)
    assert cleared_after.content == cleared_before.content

    masked_response = await _user(client, caller, AUDITOR)
    masked = _membership(masked_response, FINANCE)
    assert masked["updatedAt"] is None
    assert masked["maskedFields"] == [MembershipMaskedField.UPDATED_AT]
    provenance = masked["provenance"]
    assert isinstance(provenance, dict)
    assert provenance["reason"] == CID_MASK
    assert provenance["maskedFields"] == ["reason"]
    assert submitted not in _instants(masked_response.json())
    assert "Month-end closing support" not in masked_response.text


async def _implemented(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> tuple[str, datetime]:
    ticket = await _submitted(client, caller, NOW + timedelta(hours=1))
    for approver in ("msteiner", "pfrei"):
        caller.use(approver)
        decided = await client.post(f"/tickets/{ticket}/decision", json={"decision": "approve"})
        assert decided.status_code == 200, decided.text
    await run_reconciler(session, deferred, NOW + timedelta(hours=2))
    await finish_runs(session, deferred)
    implemented = NOW + timedelta(hours=3)
    await run_reconciler(session, deferred, implemented)
    state = await session.scalar(select(Ticket.state).where(Ticket.id == ticket))
    assert state == "implemented"
    return ticket, implemented


async def test_updated_at_and_next_review_follow_the_request_they_were_implemented_with(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    """The pass that settles the last run implements the request in the same instant, and
    the next review is that instant plus the review interval."""
    ticket, implemented = await _implemented(client, caller, session, deferred)
    assert (await _ticket_dates(session, ticket))[0] == implemented
    cleared_before = await _user(client, caller, CLEARED)
    shown = _membership(cleared_before, FINANCE)
    assert shown["updatedAt"] == "2026-10-30T12:00:00Z"
    shown_provenance = shown["provenance"]
    assert isinstance(shown_provenance, dict)
    next_review = implemented + REVIEW_INTERVAL
    assert datetime.fromisoformat(str(shown_provenance["nextReviewAt"])) == next_review

    await _mask_dates(session, ticket)
    cleared_after = await _user(client, caller, CLEARED)
    assert cleared_after.content == cleared_before.content

    masked_response = await _user(client, caller, AUDITOR)
    masked = _membership(masked_response, FINANCE)
    assert masked["updatedAt"] is None
    assert masked["maskedFields"] == [MembershipMaskedField.UPDATED_AT]
    provenance = masked["provenance"]
    assert isinstance(provenance, dict)
    assert provenance["nextReviewAt"] is None
    assert provenance["reason"] == CID_MASK
    assert provenance["approvals"] == []
    assert provenance["maskedFields"] == ["reason", "nextReviewAt"]
    assert not _instants(masked_response.json()) & {implemented, next_review}


async def test_a_removed_membership_follows_the_leaver_that_removed_it(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    """The leaver's pass removes the groups and implements the leaver in one instant; the
    removed membership no longer names the leaver, the person's identity does."""
    ticket = await create_ticket(client, caller, "lhofer", "leaver")
    caller.use("lhofer")
    effective = NOW + timedelta(days=1)
    scheduled = await client.post(
        "/identity/leavers",
        json={"ticketId": ticket, "userId": JANA, "effectiveAt": effective.isoformat()},
    )
    assert scheduled.status_code == 201, scheduled.text
    await run_reconciler(session, deferred, effective)
    await finish_runs(session, deferred)
    finished = effective + timedelta(minutes=1)
    await run_reconciler(session, deferred, finished)
    assert (await _ticket_dates(session, ticket))[0] == finished
    cleared_before = await _user(client, caller, CLEARED)
    for group_id in JANA_GROUPS:
        shown = _membership(cleared_before, group_id)
        assert shown["state"] == "removed"
        assert datetime.fromisoformat(str(shown["updatedAt"])) == finished

    await _mask_dates(session, ticket)
    cleared_after = await _user(client, caller, CLEARED)
    assert cleared_after.content == cleared_before.content

    masked_response = await _user(client, caller, AUDITOR)
    for group_id in JANA_GROUPS:
        masked = _membership(masked_response, group_id)
        assert masked["updatedAt"] is None
        assert masked["maskedFields"] == [MembershipMaskedField.UPDATED_AT]
    assert finished not in _instants(masked_response.json())


async def test_deciding_a_review_item_and_asking_for_a_removal_never_move_the_ticket(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    """Why ``review.decidedAt`` and ``temporaryRemoval.requestedAt`` stay for every reader:
    neither write touches the ticket row, so neither is the instant of a ticket date."""
    review = await create_ticket(client, caller, "lhofer", "access_review")
    caller.use("lhofer")
    started = await client.post(
        "/identity/access-reviews", json={"ticketId": review, "groupId": ADVISORY}
    )
    assert started.status_code == 201, started.text
    review_dates = await _ticket_dates(session, review)
    incident_dates = await _ticket_dates(session, INCIDENT)

    caller.now = NOW + timedelta(hours=4)
    caller.use("nbaumann")
    decided = await client.post(
        f"/identity/access-reviews/{review}/decisions",
        json={"userId": JANA, "decision": "confirm"},
    )
    assert decided.status_code == 200, decided.text
    caller.now = NOW + timedelta(hours=5)
    caller.use("avogel")
    removal = await client.post(
        "/identity/temporary-removals",
        json={"ticketId": INCIDENT, "userId": JANA, "groupIds": [ADVISORY], "reason": "x"},
    )
    assert removal.status_code == 202, removal.text

    assert await _ticket_dates(session, review) == review_dates
    assert await _ticket_dates(session, INCIDENT) == incident_dates
    item = _membership(await _user(client, caller, AUDITOR), ADVISORY)
    shown_review = item["review"]
    shown_removal = item["temporaryRemoval"]
    assert isinstance(shown_review, dict)
    assert isinstance(shown_removal, dict)
    assert shown_review["decidedAt"] == "2026-10-30T13:00:00Z"
    assert shown_removal["requestedAt"] == "2026-10-30T14:00:00Z"


@contextmanager
def _statements(session: AsyncSession) -> Iterator[list[str]]:
    """Every SQL statement the session's connection runs inside the block."""
    seen: list[str] = []
    connection = session.bind
    assert connection is not None
    engine = connection.sync_engine

    def record(
        _conn: Connection,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        seen.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", record)


async def _members(session: AsyncSession, numbers: range, state: str) -> None:
    """Members of the finance group, each granted by its own ``cid`` request whose dates are
    masked."""
    group = await load_group(session, FINANCE)
    assert group is not None
    await session.execute(text("RESET ROLE"))
    for n in numbers:
        user_id = f"member{n}"
        ticket_id = f"ACC-REQ-{71001 + n}"
        session.add(
            Ticket(
                id=ticket_id,
                type=TicketType.ACCESS_REQUEST,
                title=f"Finance access {n}",
                state="implemented",
                priority=Priority.MEDIUM,
                classification=Classification.CID,
                cid_fields=DATES,
                assignment_group_id="iam",
                requester_id="lhofer",
                created_at=datetime(2026, 1, 1, tzinfo=UTC),
                updated_at=NOW,
            )
        )
        await session.flush()
        await ensure_user(session, user_id, f"Member {n}")
        await seed_membership(
            session,
            user_id=user_id,
            group=group,
            request_ticket_id=ticket_id,
            reason=f"Finance work {n}",
            now=NOW,
            next_review_at=NOW + REVIEW_INTERVAL,
        )
        entity_id = membership_entity_id(user_id, FINANCE)
        await session.execute(
            update(Entity)
            .where(Entity.id == entity_id)
            .values(attributes=Entity.attributes.op("||")({"state": state}))
        )
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def _group_statements(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> tuple[int, list[Membership]]:
    caller.principal = AUDITOR
    with _statements(session) as seen:
        response = await client.get(f"/identity/groups/{FINANCE}")
    assert response.status_code == 200, response.text
    memberships = response.json()["memberships"]
    assert isinstance(memberships, list)
    return len(seen), [Membership.model_validate(m) for m in memberships]


@pytest.mark.parametrize("state", ["active", "removed"])
async def test_one_membership_or_five_run_the_same_statements(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, state: str
) -> None:
    """No N+1: every ticket of the answer is loaded once, in one batch, and a removed
    membership's lifecycle tickets in one more query."""
    await _members(session, range(1), state)
    await _group_statements(client, caller, session)
    one, first = await _group_statements(client, caller, session)
    await _members(session, range(1, 5), state)
    five, second = await _group_statements(client, caller, session)

    assert len(first) == 1
    assert len(second) == 5
    for membership in second:
        assert membership.updated_at is None
        assert MembershipMaskedField.UPDATED_AT in membership.masked_fields
    assert five == one, f"{one} statements for one membership, {five} for five"
