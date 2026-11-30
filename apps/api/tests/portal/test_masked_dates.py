"""AN-093: every maskable field of a portal item is masked as the ticket masks it.

The item is a real portal access request by Jana Meier for herself (with a segregation of
duties conflict), closed, reclassified ``cid`` by the SOC with its dates in ``cidFields``.
She reads it as an analyst of another team: her business role lets her read the ``cid``
ticket she raised masked (``masked_cid_read``), but not reveal it, so being the requester
clears nothing. Cleared, she works the IAM team with ``cid`` clearance (``cid.reveal:
work``). Every answer is read through the HTTP routes and validated as ``MyRequest``."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx
import pytest
import structlog
from pydantic import JsonValue, ValidationError
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.portal import records
from vibesoar_api.portal import service as portal_service
from vibesoar_api.tickets import service as tickets_service
from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.portal import MyRequest, SecurityReportOutcome
from vibesoar_db.models import AuditRecord, OutboxEvent, Ticket
from vibesoar_policy import CID_MASK

from .conftest import NOW, Caller, as_system, outbox_count, outbox_since
from .test_access_requests import FULL_CONFLICT, REQUEST

UPDATED = datetime(2026, 10, 31, 13, 47, tzinfo=UTC)
CLOSED = datetime(2026, 11, 1, 16, 23, tzinfo=UTC)
OUTCOME = "Granted after the review of the second signature, reference Q-7781."
IAM = "iam"
CONFLICT: dict[str, JsonValue] = {**FULL_CONFLICT}


def _reader(*, cleared: bool) -> Principal:
    return Principal(
        user_id="jmeier",
        display_name="Jana Meier",
        roles=frozenset({Role.EMPLOYEE, Role.ANALYST_L1}),
        group_ids=frozenset({IAM if cleared else "soc-l1"}),
        max_classification=Classification.CID if cleared else Classification.CONFIDENTIAL,
    )


UNCLEARED = _reader(cleared=False)
CLEARED = _reader(cleared=True)


@dataclass(frozen=True)
class Item:
    ticket_id: str
    title: str


async def _closed_cid_request(client: httpx.AsyncClient, session: AsyncSession) -> Item:
    created = await client.post("/portal/access-requests", json=REQUEST)
    assert created.status_code == 201, created.text
    assert created.json()["sodConflicts"] == [FULL_CONFLICT]
    ticket_id = str(created.json()["ticketId"])
    await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    await session.execute(
        update(Ticket)
        .where(Ticket.id == ticket_id)
        .values(
            state="rejected",
            updated_at=UPDATED,
            closed_at=CLOSED,
            outcome_text=OUTCOME,
            classification="cid",
            cid_fields=["updatedAt", "closedAt"],
        )
    )
    stored = await session.execute(
        select(Ticket.updated_at, Ticket.closed_at).where(Ticket.id == ticket_id)
    )
    assert tuple(stored.one()) == (UPDATED, CLOSED)
    return Item(ticket_id, str(created.json()["title"]))


def _when(at: datetime) -> str:
    """The minute of a time: in the answer's ``Z`` form and in ``isoformat`` alike."""
    return at.strftime("%Y-%m-%dT%H:%M")


@dataclass(frozen=True)
class Field:
    """One maskable field: its value for a cleared reader and the withheld form."""

    name: str
    cleared: Callable[[Item], JsonValue]
    withheld: JsonValue


FIELDS = (
    Field("title", lambda item: item.title, CID_MASK),
    Field("updatedAt", lambda _: UPDATED.isoformat().replace("+00:00", "Z"), None),
    Field("closedAt", lambda _: CLOSED.isoformat().replace("+00:00", "Z"), None),
    Field("outcome", lambda _: OUTCOME, CID_MASK),
    Field("sodConflicts", lambda _: [CONFLICT], []),
)


def _secrets(item: Item) -> list[str]:
    """Every masked value as text, so a test can tell it appears nowhere."""
    return [
        item.title,
        OUTCOME,
        _when(UPDATED),
        _when(CLOSED),
        str(FULL_CONFLICT["conflictsWith"]),
        str(FULL_CONFLICT["heldSince"])[:16],
    ]


async def _answers(client: httpx.AsyncClient, ticket_id: str) -> list[dict[str, JsonValue]]:
    """The item from ``getMyRequest`` and from ``listMyRequests``, each a valid
    ``MyRequest``."""
    one = await client.get(f"/portal/requests/{ticket_id}")
    assert one.status_code == 200, one.text
    listed = await client.get("/portal/requests", params={"status": "all"})
    assert listed.status_code == 200, listed.text
    [from_list] = [i for i in listed.json()["items"] if i["ticketId"] == ticket_id]
    answers: list[dict[str, JsonValue]] = [one.json(), from_list]
    for answer in answers:
        MyRequest.model_validate(answer)
    return answers


@pytest.mark.parametrize("field", FIELDS, ids=[f.name for f in FIELDS])
@pytest.mark.parametrize("cleared", [False, True], ids=["uncleared", "cleared"])
async def test_each_maskable_field_follows_the_tickets_masking(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    field: Field,
    *,
    cleared: bool,
) -> None:
    item = await _closed_cid_request(client, session)
    caller.principal = CLEARED if cleared else UNCLEARED
    for answer in await _answers(client, item.ticket_id):
        masked = answer["maskedFields"]
        assert isinstance(masked, list)
        if cleared:
            assert answer[field.name] == field.cleared(item)
            assert masked == []
        else:
            assert answer[field.name] == field.withheld
            assert field.name in masked


async def test_the_uncleared_requester_sees_what_the_ticket_shows_and_no_masked_value(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The item names exactly what it withholds, its ticket fields hold what
    ``getTicket`` shows the same reader, and no masked value is in the answers."""
    item = await _closed_cid_request(client, session)
    caller.principal = UNCLEARED
    ticket = await client.get(f"/tickets/{item.ticket_id}")
    assert ticket.status_code == 200, ticket.text
    shown = ticket.json()
    assert {"title", "updatedAt", "closedAt"} <= set(shown["maskedFields"])
    for answer in await _answers(client, item.ticket_id):
        assert answer["maskedFields"] == [
            "title",
            "outcome",
            "updatedAt",
            "closedAt",
            "sodConflicts",
        ]
        for name in ("title", "state", "createdAt", "updatedAt", "closedAt"):
            assert answer[name] == shown[name]
        assert answer["reportOutcome"] is None
        for value in _secrets(item):
            assert value not in str(answer)


async def test_no_masked_value_reaches_a_log_line_or_an_audit_record(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The ``cid`` reads are audited (one record per item read), by id and classification
    only."""
    item = await _closed_cid_request(client, session)
    caller.principal = UNCLEARED
    before = await outbox_count(session)
    caplog.set_level("DEBUG")
    with structlog.testing.capture_logs() as logs:
        await _answers(client, item.ticket_id)
    reads = await outbox_since(session, before)
    assert [(e.event_type, e.aggregate_id) for e in reads] == [
        ("ticket.read", item.ticket_id),
        ("ticket.read", item.ticket_id),
    ]
    assert await session.run_sync(lambda s: append_all(s)) >= len(reads)
    records = await as_system(
        session,
        select(AuditRecord).where(
            AuditRecord.details["eventId"].astext.in_([str(e.event_id) for e in reads])
        ),
    )
    assert len(records) == len(reads)
    written = [
        repr(logs),
        caplog.text,
        *(repr(_columns(e)) for e in reads),
        *(repr(r.details) for r in records),
    ]
    for value in _secrets(item):
        for text_written in written:
            assert value not in text_written


def _columns(event: OutboxEvent) -> dict[str, object]:
    return {column.key: getattr(event, column.key) for column in OutboxEvent.__mapper__.columns}


async def test_an_item_that_fails_validation_names_no_masked_value_in_its_error(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The item is masked before it is validated: a broken row (a report outcome on an
    access request) fails with an error that carries only the masked form, also in the
    full input the error holds (``str`` shortens it); a cleared reader's error has it."""
    item = await _closed_cid_request(client, session)
    ticket, view = await tickets_service.require_view(
        session, UNCLEARED, item.ticket_id, NOW, requester_view=True
    )
    details = await records.access_details(session, [item.ticket_id])
    ticket.row.report_outcome = SecurityReportOutcome.NO_THREAT
    with pytest.raises(ValidationError) as failed:
        portal_service._view(UNCLEARED, ticket, view, details.get(item.ticket_id))
    message = str(failed.value)
    assert "only a security report has a report outcome" in message
    for value in _secrets(item):
        assert value not in message
        assert value not in repr(failed.value.errors())
    with pytest.raises(ValidationError) as revealed:
        portal_service._view(CLEARED, ticket, view, details.get(item.ticket_id))
    assert OUTCOME in repr(revealed.value.errors())
    ticket.row.report_outcome = None
