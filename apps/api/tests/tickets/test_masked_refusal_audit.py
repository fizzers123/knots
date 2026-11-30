"""Every masked-field refusal leaves one audit record and no value (AN-106, NFR-06, NFR-07).

AN-085 refuses a change of a field the caller reads masked (``updateTicket``,
``assignTicket``) and AN-096 every tag change while the tags are masked, all through
``tickets.mutations.refuse_masked``. Each refusal is committed as one audit-only ``denied``
record naming the operation and the masked field names, never a stored or a sent value; it
has no activity entry, nothing is logged with a value, the hash chain verifies, and the
answer is the 403 ``masked_field`` of before. A cleared caller's same request leaves no
such record."""

import json
import logging
from dataclasses import dataclass, replace
from typing import Final

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.kernel.principal import Principal
from vibesoar_audit.writer import append_all, verify_database
from vibesoar_contracts.common import ErrorResponse
from vibesoar_contracts.enums import Classification, ErrorCode, Role
from vibesoar_contracts.tickets import TicketMaskedField
from vibesoar_db.models import ActivityEntry, AuditRecord, OutboxEvent
from vibesoar_policy import BASELINE, Action, use_policy

from .conftest import (
    CID_INCIDENT,
    PRINCIPALS,
    Caller,
    make_principal,
    outbox_count,
    outbox_since,
)
from .masked_support import DEFAULT_PEOPLE, TEAM_TAG, fill

F = TicketMaskedField

WRITER: Final = make_principal(
    "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CID
)
"""``analyst_l2`` of SOC L2 cleared for ``cid``: updates and assigns the ``cid`` ticket."""
MASKED_READER: Final = PRINCIPALS["rkeller"]
"""``confidential`` clearance: reads the ``cid`` ticket masked only. ``updateTicket`` and
the tag routes refuse the masked field before the update rule; ``assignTicket`` refuses
the classification first, so it never reaches the masked refusal for this reader."""
CLEARED: Final = "skaufmann"
"""``incident_responder`` of SOC L2 cleared for ``cid``: reads every field."""
WRITE_WITHOUT_REVEAL: Final = replace(
    BASELINE,
    rules={
        role: {
            action: scope
            for action, scope in row.items()
            if role is not Role.ANALYST_L2 or action is not Action.CID_REVEAL
        }
        for role, row in BASELINE.rules.items()
    },
)
"""A bank's rules where ``analyst_l2`` works the ticket without need-to-know
(``cid.reveal``): the uncleared caller with write access a probe needs."""

STORED_TITLE: Final = "Client statement sent to the wrong recipient"
STORED_DESCRIPTION: Final = "Client Example Muster, account 0000-0000."
STORED_TEAM: Final = "soc-l2"
SENT_TITLE: Final = "Probe title Quokka"
SENT_DESCRIPTION: Final = "Probe description Wombat"
ABSENT_TAG: Final = "other-team-tag"

TESTED_LOGGERS_EXCLUDED: Final = ("httpx", "httpcore")
"""The test's own HTTP client logs the URL it calls; the app's logs are what count."""


@dataclass(frozen=True)
class RefusalPath:
    """One way to reach ``refuse_masked``: the request, what ``cidFields`` masks, the
    record expected and every stored or sent value that must appear nowhere."""

    name: str
    operation: str
    event_type: str
    cid_fields: tuple[str, ...]
    method: str
    path: str
    body: dict[str, JsonValue] | None
    fields: tuple[str, ...]
    values: tuple[str, ...]

    def refusal(self) -> dict[str, JsonValue]:
        return ErrorResponse(
            code=ErrorCode.FORBIDDEN,
            message="A field you read masked cannot be changed",
            details={"reason": "masked_field", "fields": list(self.fields)},
        ).model_dump(mode="json")

    def details(self) -> dict[str, JsonValue]:
        return {
            "operation": self.operation,
            "status": 403,
            "code": ErrorCode.FORBIDDEN.value,
            "reason": "masked_field",
            "fields": list(self.fields),
        }


TICKET: Final = f"/tickets/{CID_INCIDENT}"

PATHS: Final = (
    RefusalPath(
        "update title",
        "updateTicket",
        "ticket.update",
        (),
        "PATCH",
        TICKET,
        {"title": SENT_TITLE},
        (F.TITLE.value,),
        (STORED_TITLE, SENT_TITLE),
    ),
    RefusalPath(
        "update description",
        "updateTicket",
        "ticket.update",
        (),
        "PATCH",
        TICKET,
        {"descriptionMd": SENT_DESCRIPTION},
        (F.DESCRIPTION_MD.value,),
        (STORED_DESCRIPTION, SENT_DESCRIPTION, "0000-0000"),
    ),
    RefusalPath(
        "update priority",
        "updateTicket",
        "ticket.update",
        (F.PRIORITY.value,),
        "PATCH",
        TICKET,
        {"priority": "critical"},
        (F.PRIORITY.value,),
        ("critical", "medium"),
    ),
    RefusalPath(
        "update title and priority",
        "updateTicket",
        "ticket.update",
        (F.PRIORITY.value,),
        "PATCH",
        TICKET,
        {"title": SENT_TITLE, "priority": "low"},
        (F.PRIORITY.value, F.TITLE.value),
        (STORED_TITLE, SENT_TITLE, "low", "medium"),
    ),
    RefusalPath(
        "assign a masked assignee",
        "assignTicket",
        "ticket.assign",
        (F.ASSIGNEE_ID.value,),
        "POST",
        f"{TICKET}/assignment",
        {"assigneeId": "lmeier"},
        (F.ASSIGNEE_ID.value,),
        (DEFAULT_PEOPLE.assignee, "lmeier"),
    ),
    RefusalPath(
        "assign a masked team",
        "assignTicket",
        "ticket.assign",
        (F.ASSIGNMENT_GROUP_ID.value,),
        "POST",
        f"{TICKET}/assignment",
        {"assignmentGroupId": "network-security"},
        (F.ASSIGNMENT_GROUP_ID.value,),
        (STORED_TEAM, "network-security"),
    ),
    RefusalPath(
        "add a tag",
        "addTicketTag",
        "ticket.tag_change",
        (F.TAGS.value,),
        "POST",
        f"{TICKET}/tags",
        {"tagId": ABSENT_TAG},
        (F.TAGS.value,),
        (TEAM_TAG, ABSENT_TAG),
    ),
    RefusalPath(
        "remove a tag",
        "removeTicketTag",
        "ticket.tag_change",
        (F.TAGS.value,),
        "DELETE",
        f"{TICKET}/tags/{TEAM_TAG}",
        None,
        (F.TAGS.value,),
        (TEAM_TAG,),
    ),
)

CASES: Final = [
    pytest.param(path, caller_name, id=f"{path.name}, {caller_name}")
    for path in PATHS
    for caller_name in ("writer", "masked reader")
    if caller_name == "writer" or path.operation != "assignTicket"
]
UNCLEARED: Final = {"writer": WRITER, "masked reader": MASKED_READER}


async def _send(client: httpx.AsyncClient, path: RefusalPath) -> httpx.Response:
    return await client.request(path.method, path.path, json=path.body)


def _names_no_value(path: RefusalPath, text: str) -> bool:
    return not any(value in text for value in path.values)


async def _records(session: AsyncSession, refusals: list[OutboxEvent]) -> list[AuditRecord]:
    event_ids = [str(e.event_id) for e in refusals]
    return list(
        await session.scalars(
            select(AuditRecord).where(AuditRecord.details["eventId"].astext.in_(event_ids))
        )
    )


@pytest.mark.parametrize(("path", "caller_name"), CASES)
async def test_every_masked_refusal_leaves_one_denied_record_without_a_value(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    caplog: pytest.LogCaptureFixture,
    path: RefusalPath,
    caller_name: str,
) -> None:
    uncleared: Principal = UNCLEARED[caller_name]
    with use_policy(WRITE_WITHOUT_REVEAL):
        await fill(session, list(path.cid_fields), closed=False)
        caller.principal = uncleared
        before = await outbox_count(session)
        with caplog.at_level(logging.DEBUG):
            response = await _send(client, path)
        assert (response.status_code, response.json()) == (403, path.refusal()), response.text

    app_records = [r for r in caplog.records if not r.name.startswith(TESTED_LOGGERS_EXCLUDED)]
    assert _names_no_value(path, "".join(f"{r.getMessage()}{vars(r)!r}" for r in app_records))

    [refusal] = await outbox_since(session, before)
    assert (refusal.event_type, refusal.aggregate_type, refusal.aggregate_id) == (
        path.event_type,
        "ticket",
        CID_INCIDENT,
    )
    assert refusal.actor_id == uncleared.user_id
    assert refusal.activity_processed_at is not None, "audit only: no activity entry"
    assert {key: refusal.payload.get(key) for key in path.details()} == path.details()
    assert _names_no_value(path, json.dumps(refusal.payload))

    await process_pending(session, limit=1000)
    assert await session.run_sync(lambda s: append_all(s)) >= 1
    [record] = await _records(session, [refusal])
    assert (record.action, record.outcome) == (path.event_type, "denied")
    assert record.actor_id == uncleared.user_id
    assert str(record.source_ip) == "127.0.0.1", "the caller's address, as for every read"
    kept = record.details["payload"]
    assert isinstance(kept, dict)
    assert {key: kept.get(key) for key in path.details()} == path.details()
    assert _names_no_value(path, json.dumps([record.resource, record.details]))
    entries = list(
        await session.scalars(
            select(ActivityEntry.id).where(ActivityEntry.event_ref == str(refusal.event_id))
        )
    )
    assert entries == [], "a refusal is no activity entry"
    assert (await session.run_sync(lambda s: verify_database(s))).ok


@pytest.mark.parametrize("path", PATHS, ids=[p.name for p in PATHS])
async def test_a_cleared_caller_leaves_no_masked_refusal_record(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, path: RefusalPath
) -> None:
    """The control: the same request of a cleared caller is not refused as masked (it may
    still be refused for another reason, such as the legal hold on the title, or an unknown
    tag) and leaves no ``denied`` record of the masked refusal."""
    with use_policy(WRITE_WITHOUT_REVEAL):
        await fill(session, list(path.cid_fields), closed=False)
        caller.use(CLEARED)
        before = await outbox_count(session)
        response = await _send(client, path)
        assert response.json() != path.refusal(), response.text
    events = await outbox_since(session, before)
    assert all(e.event_type != path.event_type for e in events), [e.event_type for e in events]
