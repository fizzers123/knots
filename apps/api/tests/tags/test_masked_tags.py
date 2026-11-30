"""A tag change never tells whether a masked tag is there (AN-096, NFR-07).

Since AN-085 a reader without need-to-know sees only the system tags of an item whose
``cidFields`` name ``tags``. Before AN-096 an add or remove still answered a no-op for a tag
the item had (or lacked) and a change otherwise, so a reader with write access could probe
the hidden tags. Now every add and remove on such an item is refused with 403
``masked_field`` before the tag is looked up or compared: one answer, one sequence of
database statements and one audit record naming no tag, whatever tag is sent. A cleared
reader changes the tags as before."""

import json
import logging
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import Final

import httpx
import pytest
from sqlalchemy import event, select, text, update
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.kernel.principal import Principal
from vibesoar_audit.writer import append_all, verify_database
from vibesoar_contracts.common import ErrorResponse
from vibesoar_contracts.enums import Classification, ErrorCode, Role
from vibesoar_contracts.tickets import TicketMaskedField
from vibesoar_db.models import ActivityEntry, AuditRecord, OutboxEvent
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.rls import SYSTEM_SCOPE_SQL
from vibesoar_policy import BASELINE, Action, use_policy

from .conftest import (
    DDOS,
    INCIDENT,
    PRINCIPALS,
    RETIRED,
    THIRD_PARTY,
    Caller,
    make_principal,
    observe,
    outbox_count,
    outbox_since,
    tag_as_knots,
    tags_on,
)

CLEARED: Final = "pfrei"
"""``incident_responder`` of SOC L2 with ``cid`` clearance: reads the tags."""
WRITER: Final = make_principal(
    "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CID
)
"""``analyst_l2`` of SOC L2 with ``cid`` clearance: updates the ``cid`` item."""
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
"""A bank's rules where ``analyst_l2`` works the item but has no need-to-know
(``cid.reveal``): the reader the oracle served, with write access and the tags masked."""

PRESENT_SYSTEM_TAG: Final = "migrated-history"
ABSENT_SYSTEM_TAG: Final = "testing"
UNKNOWN_TAG: Final = "no-such-tag"

HARNESS_SAVEPOINT: Final = re.compile(r"^(RELEASE |ROLLBACK TO )?SAVEPOINT sa_savepoint_\d+$")
"""The test's own transaction bookkeeping (a savepoint per request, a new root savepoint
after the refusal's commit): not the app's path."""
CLIENT_LOGGERS: Final = ("httpx", "httpcore")
"""The test's own HTTP client logs the URL it calls; the app's logs are what count."""
DROP_SYSTEM_SCOPE: Final = text("SELECT set_config('vibesoar.system_scope', '', true)")

PRESENT: Final = THIRD_PARTY
ABSENT: Final = DDOS

EVERY_KIND_OF_TAG: Final = (
    PRESENT,
    ABSENT,
    PRESENT_SYSTEM_TAG,
    ABSENT_SYSTEM_TAG,
    RETIRED,
    UNKNOWN_TAG,
)
"""Present and absent team tags, present and absent system tags, an inactive and an
unknown tag: none of them may change the answer."""

REFUSAL: Final = ErrorResponse(
    code=ErrorCode.FORBIDDEN,
    message="A field you read masked cannot be changed",
    details={"reason": "masked_field", "fields": [TicketMaskedField.TAGS.value]},
).model_dump(mode="json")

ADD: Final = "add"
REMOVE: Final = "remove"
OPERATIONS: Final = (ADD, REMOVE)


async def _classify_cid(session: AsyncSession, cid_fields: list[str]) -> None:
    """The item becomes ``cid`` with these ``cidFields`` (only a ``cid`` item names any)."""
    await session.execute(SYSTEM_SCOPE_SQL)
    try:
        await session.execute(
            update(TicketRow)
            .where(TicketRow.id == INCIDENT)
            .values(classification=Classification.CID, cid_fields=cid_fields)
        )
        await session.flush()
    finally:
        await session.execute(DROP_SYSTEM_SCOPE)
    session.expire_all()


async def _mask_tags(session: AsyncSession) -> None:
    """The item carries a present team tag and a present system tag, and its tags become
    CID (``cidFields``), as a classifier would name them."""
    await tag_as_knots(session, INCIDENT, PRESENT)
    await tag_as_knots(session, INCIDENT, PRESENT_SYSTEM_TAG)
    await _classify_cid(session, [TicketMaskedField.TAGS.value])


async def _change(client: httpx.AsyncClient, operation: str, tag_id: str) -> httpx.Response:
    if operation == ADD:
        return await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": tag_id})
    return await client.delete(f"/tickets/{INCIDENT}/tags/{tag_id}")


def _names_no_tag(text: str) -> bool:
    return not any(tag in text for tag in EVERY_KIND_OF_TAG)


@dataclass
class Statements:
    """The SQL the database saw during one request: statement texts and parameters."""

    texts: list[str] = field(default_factory=list)
    parameters: list[str] = field(default_factory=list)


@contextmanager
def _recorded(session: AsyncSession) -> Iterator[Statements]:
    seen = Statements()
    connection = session.bind
    assert isinstance(connection, AsyncConnection)
    sync_connection = connection.sync_connection
    assert sync_connection is not None

    def before(
        _conn: Connection,
        _cursor: object,
        statement: str,
        parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        seen.texts.append(statement)
        seen.parameters.append(repr(parameters))

    event.listen(sync_connection, "before_cursor_execute", before)
    try:
        yield seen
    finally:
        event.remove(sync_connection, "before_cursor_execute", before)


UNCLEARED: Final = {"writer": WRITER, "masked reader": PRINCIPALS["rkeller"]}
"""Who reads the tags masked: the writer without need-to-know, and an analyst who reads the
``cid`` item masked only (``confidential`` clearance, no update)."""


@pytest.fixture(params=list(UNCLEARED))
def uncleared(request: pytest.FixtureRequest) -> Principal:
    name = request.param
    assert isinstance(name, str)
    return UNCLEARED[name]


async def test_the_writer_works_the_item_until_its_tags_are_masked(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The control: the writer changes the tags of the ``cid`` item while they are not
    masked (the reader the oracle served), and the setup masks ``tags`` for them only."""
    with use_policy(WRITE_WITHOUT_REVEAL):
        await _classify_cid(session, [])
        caller.principal = WRITER
        assert (await _change(client, ADD, ABSENT)).status_code == 200, "may update the item"
        assert (await _change(client, REMOVE, ABSENT)).status_code == 200

        await _mask_tags(session)
        masked = (await client.get(f"/tickets/{INCIDENT}")).json()
        assert TicketMaskedField.TAGS.value in masked["maskedFields"]
        assert masked["tags"] == [PRESENT_SYSTEM_TAG]
        caller.use(CLEARED)
        shown = (await client.get(f"/tickets/{INCIDENT}")).json()
        assert TicketMaskedField.TAGS.value not in shown["maskedFields"]
        assert shown["tags"] == [PRESENT_SYSTEM_TAG, PRESENT]


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("tag_id", [PRESENT, ABSENT], ids=["present", "absent"])
async def test_a_masked_tag_change_answers_the_same_and_a_cleared_one_applies(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    uncleared: Principal,
    operation: str,
    tag_id: str,
) -> None:
    with use_policy(WRITE_WITHOUT_REVEAL):
        await _mask_tags(session)
        stored = await tags_on(session, INCIDENT)

        caller.principal = uncleared
        before = await outbox_count(session)
        refused = await _change(client, operation, tag_id)
        assert (refused.status_code, refused.json()) == (403, REFUSAL)
        assert await tags_on(session, INCIDENT) == stored
        [audit_only] = await outbox_since(session, before)
        assert audit_only.event_type == "ticket.tag_change"
        assert audit_only.activity_processed_at is not None, "no activity entry for a refusal"

        caller.use(CLEARED)
        applied = await _change(client, operation, tag_id)
        assert applied.status_code == 200, applied.text
        changed = {*stored, tag_id} if operation == ADD else set(stored) - {tag_id}
        assert await tags_on(session, INCIDENT) == sorted(changed)
        assert applied.json()["tags"] == sorted(changed)


@pytest.mark.parametrize("operation", OPERATIONS)
async def test_every_tag_gets_one_answer_and_one_database_path(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    uncleared: Principal,
    operation: str,
) -> None:
    """Present or absent, team or system, inactive or unknown: the same status and body,
    and the same statements, none of which carries the tag (the refusal comes before the
    catalog and the item's tags are compared)."""
    with use_policy(WRITE_WITHOUT_REVEAL):
        await _mask_tags(session)
        caller.principal = uncleared
        answers: set[tuple[int, str]] = set()
        paths: set[tuple[str, ...]] = set()
        for tag_id in EVERY_KIND_OF_TAG:
            with _recorded(session) as statements:
                response = await _change(client, operation, tag_id)
            answers.add((response.status_code, response.text))
            paths.add(tuple(t for t in statements.texts if not HARNESS_SAVEPOINT.match(t)))
            assert _names_no_tag("\n".join(statements.parameters)), tag_id
        assert len(answers) == 1, "the same answer for every tag"
        [(status, body)] = answers
        assert (status, json.loads(body)) == (403, REFUSAL)
        assert len(paths) == 1, "the same statements for every tag"


async def test_the_refusal_is_audited_without_a_tag_and_logs_none(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    uncleared: Principal,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with use_policy(WRITE_WITHOUT_REVEAL):
        await _mask_tags(session)
        caller.principal = uncleared
        before = await outbox_count(session)
        with caplog.at_level(logging.DEBUG):
            for operation in OPERATIONS:
                for tag_id in EVERY_KIND_OF_TAG:
                    assert (await _change(client, operation, tag_id)).status_code == 403
    app_records = [r for r in caplog.records if not r.name.startswith(CLIENT_LOGGERS)]
    assert _names_no_tag("".join(f"{r.getMessage()}{vars(r)!r}" for r in app_records))

    refusals = await outbox_since(session, before)
    assert len(refusals) == len(OPERATIONS) * len(EVERY_KIND_OF_TAG)
    assert {(e.event_type, e.aggregate_id, e.actor_id) for e in refusals} == {
        ("ticket.tag_change", INCIDENT, uncleared.user_id)
    }
    payloads = await observe(
        session,
        select(OutboxEvent.payload).where(OutboxEvent.id.in_([e.id for e in refusals])),
    )
    assert _names_no_tag(json.dumps(payloads))
    assert {p.get("operation") for p in payloads} == {"addTicketTag", "removeTicketTag"}

    await process_pending(session, limit=1000)
    assert await session.run_sync(lambda s: append_all(s)) >= len(refusals)
    event_ids = [str(e.event_id) for e in refusals]
    records = list(
        await session.scalars(
            select(AuditRecord).where(AuditRecord.details["eventId"].astext.in_(event_ids))
        )
    )
    assert len(records) == len(refusals), "one audit record per refusal"
    assert {(r.action, r.outcome) for r in records} == {("ticket.tag_change", "denied")}
    assert _names_no_tag(json.dumps([(r.resource, r.details) for r in records]))
    entries = list(
        await session.scalars(
            select(ActivityEntry.id).where(ActivityEntry.event_ref.in_(event_ids))
        )
    )
    assert entries == [], "a refusal is no activity entry"
    assert (await session.run_sync(lambda s: verify_database(s))).ok
