"""AN-105: a feed whose ticket masks its dates gives away no time around them.

The ticket is the ``cid`` incident of SOC L2 with ``updatedAt`` and ``closedAt`` in its
``cidFields`` (only a ``cid`` ticket names any). Its feed holds a comment with a
screenshot, edited four minutes later, the note of the close, the note of a later
reassignment and a later comment. The auditor reads the ticket masked (``ticket.read:
global``, no ``cid.reveal``): uncleared. R. Keller with ``cid`` clearance works it in SOC
L2 (``cid.reveal: work``): cleared. An uncleared reader never sees a comment's files on a
``cid`` ticket (AN-083), so their times are proven on the author's own answer, with a
policy that reads the dates masked for the author."""

import base64
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import UUID, uuid4

import pytest
import structlog
from pydantic import JsonValue
from sqlalchemy import Engine, text

from vibesoar_api.activity.policy import (
    DefaultActivityPolicy,
    get_activity_policy,
)
from vibesoar_api.activity.times import encode_entry_cursor
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.activity import ActivityEntry
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import Classification, Role

from .helpers import Harness, principal
from .test_activity_attachments import png_with_gps, upload

TICKET: Final = "SEC-INC-47702"
OTHER_TICKET: Final = "FW-REQ-31402"
FEED: Final = f"/api/v1/tickets/{TICKET}/activity"
CLEARED: Final = principal(max_classification=Classification.CID)
UNCLEARED: Final = principal("aaudit", frozenset({Role.AUDITOR}))

COMMENTED = datetime(2026, 11, 1, 16, 11, 5, tzinfo=UTC)
EDITED = COMMENTED + timedelta(minutes=4)
CLOSED = datetime(2026, 11, 1, 16, 23, 41, tzinfo=UTC)
UPDATED = datetime(2026, 11, 1, 16, 29, 17, tzinfo=UTC)
LATER = datetime(2026, 11, 1, 16, 31, 9, tzinfo=UTC)
TIMES = (COMMENTED, EDITED, CLOSED, UPDATED, LATER)
DATES = ["updatedAt", "closedAt"]


def _minute(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M")


SECRETS = [_minute(at) for at in TIMES]
"""Every time of the feed to the minute: none may reach the uncleared reader."""


@dataclass(frozen=True)
class World:
    comment_id: str
    later_id: str


def _note(engine: Engine, at: datetime, text_md: str, classification: str = "internal") -> str:
    entry_id = str(uuid4())
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO activity_entries (id, ticket_id, kind, text_md, classification, "
                "created_at) VALUES (:i, :t, 'system', :m, :c, :at)"
            ),
            {"i": entry_id, "t": TICKET, "m": text_md, "c": classification, "at": at},
        )
    return entry_id


def _mask_dates(engine: Engine, names: list[str]) -> None:
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE tickets SET cid_fields = :f, updated_at = :u WHERE id = :t"),
            {"f": names, "u": UPDATED, "t": TICKET},
        )


def _comment(api: Harness, at: datetime, text_md: str, **extra: object) -> str:
    api.now = at
    created = api.client.post(
        f"/api/v1/tickets/{TICKET}/comments", json={"textMd": text_md, **extra}
    )
    assert created.status_code == 201, created.text
    return str(created.json()["id"])


@pytest.fixture
def world(api: Harness, seeded: Engine) -> World:
    api.as_user(CLEARED)
    comment_id = _comment(
        api,
        COMMENTED,
        "Screenshot ![Console](attachment:console.png) of the isolation.",
        attachments=[upload("console.png", png_with_gps(), "image/png")],
    )
    api.now = EDITED
    edited = api.client.patch(
        f"/api/v1/tickets/{TICKET}/comments/{comment_id}",
        json={"textMd": "Screenshot ![Console](attachment:console.png) after the isolation."},
    )
    assert edited.status_code == 200, edited.text
    _note(seeded, CLOSED, "R. Keller changed the state from recovery to resolved")
    _note(seeded, UPDATED, "R. Keller moved this ticket to SOC L2")
    later_id = _comment(api, LATER, "Closing summary sent to the data owner.")
    _mask_dates(seeded, DATES)
    return World(comment_id, later_id)


def _feed(api: Harness, **params: str | int) -> Page[ActivityEntry]:
    response = api.client.get(FEED, params=params)
    assert response.status_code == 200, response.text
    return Page[ActivityEntry].model_validate(response.json())


def _raw(api: Harness, **params: str | int) -> bytes:
    response = api.client.get(FEED, params=params)
    assert response.status_code == 200, response.text
    content: bytes = response.content
    return content


def _by_id(page: Page[ActivityEntry]) -> dict[str, ActivityEntry]:
    return {entry.id: entry for entry in page.items}


@dataclass(frozen=True)
class TimeField:
    """One time of the feed: where it is, its value for the cleared reader, its name."""

    name: str
    entry: Callable[[World], str]
    read: Callable[[ActivityEntry], datetime | None]
    value: datetime


FIELDS = (
    TimeField("createdAt", lambda w: w.comment_id, lambda e: e.created_at, COMMENTED),
    TimeField("editedAt", lambda w: w.comment_id, lambda e: e.edited_at, EDITED),
    TimeField("createdAt", lambda w: w.later_id, lambda e: e.created_at, LATER),
)


@pytest.mark.parametrize("field", FIELDS, ids=[f"{f.name}-{i}" for i, f in enumerate(FIELDS)])
@pytest.mark.parametrize("cleared", [False, True], ids=["uncleared", "cleared"])
def test_each_time_of_the_feed_follows_the_masked_dates(
    api: Harness, world: World, field: TimeField, *, cleared: bool
) -> None:
    api.as_user(CLEARED if cleared else UNCLEARED)
    entry = _by_id(_feed(api))[field.entry(world)]
    shown = field.read(entry)
    if cleared:
        assert shown is not None
        assert abs(shown - field.value) < timedelta(seconds=1)
        assert entry.masked_fields == []
    else:
        assert shown is None
        assert field.name in entry.masked_fields


@pytest.mark.parametrize("dates", [["updatedAt"], ["closedAt"], DATES])
def test_every_entry_withholds_its_times_and_the_feed_keeps_its_order(
    api: Harness, world: World, seeded: Engine, dates: list[str]
) -> None:
    _mask_dates(seeded, dates)
    api.as_user(CLEARED)
    cleared = _feed(api)
    api.as_user(UNCLEARED)
    uncleared = _feed(api)
    assert [e.id for e in uncleared.items] == [e.id for e in cleared.items]
    assert len(uncleared.items) == 4
    assert all(e.created_at is None and "createdAt" in e.masked_fields for e in uncleared.items)
    answer = json.dumps(uncleared.model_dump(mode="json", by_alias=True))
    for secret in SECRETS:
        assert secret not in answer


def test_the_cleared_reader_gets_the_feed_byte_for_byte_as_without_masked_dates(
    api: Harness, world: World, seeded: Engine
) -> None:
    api.as_user(CLEARED)
    masked_dates = _raw(api)
    paged_masked = _raw(api, limit=2)
    _mask_dates(seeded, [])
    assert _raw(api) == masked_dates
    assert _raw(api, limit=2) == paged_masked


def test_a_ticket_without_masked_dates_shows_the_uncleared_reader_every_time(
    api: Harness, world: World, seeded: Engine
) -> None:
    _mask_dates(seeded, ["title"])
    api.as_user(UNCLEARED)
    page = _feed(api)
    assert all(e.created_at is not None for e in page.items)
    assert all("createdAt" not in e.masked_fields for e in page.items)


def _pages(api: Harness, limit: int, **params: str) -> list[Page[ActivityEntry]]:
    pages = [_feed(api, limit=limit, **params)]
    while pages[-1].next_cursor is not None:
        pages.append(_feed(api, limit=limit, cursor=pages[-1].next_cursor, **params))
    return pages


def _cursor_text(cursor: str) -> str:
    return base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()


@pytest.mark.parametrize("limit", [1, 2, 3])
@pytest.mark.parametrize("filter_", ["all", "comments", "history"])
def test_the_masked_readers_pages_are_the_cleared_readers_pages(
    api: Harness, world: World, limit: int, filter_: str
) -> None:
    """Same entries, same order, same page boundaries; the cursors name no time."""
    api.as_user(CLEARED)
    cleared = _pages(api, limit, filter=filter_)
    api.as_user(UNCLEARED)
    uncleared = _pages(api, limit, filter=filter_)
    assert [[e.id for e in p.items] for p in uncleared] == [
        [e.id for e in p.items] for p in cleared
    ]
    assert [p.total for p in uncleared] == [p.total for p in cleared]
    for page in uncleared[:-1]:
        assert page.next_cursor is not None
        decoded = _cursor_text(page.next_cursor)
        assert "2026" not in decoded
        assert json.loads(decoded) == [page.items[-1].id]


def _refusal(api: Harness, cursor: str) -> tuple[int, JsonValue]:
    response = api.client.get(FEED, params={"cursor": cursor})
    return response.status_code, response.json()


def test_a_cursor_that_does_not_lead_on_answers_like_a_malformed_one(
    api: Harness, world: World, seeded: Engine
) -> None:
    """A cleared reader's time cursor, an entry of another ticket, an entry above the
    reader's ceiling and an entry the filter leaves out all answer as garbage does."""
    api.as_user(CLEARED)
    time_cursor = _feed(api, limit=1).next_cursor
    assert time_cursor is not None
    elsewhere = _comment_on(api, OTHER_TICKET)
    api.as_user(UNCLEARED)
    malformed = _refusal(api, "garbage!")
    assert malformed[0] == 422
    crafted = base64.urlsafe_b64encode(
        json.dumps([CLOSED.isoformat(), str(UUID(int=0))]).encode()
    ).decode()
    for cursor in (
        time_cursor,
        crafted,
        encode_entry_cursor(UUID(elsewhere)),
        encode_entry_cursor(uuid4()),
    ):
        assert _refusal(api, cursor) == malformed, cursor
    note_cursor = encode_entry_cursor(UUID(_by_id(_feed(api, filter="history")).popitem()[0]))
    response = api.client.get(FEED, params={"cursor": note_cursor, "filter": "comments"})
    assert (response.status_code, response.json()) == malformed


def _comment_on(api: Harness, ticket_id: str) -> str:
    created = api.client.post(f"/api/v1/tickets/{ticket_id}/comments", json={"textMd": "Noted."})
    assert created.status_code == 201, created.text
    return str(created.json()["id"])


def test_a_replayed_masked_cursor_gives_the_cleared_reader_the_same_next_page(
    api: Harness, world: World
) -> None:
    api.as_user(UNCLEARED)
    first = _feed(api, limit=2)
    assert first.next_cursor is not None
    masked_next = _feed(api, limit=2, cursor=first.next_cursor)
    api.as_user(CLEARED)
    cleared_next = _feed(api, limit=2, cursor=first.next_cursor)
    assert [e.id for e in cleared_next.items] == [e.id for e in masked_next.items]
    assert all(e.created_at is not None for e in cleared_next.items)


class UnclearedPolicy(DefaultActivityPolicy):
    """The author of a comment who reads the ticket's dates masked."""

    def may_reveal(self, principal: Principal, ticket: LoadedTicket) -> bool:
        return False


def test_the_authors_own_answers_withhold_the_times_too(api: Harness, world: World) -> None:
    api.app.dependency_overrides[get_activity_policy] = UnclearedPolicy
    api.as_user(CLEARED)
    api.now = LATER + timedelta(minutes=1)
    created = api.client.post(
        f"/api/v1/tickets/{TICKET}/comments",
        json={
            "textMd": "One more ![Console](attachment:console.png).",
            "attachments": [upload("console.png", png_with_gps(), "image/png")],
        },
    )
    assert created.status_code == 201, created.text
    entry = ActivityEntry.model_validate(created.json())
    assert entry.created_at is None
    assert [f.created_at for f in entry.attachments] == [None]
    assert entry.masked_fields == ["createdAt", "attachments.createdAt"]
    assert _minute(api.now) not in created.text
    api.now = LATER + timedelta(minutes=2)
    edited = api.client.patch(
        f"/api/v1/tickets/{TICKET}/comments/{entry.id}",
        json={"textMd": "One more, edited ![Console](attachment:console.png)."},
    )
    assert edited.status_code == 200, edited.text
    shown = ActivityEntry.model_validate(edited.json())
    assert (shown.created_at, shown.edited_at) == (None, None)
    assert shown.masked_fields == ["createdAt", "editedAt", "attachments.createdAt"]
    assert _minute(LATER + timedelta(minutes=2)) not in edited.text


def test_the_cleared_authors_answer_keeps_its_time(api: Harness, world: World) -> None:
    api.as_user(CLEARED)
    api.now = LATER + timedelta(minutes=1)
    created = api.client.post(
        f"/api/v1/tickets/{TICKET}/comments",
        json={
            "textMd": "One more ![Console](attachment:console.png).",
            "attachments": [upload("console.png", png_with_gps(), "image/png")],
        },
    )
    assert created.status_code == 201, created.text
    entry = ActivityEntry.model_validate(created.json())
    assert entry.created_at == api.now
    assert [f.created_at for f in entry.attachments] == [api.now]
    assert entry.masked_fields == []


def test_no_time_reaches_a_log_line_or_an_event_of_the_uncleared_read(
    api: Harness, world: World, seeded: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    with seeded.connect() as conn:
        before = conn.execute(text("SELECT count(*) FROM outbox")).scalar_one()
    api.as_user(UNCLEARED)
    caplog.set_level("DEBUG")
    with structlog.testing.capture_logs() as logs:
        for page in _pages(api, 2):
            assert page.items
        _refusal(api, "garbage!")
    with seeded.connect() as conn:
        events = conn.execute(
            text("SELECT payload::text FROM outbox ORDER BY id OFFSET :n"), {"n": before}
        ).scalars()
        written = [repr(logs), caplog.text, *events]
    for secret in SECRETS:
        for line in written:
            assert secret not in line
