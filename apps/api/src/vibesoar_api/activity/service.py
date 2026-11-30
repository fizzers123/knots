"""Comments, the feed and markdown preview.

Comments store raw markdown. Every returned entry carries ``html``, rendered with
``vibesoar_markdown.render`` and the reader's reference visibility: exactly what the
preview returns for the same text and reader.

Outbox payloads never carry comment text, only ids, versions and hashes (NFR-07).

A comment's files (ADR 0023) come with it: stored in the same transaction
(``attachments.py``), listed in ``ActivityEntry.attachments`` for whoever may read the
comment unmasked, and served by :func:`read_attachment`.
"""

import base64
import binascii
import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from pydantic import AwareDatetime, JsonValue, TypeAdapter, ValidationError
from sqlalchemy import ColumnElement, String, and_, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity import attachments, insider_note, times
from vibesoar_api.activity.notes import escape, humanize_state
from vibesoar_api.activity.policy import ActivityPolicy, classifications_up_to
from vibesoar_api.authz import apply_row_security
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.portal.text import free_text
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_api.tickets.service import load as load_loaded_ticket
from vibesoar_contracts.activity import (
    ActivityEntry,
    ActivityEntryMaskedField,
    ActivityQuery,
    AttachmentKind,
    AttachmentRefusal,
    AttachmentScanStatus,
    CommentAttachment,
    CommentCreate,
    CommentUpdate,
    MarkdownPreviewRequest,
    MarkdownPreviewResponse,
)
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import (
    ActivityFilter,
    ActivityKind,
    ActivityVisibility,
    Classification,
    ErrorCode,
)
from vibesoar_db.models import ActivityEntry as ActivityRow
from vibesoar_db.models import (
    ActivityEntryVersion,
    Notification,
    OutboxEvent,
    Ticket,
    TicketTag,
)
from vibesoar_db.models import CommentAttachment as AttachmentRow
from vibesoar_markdown import (
    AttachmentLinks,
    Reference,
    RefKind,
    extract_references,
    render,
)
from vibesoar_policy import CID_MASK, TicketView, comment_visibility
from vibesoar_policy.testing import notifies

EDIT_WINDOW = timedelta(minutes=15)
COMMENT_CREATED = "comment.created"
COMMENT_EDITED = "comment.edited"
ACTIVITY_READ = "activity.read"
ATTACHMENT_READ = "attachment.read"
"""A download on a confidential or CID work item (NFR-06): ids, kind, size, hash only."""
AUDITED_DOWNLOADS = frozenset({Classification.CONFIDENTIAL, Classification.CID})
ANONYMOUS_UPLOADER = "vibesoar"
"""``createdBy`` of a staff member's file in the requester view, which keeps staff
anonymous (L2): KNOTS' own login (the seed's system actor), never a person."""
MENTION_NOTIFICATION = "mention"
STATE_CHANGE_EVENTS = frozenset({"ticket.transitioned", "ticket.decided"})
"""Ticket events whose note a requester reads when ``fromState`` and ``toState`` differ."""
MAX_MENTION_NOTIFICATIONS = 20
"""Notifications one comment can cause over its whole life, including edits."""

_CURSOR = TypeAdapter(tuple[AwareDatetime, UUID])


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def effective_classification(base: Classification, *, contains_cid: bool) -> Classification:
    """An entry that holds CID is classified ``cid`` whatever its ticket says (review M3)."""
    return Classification.CID if contains_cid else base


def to_contract(
    row: ActivityRow, html: str, files: Sequence[CommentAttachment] = ()
) -> ActivityEntry:
    return ActivityEntry(
        id=str(row.id),
        ticket_id=row.ticket_id,
        kind=row.kind,
        actor_id=row.actor_id,
        via=row.via,
        text_md=row.text_md,
        entity_ref=row.entity_ref,
        event_ref=row.event_ref,
        classification=row.classification,
        visibility=row.visibility,
        contains_cid=row.contains_cid,
        html=html,
        version=row.version,
        created_at=row.created_at,
        edited_at=row.edited_at,
        attachments=list(files),
    )


def _not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Not found")


async def load_view(
    session: AsyncSession,
    ticket_id: str,
    principal: Principal,
    policy: ActivityPolicy,
    now: datetime | None = None,
) -> tuple[LoadedTicket, TicketView]:
    """The ticket and the caller's view of it, or 404 when it does not exist or the
    caller may not read it.

    Same decision as ``getTicket``: the transaction is scoped to the caller first (row
    level security, including masked ``cid`` reads), then the ticket is loaded like the
    tickets module loads it and must pass ``can(ticket.read)``. Both cases answer the
    same, so the response never confirms a hidden ticket.
    """
    await apply_row_security(session, principal, keep=True)
    ticket = await load_loaded_ticket(session, ticket_id, now or datetime.now(UTC))
    if ticket is None or not policy.can_read_ticket(principal, ticket):
        raise _not_found()
    view = policy.view(principal, ticket)
    if view is None:
        raise _not_found()
    return ticket, view


async def load_ticket(
    session: AsyncSession,
    ticket_id: str,
    principal: Principal,
    policy: ActivityPolicy,
    now: datetime | None = None,
) -> LoadedTicket:
    """:func:`load_view` without the view."""
    ticket, _ = await load_view(session, ticket_id, principal, policy, now)
    return ticket


def state_changes(ticket_id: str) -> ColumnElement[bool]:
    """System notes of events that changed the ticket's state (``fromState`` and
    ``toState`` differ): transitions, and decisions that approved or rejected it.

    The outbox is under row level security like its ticket (migration 0010), so this
    reads only events of a ticket the caller sees. The note of such an event is a plain
    sentence ("R. Keller changed the state from triage to closed"): transition notes
    never carry the transition note text, which stays in the event.
    """
    from_state = func.jsonb_extract_path_text(OutboxEvent.payload, "fromState")
    to_state = func.jsonb_extract_path_text(OutboxEvent.payload, "toState")
    events = select(cast(OutboxEvent.event_id, String)).where(
        OutboxEvent.aggregate_type == "ticket",
        OutboxEvent.aggregate_id == ticket_id,
        OutboxEvent.event_type.in_(STATE_CHANGE_EVENTS),
        to_state.is_not(None),
        from_state.is_distinct_from(to_state),
    )
    return and_(ActivityRow.kind == ActivityKind.SYSTEM, ActivityRow.event_ref.in_(events))


def visible_in(view: TicketView, ticket_id: str) -> list[ColumnElement[bool]]:
    """The SQL form of ``vibesoar_policy.activity_visible``: everything in the full
    view; in the requester view ``requester`` entries and state changes only."""
    if view is TicketView.FULL:
        return []
    return [or_(ActivityRow.visibility == ActivityVisibility.REQUESTER, state_changes(ticket_id))]


def _masked(row: ActivityRow, ticket: LoadedTicket) -> bool:
    """Same rule as ``vibesoar_policy.mask_activity``: an entry of a ``cid`` ticket, a
    ``cid`` entry or one that holds CID is masked without ``cid.reveal``."""
    cid_context = Classification.CID in {ticket.row.classification, row.classification}
    return cid_context or row.contains_cid


def _masked_fields(row: ActivityRow, cid_context: bool) -> list[ActivityEntryMaskedField]:
    """What a hidden entry names as masked (AN-083): its text; in a ``cid`` context its
    references; a comment's files. A withheld reference or the files are named whatever the
    entry held, so the list never tells whether a masked entry had any."""
    named = [ActivityEntryMaskedField.TEXT_MD]
    if cid_context:
        named += [ActivityEntryMaskedField.ENTITY_REF, ActivityEntryMaskedField.EVENT_REF]
    if row.kind is ActivityKind.COMMENT:
        named.append(ActivityEntryMaskedField.ATTACHMENTS)
    return named


async def render_many(
    session: AsyncSession,
    texts: Sequence[str],
    principal: Principal,
    policy: ActivityPolicy,
    files: Sequence[AttachmentLinks | None] | None = None,
) -> list[str]:
    """HTML for each text as ``principal`` sees it, with one visibility lookup in total.
    ``files`` are each text's own attachments, which its ``attachment:<name>`` images show."""
    links = list(files) if files is not None else [None] * len(texts)
    per_text = [extract_references(t, attachments=a) for t, a in zip(texts, links, strict=True)]
    wanted: set[Reference] = set()
    for refs in per_text:
        wanted.update(refs)
    visible = await policy.visible_references(session, principal, wanted) if wanted else set()
    return [
        render(t, visible.__contains__, attachments=a) for t, a in zip(texts, links, strict=True)
    ]


async def render_for(
    session: AsyncSession,
    text_md: str,
    principal: Principal,
    policy: ActivityPolicy,
    files: AttachmentLinks | None = None,
) -> str:
    """The HTML ``principal`` sees for ``text_md``. Feed, comments and preview all use it."""
    [html] = await render_many(session, [text_md], principal, policy, [files])
    return html


async def _entries(
    session: AsyncSession,
    rows: Sequence[ActivityRow],
    principal: Principal,
    policy: ActivityPolicy,
    ticket: LoadedTicket,
    view: TicketView = TicketView.FULL,
) -> list[ActivityEntry]:
    """The contract entries of ``rows`` as ``principal`` sees them.

    A masked comment hides its files as well (NFR-07, ADR 0023 A6). Internal references
    (entities, events) never reach the requester view, and staff stay anonymous there: only
    the people who raised the item keep their name (L2).
    """
    reveal = policy.may_reveal(principal, ticket)
    hidden = {r.id for r in rows if not reveal and _masked(r, ticket)}
    texts = [CID_MASK if r.id in hidden else r.text_md for r in rows]
    neutralized: set[UUID] = set()
    if view is TicketView.REQUESTER:
        neutral = await neutral_notes(session, rows)
        neutralized = {r.id for r in rows if r.kind is ActivityKind.SYSTEM and r.id in neutral}
        texts = [
            neutral.get(r.id, t) if r.kind is ActivityKind.SYSTEM else t
            for r, t in zip(rows, texts, strict=True)
        ]
    unmasked_comment_ids = [
        r.id for r in rows if r.kind is ActivityKind.COMMENT and r.id not in hidden
    ]
    files = await attachments.for_entries(session, unmasked_comment_ids)
    raised = {ticket.row.requester_id, ticket.row.created_by, ticket.row.requested_for_id}
    links = [attachments.links(ticket.row.id, files.get(r.id, [])) for r in rows]
    htmls = await render_many(session, texts, principal, policy, links)
    entries: list[ActivityEntry] = []
    for row, text_md, html in zip(rows, texts, htmls, strict=True):
        shown = [
            attachments.to_contract(
                f,
                created_by=None
                if view is TicketView.FULL or f.created_by in raised
                else ANONYMOUS_UPLOADER,
            )
            for f in files.get(row.id, [])
        ]
        entry = to_contract(row, html, shown)
        if row.id in hidden and row.id not in neutralized:
            cid_context = Classification.CID in {ticket.row.classification, row.classification}
            entry = entry.model_copy(
                update={"text_md": text_md, "masked_fields": _masked_fields(row, cid_context)}
                | ({"entity_ref": None, "event_ref": None} if cid_context else {})
            )
        if view is TicketView.REQUESTER:
            actor = row.actor_id if row.actor_id in raised - {None} else None
            entry = entry.model_copy(
                update={
                    "text_md": text_md,
                    "actor_id": actor,
                    "entity_ref": None,
                    "event_ref": None,
                    "via": None,
                }
            )
        entries.append(entry)
    return entries


async def neutral_notes(session: AsyncSession, rows: Sequence[ActivityRow]) -> dict[UUID, str]:
    """The requester view of state change notes: the same change without naming who
    made it ("The state changed from new to triage"). The stored note names the analyst;
    the requester view shows no staff (security review L2)."""
    refs = {r.event_ref: r.id for r in rows if r.kind is ActivityKind.SYSTEM and r.event_ref}
    if not refs:
        return {}
    events = await session.execute(
        select(
            cast(OutboxEvent.event_id, String),
            func.jsonb_extract_path_text(OutboxEvent.payload, "fromState"),
            func.jsonb_extract_path_text(OutboxEvent.payload, "toState"),
        ).where(cast(OutboxEvent.event_id, String).in_(list(refs)))
    )
    texts: dict[UUID, str] = {}
    for event_id, from_state, to_state in events:
        entry_id = refs.get(event_id)
        if entry_id is None:
            continue
        if from_state and to_state:
            texts[entry_id] = (
                f"The state changed from {escape(humanize_state(from_state))} "
                f"to {escape(humanize_state(to_state))}"
            )
        else:
            texts[entry_id] = "The state changed"
    for entry_id in refs.values():
        texts.setdefault(entry_id, "The state changed")
    return texts


def _cursor(created_at: datetime, entry_id: UUID) -> str:
    raw = json.dumps([created_at.isoformat(), str(entry_id)])
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def _next_cursor(created_at: datetime, entry_id: UUID, *, withheld: bool) -> str:
    """Today's cursor, or one that names the entry only where the times are withheld."""
    if withheld:
        return times.encode_entry_cursor(entry_id)
    return _cursor(created_at, entry_id)


def encode_cursor(row: ActivityRow) -> str:
    return _cursor(row.created_at, row.id)


def decode_cursor(cursor: str) -> tuple[datetime, UUID]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        return _CURSOR.validate_json(raw)
    except (binascii.Error, ValueError, ValidationError):
        raise times.invalid_cursor() from None


Positioned = tuple[datetime, UUID, ActivityEntry]
"""A derived entry with its place in the feed, read before any time is withheld."""


def _positioned(entries: Sequence[ActivityEntry]) -> list[Positioned]:
    return [(e.created_at, UUID(e.id), e) for e in entries if e.created_at is not None]


async def _resume(
    session: AsyncSession,
    cursor: str,
    conditions: Sequence[ColumnElement[bool]],
    derived: Sequence[Positioned],
    *,
    withheld: bool,
) -> tuple[datetime, UUID]:
    """Where the page after ``cursor`` starts (AN-105). An entry cursor is found under the
    page's own ``conditions`` (the reader's visibility, ceiling and filter) or among the
    reader's derived notes; an entry the reader does not see answers like a malformed
    cursor. A time cursor is today's, for a reader who reads the times; one who does not
    gets the same refusal, so a crafted time never sorts the entries around it."""
    entry_id = times.decode_entry_cursor(cursor)
    if entry_id is None:
        if withheld:
            raise times.invalid_cursor()
        return decode_cursor(cursor)
    found = await session.scalar(
        select(ActivityRow.created_at).where(*conditions, ActivityRow.id == entry_id)
    )
    if found is None:
        found = next((at for at, uid, _ in derived if uid == entry_id), None)
    if found is None:
        raise times.invalid_cursor()
    return found, entry_id


async def record_cid_read(
    session: AsyncSession, ticket: Ticket, principal: Principal, rows: Sequence[ActivityRow]
) -> None:
    """Reading CID entries is audited (NFR-06). Ids only; already done for the activity
    writer, so it never becomes a note.

    ``session.add``, not a Core insert: the outbox hook stamps the reader's active roles
    (``actorRoles``) on ORM objects only (LV-040 review RR-4).
    """
    entry_ids: list[JsonValue] = [str(r.id) for r in rows if r.classification is Classification.CID]
    if not entry_ids:
        return
    session.add(
        OutboxEvent(
            event_type=ACTIVITY_READ,
            aggregate_type="ticket",
            aggregate_id=ticket.id,
            actor_id=principal.user_id,
            payload={"ticketId": ticket.id, "entryIds": entry_ids, "count": len(entry_ids)},
            activity_processed_at=func.now(),
        )
    )
    await session.flush()


async def list_activity(
    session: AsyncSession,
    ticket_id: str,
    query: ActivityQuery,
    principal: Principal,
    policy: ActivityPolicy,
) -> Page[ActivityEntry]:
    """One page of the feed, with the trigger's derived "Linked to an insider risk case"
    note for the case's readers only.

    Commits before answering: CID never leaves without its read event (VS-012 review M2).
    """
    ticket, view = await load_view(session, ticket_id, principal, policy)
    conditions = [
        ActivityRow.ticket_id == ticket.row.id,
        ActivityRow.classification.in_(
            classifications_up_to(policy.entry_ceiling(principal, ticket))
        ),
        *visible_in(view, ticket.row.id),
    ]
    if query.filter is ActivityFilter.COMMENTS:
        conditions.append(ActivityRow.kind == ActivityKind.COMMENT)
    elif query.filter is ActivityFilter.HISTORY:
        conditions.append(ActivityRow.kind == ActivityKind.SYSTEM)

    total = await session.scalar(select(func.count()).select_from(ActivityRow).where(*conditions))

    withheld = times.times_withheld(principal, policy, ticket)
    derived: list[Positioned] = []
    if view is TicketView.FULL and query.filter is not ActivityFilter.COMMENTS:
        derived = _positioned(
            await insider_note.notes(session, principal, ticket.row.id, datetime.now(UTC))
        )
    total = (total or 0) + len(derived)
    page_conditions = list(conditions)
    after: tuple[datetime, UUID] | None = None
    if query.cursor is not None:
        after = await _resume(session, query.cursor, conditions, derived, withheld=withheld)
        after_time, after_id = after
        page_conditions.append(
            or_(
                ActivityRow.created_at > after_time,
                and_(ActivityRow.created_at == after_time, ActivityRow.id > after_id),
            )
        )
    rows = list(
        await session.scalars(
            select(ActivityRow)
            .where(*page_conditions)
            .order_by(ActivityRow.created_at, ActivityRow.id)
            .limit(query.limit + 1)
        )
    )
    if after is not None:
        derived = [d for d in derived if (d[0], d[1]) > after]
    merged: list[tuple[datetime, UUID, ActivityRow | ActivityEntry]] = sorted(
        [(r.created_at, r.id, r) for r in rows] + list(derived),
        key=lambda item: (item[0], item[1]),
    )
    has_more = len(merged) > query.limit
    merged = merged[: query.limit]
    rows = [item for _, _, item in merged if isinstance(item, ActivityRow)]
    stored = iter(await _entries(session, rows, principal, policy, ticket, view))
    items = [item if isinstance(item, ActivityEntry) else next(stored) for _, _, item in merged]
    page = Page[ActivityEntry](
        items=[times.withhold_times(i) for i in items] if withheld else items,
        next_cursor=_next_cursor(merged[-1][0], merged[-1][1], withheld=withheld)
        if has_more and merged
        else None,
        total=total,
    )
    await record_cid_read(session, ticket.row, principal, rows)
    await session.commit()
    return page


def mentioned_users(text_md: str) -> list[str]:
    return [r.key for r in extract_references(text_md) if r.kind is RefKind.MENTION]


@dataclass(frozen=True)
class Mentions:
    notified: list[str]
    """Who got a notification."""
    not_notified: int
    """How many mentioned people got none: they may not read the ticket without the
    mention, the budget was used up, or the comment is a requester reply. A count only,
    so the response never confirms who exists or who may read what."""


async def notify_mentions(
    session: AsyncSession,
    ticket: LoadedTicket,
    actor_id: str,
    user_ids: Sequence[str],
    policy: ActivityPolicy,
    *,
    already_notified: int = 0,
    allowed: bool = True,
) -> Mentions:
    """One notification per mentioned reader. References only, no content (NFR-07).

    Only people who can already read the ticket get one (``mention_recipients``): a
    mention never grants access (security review L1). Everyone else is recorded only in
    the comment text. One comment never causes more than ``MAX_MENTION_NOTIFICATIONS``
    notifications. ``allowed=False`` (a requester reply) notifies nobody, and neither does
    a work item tagged ``testing`` (canaries, LIVE L9: ``vibesoar_policy.testing.notifies``).
    """
    candidates = [u for u in dict.fromkeys(user_ids) if u != actor_id]
    budget = MAX_MENTION_NOTIFICATIONS - already_notified
    if not candidates or budget <= 0 or not allowed:
        return Mentions(notified=[], not_notified=len(candidates))
    tags = await session.scalars(
        select(TicketTag.tag_id).where(TicketTag.ticket_id == ticket.row.id)
    )
    if not notifies(str(t) for t in tags):
        return Mentions(notified=[], not_notified=len(candidates))
    recipients = (await policy.mention_recipients(session, ticket, candidates))[:budget]
    for user_id in recipients:
        session.add(
            Notification(
                user_id=user_id,
                kind=MENTION_NOTIFICATION,
                ticket_id=ticket.row.id,
                actor_id=actor_id,
            )
        )
    return Mentions(notified=recipients, not_notified=len(candidates) - len(recipients))


@dataclass(frozen=True)
class Written:
    """A created or edited comment and what happened to its mentions."""

    entry: ActivityEntry
    mentions_not_notified: int = 0


def requester_text(text_md: str, visibility: ActivityVisibility, view: TicketView) -> str:
    """A comment the requester side reads goes through the staff portal's free-text check
    (``vibesoar_api.portal.text.free_text``): text that looks like client data (IBAN, card
    or AHV number) answers ``422 possible_client_data`` (NFR-07, KN-033 KT-F3), also for an
    edit. A requester's own reply is then stored as the portal stores free text (cleaned,
    links defanged); staff keep their text as written."""
    if visibility is not ActivityVisibility.REQUESTER:
        return text_md
    cleaned = free_text(text_md, "textMd")
    return cleaned if view is TicketView.REQUESTER else text_md


async def create_comment(
    session: AsyncSession,
    ticket_id: str,
    body: CommentCreate,
    principal: Principal,
    policy: ActivityPolicy,
    now: datetime,
    *,
    documents_accepted: bool = False,
) -> Written:
    """One comment with its files: one ``comment.created`` event (the audit record, with
    the files' ids, kinds, sizes, hashes and count) and the comment as the one activity
    entry. A refused file refuses the whole comment.

    The comment row is written first: the files' row level security checks their comment.
    A reply from the requester view never notifies: a requester must not be able to pull
    staff onto their item or learn who reads it.
    """
    loaded, view = await load_view(session, ticket_id, principal, policy, now)
    if not policy.can_comment(principal, loaded):
        raise ApiError(403, ErrorCode.FORBIDDEN, "You may not comment on this ticket")
    ticket = loaded.row
    visibility = comment_visibility(view, body.visibility)
    text_md = requester_text(body.text_md, visibility, view)
    attachments.check_references(text_md, [a.file_name for a in body.attachments])
    prepared = await attachments.prepare(body.attachments, documents_accepted=documents_accepted)
    contains_cid = ticket.classification is Classification.CID
    row = ActivityRow(
        id=uuid4(),
        ticket_id=ticket.id,
        kind=ActivityKind.COMMENT,
        actor_id=principal.user_id,
        text_md=text_md,
        classification=effective_classification(ticket.classification, contains_cid=contains_cid),
        contains_cid=contains_cid,
        visibility=visibility,
        version=1,
        created_at=now,
    )
    session.add(row)
    await session.flush()
    stored = await attachments.store(
        session,
        ticket_id=ticket.id,
        entry_id=row.id,
        actor_id=principal.user_id,
        files=prepared,
        now=now,
    )
    result = await notify_mentions(
        session,
        loaded,
        principal.user_id,
        mentioned_users(text_md),
        policy,
        allowed=view is TicketView.FULL,
    )
    mentions: list[JsonValue] = list(result.notified)
    payload: dict[str, JsonValue] = {
        "ticketId": ticket.id,
        "entryId": str(row.id),
        "version": 1,
        "visibility": visibility.value,
        "textSha256": sha256(text_md),
        "mentions": mentions,
        "mentionsNotNotified": result.not_notified,
    }
    if stored:
        payload.update(attachments.audit_details(stored))
    emit(
        session,
        event_type=COMMENT_CREATED,
        aggregate_type="comment",
        aggregate_id=str(row.id),
        actor_id=principal.user_id,
        payload=payload,
    )
    await session.flush()
    entry = await _written_entry(session, row, stored, principal, policy, loaded)
    return Written(entry=entry, mentions_not_notified=result.not_notified)


async def _written_entry(
    session: AsyncSession,
    row: ActivityRow,
    files: Sequence[AttachmentRow],
    principal: Principal,
    policy: ActivityPolicy,
    ticket: LoadedTicket,
) -> ActivityEntry:
    """The created or edited comment as its author reads it, with its files, and without
    its times where the ticket masks its dates for the author (AN-105), as the feed shows
    it to them."""
    links = attachments.links(row.ticket_id, files)
    html = await render_for(session, row.text_md, principal, policy, links)
    entry = to_contract(row, html, [attachments.to_contract(f) for f in files])
    if times.times_withheld(principal, policy, ticket):
        return times.withhold_times(entry)
    return entry


async def _earlier_texts(session: AsyncSession, entry_id: UUID) -> list[str]:
    return list(
        await session.scalars(
            select(ActivityEntryVersion.text_md).where(ActivityEntryVersion.entry_id == entry_id)
        )
    )


async def update_comment(
    session: AsyncSession,
    ticket_id: str,
    entry_id: str,
    body: CommentUpdate,
    principal: Principal,
    policy: ActivityPolicy,
    now: datetime,
) -> Written:
    """Edit a comment within the edit window.

    Files never change on an edit (ADR 0023 A2); the text may place only its own. The
    previous text goes to the append-only version table, classified like the entry.
    Everyone mentioned in any earlier version was considered already: each is notified once
    only.
    """
    loaded, view = await load_view(session, ticket_id, principal, policy, now)
    ticket = loaded.row
    row = await session.scalar(
        select(ActivityRow)
        .where(
            ActivityRow.id == UUID(entry_id),
            ActivityRow.ticket_id == ticket.id,
            ActivityRow.kind == ActivityKind.COMMENT,
            ActivityRow.classification.in_(
                classifications_up_to(policy.entry_ceiling(principal, loaded))
            ),
            *visible_in(view, ticket.id),
        )
        .with_for_update()
    )
    if row is None:
        raise _not_found()
    if row.actor_id != principal.user_id or not policy.can_comment(principal, loaded):
        raise ApiError(403, ErrorCode.FORBIDDEN, "Only the author may edit a comment")
    if now - row.created_at > EDIT_WINDOW:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "Comments can only be edited within 15 minutes",
            {"editWindowMinutes": int(EDIT_WINDOW.total_seconds() // 60)},
        )
    text_md = requester_text(body.text_md, row.visibility, view)
    files = (await attachments.for_entries(session, [row.id])).get(row.id, [])
    attachments.check_references(text_md, [f.file_name for f in files])
    if text_md == row.text_md:
        return Written(await _written_entry(session, row, files, principal, policy, loaded))

    previous = row.text_md
    earlier = await _earlier_texts(session, row.id)
    kept = ActivityEntryVersion(
        id=uuid4(),
        entry_id=row.id,
        ticket_id=row.ticket_id,
        version=row.version,
        text_md=previous,
        classification=effective_classification(row.classification, contains_cid=row.contains_cid),
        contains_cid=row.contains_cid,
        edited_by=principal.user_id,
        created_at=now,
    )
    session.add(kept)
    row.version += 1
    row.text_md = text_md
    row.edited_at = now

    mentioned_before: dict[str, None] = {}
    for text in [*earlier, previous]:
        mentioned_before.update(dict.fromkeys(mentioned_users(text)))
    new_mentions = [u for u in mentioned_users(text_md) if u not in mentioned_before]
    result = await notify_mentions(
        session,
        loaded,
        principal.user_id,
        new_mentions,
        policy,
        already_notified=len([u for u in mentioned_before if u != principal.user_id]),
        allowed=view is TicketView.FULL,
    )
    mentions: list[JsonValue] = list(result.notified)
    emit(
        session,
        event_type=COMMENT_EDITED,
        aggregate_type="comment",
        aggregate_id=str(row.id),
        actor_id=principal.user_id,
        payload={
            "ticketId": ticket.id,
            "entryId": str(row.id),
            "version": row.version,
            "previousVersion": kept.version,
            "previousVersionId": str(kept.id),
            "previousTextSha256": sha256(previous),
            "textSha256": sha256(text_md),
            "mentions": mentions,
            "mentionsNotNotified": result.not_notified,
        },
    )
    await session.flush()
    entry = await _written_entry(session, row, files, principal, policy, loaded)
    return Written(entry=entry, mentions_not_notified=result.not_notified)


@dataclass(frozen=True)
class Download:
    """A file to serve: its bytes and the headers of ADR 0023 A7."""

    content: bytes
    headers: dict[str, str]


async def read_attachment(
    session: AsyncSession,
    ticket_id: str,
    attachment_id: str,
    principal: Principal,
    policy: ActivityPolicy,
) -> Download:
    """A comment's file, for whoever may read the comment unmasked (ADR 0023 A6, A7).

    The same decision as the feed: the ticket must be readable (else 404), the comment
    within the caller's classification ceiling and view (the requester view sees only
    ``requester`` comments), and not masked (CID without need to know). Every miss answers
    ``404``, so the answer never confirms a hidden file. A document that is not ``clean``
    answers ``409`` with ``details.reason`` ``attachment_not_available`` and its
    ``scanStatus``. A download on a confidential or CID work item (or of a CID comment)
    writes one ``attachment.read`` audit record, committed before the bytes leave. That
    record is written with ``session.add``, like ``record_cid_read``: the outbox hook stamps
    the reader's roles.
    """
    loaded, view = await load_view(session, ticket_id, principal, policy)
    ticket = loaded.row
    found = (
        await session.execute(
            select(AttachmentRow, ActivityRow)
            .join(ActivityRow, ActivityRow.id == AttachmentRow.entry_id)
            .where(
                AttachmentRow.id == UUID(attachment_id),
                AttachmentRow.ticket_id == ticket.id,
                ActivityRow.ticket_id == ticket.id,
                ActivityRow.kind == ActivityKind.COMMENT,
                ActivityRow.classification.in_(
                    classifications_up_to(policy.entry_ceiling(principal, loaded))
                ),
                *visible_in(view, ticket.id),
            )
        )
    ).one_or_none()
    if found is None:
        raise _not_found()
    file, entry = found.tuple()
    if _masked(entry, loaded) and not policy.may_reveal(principal, loaded):
        raise _not_found()
    if file.kind is AttachmentKind.DOCUMENT and file.scan_status is not AttachmentScanStatus.CLEAN:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            attachments.REFUSAL_MESSAGES[AttachmentRefusal.NOT_AVAILABLE],
            {
                "reason": AttachmentRefusal.NOT_AVAILABLE.value,
                "scanStatus": file.scan_status.value,
            },
        )
    content = await session.scalar(select(AttachmentRow.content).where(AttachmentRow.id == file.id))
    if content is None:
        raise _not_found()
    if AUDITED_DOWNLOADS & {ticket.classification, entry.classification}:
        session.add(
            OutboxEvent(
                event_type=ATTACHMENT_READ,
                aggregate_type="ticket",
                aggregate_id=ticket.id,
                actor_id=principal.user_id,
                payload={
                    "ticketId": ticket.id,
                    "entryId": str(entry.id),
                    "attachmentId": str(file.id),
                    "kind": file.kind.value,
                    "sizeBytes": file.size_bytes,
                    "sha256": file.sha256,
                    "scanStatus": file.scan_status.value,
                },
                activity_processed_at=func.now(),
            )
        )
        await session.flush()
    await session.commit()
    return Download(content=content, headers=attachments.download_headers(file))


async def preview(
    session: AsyncSession,
    body: MarkdownPreviewRequest,
    principal: Principal,
    policy: ActivityPolicy,
) -> MarkdownPreviewResponse:
    await apply_row_security(session, principal, keep=True)
    if body.ticket_id is not None:
        await load_ticket(session, body.ticket_id, principal, policy)
    return MarkdownPreviewResponse(html=await render_for(session, body.text_md, principal, policy))
