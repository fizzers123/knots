"""A case file's bytes, for the holder of a running reveal (AN-061, ADR 0029 IR3 and IR5).

``service.download_file`` decides who (a reader at the ``identity`` level, of the owning
team, with a running reveal the database confirms); this module holds the parts that do
not decide: the same-site check, the headers, the hash check, the two events and the
reveal's history of use.

- **Same site only.** A request whose ``Sec-Fetch-Site`` is neither ``same-origin`` nor
  ``none`` (a link or form of another site) is refused with ``403 cross_site_refused``
  before anything is read; a request without the header (an old client, the API tests)
  passes.
- **Headers.** Always ``attachment`` (never inline, an image included), the stored type
  only when it is in ``INSIDER_FILE_MEDIA_TYPES``, else ``application/octet-stream``;
  ``nosniff``, ``no-store``, a sandbox CSP and ``same-origin`` resource policy. The name in
  ``Content-Disposition`` is the pseudonymised one, so the browser's download list never
  names the subject.
- **The hash** is checked in memory before the first byte leaves. The largest stored file
  is ``MAX_STORED_ATTACHMENT_BYTES`` (20 MiB, an upload is at most 10 MiB), so nothing is
  streamed. The database already refuses a row whose hash does not match its bytes
  (``sha256_is_content``); this check catches what bypasses it (the owner role, the disk).
- **Events.** A download is one ``insider.file_read`` audit record (the sensitive read)
  and one system note naming the file; a mismatch is one ``insider.file_hash_mismatch``
  (outcome ``failure``) and one system note. Both are committed before the answer leaves.
  The audit payload holds ids, the content's SHA-256 and the name's SHA-256, never the
  name; the note holds the pseudonymised name and is linked to its event (``event_ref``).
- **Use of a reveal.** ``reads`` lists the downloads of a case by reveal, from the
  append-only outbox (``RevealRequest.fileReads``).
"""

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final
from urllib.parse import quote
from uuid import UUID, uuid4

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.notes import escape, short_name
from vibesoar_api.insider_cases import events
from vibesoar_api.insider_cases.records import Case
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_audit.chain import Outcome
from vibesoar_audit.writer import AUDIT_META_KEY
from vibesoar_contracts.enums import ActivityKind, Classification, ErrorCode
from vibesoar_contracts.insider import INSIDER_FILE_FALLBACK_TYPE, INSIDER_FILE_MEDIA_TYPES
from vibesoar_db.models import ActivityEntry, CommentAttachment, OutboxEvent, User
from vibesoar_db.rls import system_writes

SAME_SITE: Final = frozenset({"same-origin", "none"})
"""``Sec-Fetch-Site`` values a download is served for (absent passes too)."""
CROSS_SITE_REFUSED: Final = "cross_site_refused"
HASH_MISMATCH: Final = "file_hash_mismatch"
CACHE_CONTROL: Final = "no-store"
FILE_CSP: Final = "sandbox; default-src 'none'"
DEFAULT_LABEL: Final = "file"


def same_site(request: Request) -> None:
    """``403 cross_site_refused`` for a request another site started."""
    site = request.headers.get("sec-fetch-site")
    if site is not None and site.strip().lower() not in SAME_SITE:
        raise ApiError(
            403,
            ErrorCode.FORBIDDEN,
            "A case file is downloaded from KNOTS itself only",
            {"reason": CROSS_SITE_REFUSED},
        )


def content_type(media_type: str) -> str:
    """The stored type when it is allowlisted, else ``application/octet-stream``."""
    if media_type not in INSIDER_FILE_MEDIA_TYPES:
        return INSIDER_FILE_FALLBACK_TYPE
    if media_type.startswith("text/"):
        return f"{media_type}; charset=utf-8"
    return media_type


def content_disposition(label: str) -> str:
    """Always ``attachment``, with an ASCII fallback and the RFC 5987 UTF-8 name."""
    fallback = "".join(c if 0x20 <= ord(c) < 0x7F and c not in '"\\%;' else "_" for c in label)
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(label, safe='')}"


def headers(media_type: str, label: str) -> dict[str, str]:
    return {
        "Content-Type": content_type(media_type),
        "Content-Disposition": content_disposition(label),
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": FILE_CSP,
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": CACHE_CONTROL,
    }


def matches(content: bytes, stored_sha256: str) -> bool:
    return hashlib.sha256(content).hexdigest() == stored_sha256


def mismatch() -> ApiError:
    return ApiError(
        409,
        ErrorCode.CONFLICT,
        "This file cannot be downloaded: its bytes do not match their stored hash",
        {"reason": HASH_MISMATCH},
    )


def _meta(request: Request, outcome: Outcome) -> dict[str, JsonValue]:
    meta = events.audit_meta(request)
    meta["outcome"] = outcome.value
    return meta


async def _short(session: AsyncSession, user_id: str) -> str:
    async with system_writes(session):
        name = await session.scalar(select(User.display_name).where(User.id == user_id))
    return short_name(name) if name else user_id


async def _record(
    session: AsyncSession,
    principal: Principal,
    case: Case,
    *,
    event_type: str,
    payload: dict[str, JsonValue],
    note: str,
    now: datetime,
) -> None:
    """One audit record (the outbox row, its activity already written) and one system
    note linked to it, then commit: the record is kept whatever the answer is."""
    event_id = uuid4()
    classification = case.ticket.classification
    async with system_writes(session):
        session.add(
            OutboxEvent(
                event_id=event_id,
                event_type=event_type,
                aggregate_type=events.AGGREGATE,
                aggregate_id=case.ticket.id,
                actor_id=principal.user_id,
                payload={"ticketId": case.ticket.id, **payload},
                occurred_at=now,
                activity_processed_at=now,
            )
        )
        session.add(
            ActivityEntry(
                ticket_id=case.ticket.id,
                kind=ActivityKind.SYSTEM,
                actor_id=principal.user_id,
                text_md=note,
                event_ref=str(event_id),
                classification=classification,
                contains_cid=classification is Classification.CID,
                created_at=now,
            )
        )
    await session.commit()


def _payload(
    case: Case, row: CommentAttachment, label: str, reveal_id: str, now: datetime
) -> dict[str, JsonValue]:
    return {
        "attachmentId": str(row.id),
        "entryId": str(row.entry_id),
        "revealId": reveal_id,
        "pseudonymId": case.pseudonym.id,
        "sha256": row.sha256,
        "sizeBytes": row.size_bytes,
        "mediaType": row.media_type.value,
        "fileNameSha256": events.sha256(label),
        "readAt": now.isoformat(),
    }


async def record_download(
    session: AsyncSession,
    principal: Principal,
    case: Case,
    row: CommentAttachment,
    *,
    label: str,
    reveal_id: str,
    request: Request,
    now: datetime,
) -> None:
    payload = _payload(case, row, label, reveal_id, now)
    payload[AUDIT_META_KEY] = _meta(request, Outcome.SUCCESS)
    who = await _short(session, principal.user_id)
    await _record(
        session,
        principal,
        case,
        event_type=events.FILE_READ,
        payload=payload,
        note=f"{escape(who)} downloaded the case file {escape(label)} under a reveal",
        now=now,
    )


async def record_mismatch(
    session: AsyncSession,
    principal: Principal,
    case: Case,
    row: CommentAttachment,
    *,
    label: str,
    reveal_id: str,
    computed_sha256: str,
    request: Request,
    now: datetime,
) -> None:
    payload = _payload(case, row, label, reveal_id, now)
    payload["computedSha256"] = computed_sha256
    payload[AUDIT_META_KEY] = _meta(request, Outcome.FAILURE)
    who = await _short(session, principal.user_id)
    await _record(
        session,
        principal,
        case,
        event_type=events.FILE_HASH_MISMATCH,
        payload=payload,
        note=(
            f"{escape(who)} was refused the case file {escape(label)}: its bytes do not "
            "match their stored hash"
        ),
        now=now,
    )


@dataclass(frozen=True)
class FileRead:
    """One download, as the outbox holds it; the name is the stored one (``views`` labels
    it)."""

    reveal_id: str
    attachment_id: str
    file_name: str
    sha256: str
    read_by: str
    read_at: datetime


def _text(payload: dict[str, object], key: str) -> str | None:
    value = payload.get(key)
    return value if isinstance(value, str) else None


async def reads(session: AsyncSession, case_id: str) -> dict[str, list[FileRead]]:
    """Every ``insider.file_read`` of the case, oldest first, by reveal id."""
    found: dict[str, list[FileRead]] = {}
    async with system_writes(session):
        rows: Sequence[OutboxEvent] = (
            await session.scalars(
                select(OutboxEvent)
                .where(
                    OutboxEvent.aggregate_type == events.AGGREGATE,
                    OutboxEvent.aggregate_id == case_id,
                    OutboxEvent.event_type == events.FILE_READ,
                )
                .order_by(OutboxEvent.id)
            )
        ).all()
        ids: set[UUID] = set()
        for row in rows:
            attachment = _text(row.payload, "attachmentId")
            if attachment is not None:
                ids.add(UUID(attachment))
        names: dict[str, str] = {}
        if ids:
            named = await session.execute(
                select(CommentAttachment.id, CommentAttachment.file_name).where(
                    CommentAttachment.id.in_(ids), CommentAttachment.ticket_id == case_id
                )
            )
            names = {str(i): n for i, n in named.tuples()}
    for row in rows:
        reveal = _text(row.payload, "revealId")
        attachment = _text(row.payload, "attachmentId")
        digest = _text(row.payload, "sha256")
        moment = _text(row.payload, "readAt")
        if (
            reveal is None
            or attachment is None
            or digest is None
            or moment is None
            or row.actor_id is None
        ):
            continue
        found.setdefault(reveal, []).append(
            FileRead(
                reveal_id=reveal,
                attachment_id=attachment,
                file_name=names.get(attachment, DEFAULT_LABEL),
                sha256=digest,
                read_by=row.actor_id,
                read_at=datetime.fromisoformat(moment),
            )
        )
    return found
