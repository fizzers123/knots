"""Files of a comment (ADR 0023): accept, store, queue the scan, and serve.

- **Accept** (:func:`prepare`): every upload is sniffed by its bytes
  (``vibesoar_attachments.sniff``); an image is re-encoded in a thread (A4); a document is
  accepted only when a scanner is configured (A5, ``attachment_scanner_missing``).
- **Store** (:func:`store`): rows of ``comment_attachments`` in the comment's transaction,
  images ``not_needed``, documents ``scanning``, then one Procrastinate job per document for
  the worker's ``scan_attachment`` task (AT-004), in the same transaction.
- **Serve** (:func:`download_headers`): the headers of A7.

Refusals answer ``422 validation_failed`` with ``details`` ``{"field": "attachments",
"index": <n>, "reason": "<AttachmentRefusal>"}``. Nothing here logs, returns in an error or
writes to an event a file name or a byte of content: ids, kinds, sizes, hashes and scan
status only.
"""

import asyncio
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import quote
from uuid import UUID, uuid4

import structlog
from fastapi import FastAPI, Request
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.queue import PERSON_WAITS_PRIORITY
from vibesoar_attachments import AttachmentKind as SniffedKind
from vibesoar_attachments import (
    AttachmentRefusedError,
    build_scanner,
    load_settings,
    reencode_image,
    sniff,
)
from vibesoar_contracts.activity import (
    MAX_STORED_ATTACHMENT_BYTES,
    AttachmentKind,
    AttachmentMediaType,
    AttachmentRefusal,
    AttachmentScanStatus,
    AttachmentUpload,
    CommentAttachment,
)
from vibesoar_contracts.enums import ErrorCode
from vibesoar_db.models import CommentAttachment as AttachmentRow
from vibesoar_db.queueing import defer_unless_queued
from vibesoar_markdown import AttachmentLinks, attachment_href, attachment_references

log = structlog.get_logger("vibesoar.activity")

SCAN_TASK = "vibesoar.attachments.scan_attachment"
"""The worker task of AT-004: ``scan_attachment(attachment_id: str)``."""
SCAN_QUEUE = "attachments"


def scan_lock(attachment_id: UUID, sha256: str) -> str:
    """Queueing lock and idempotency key of a scan job: ``scan:<attachment id>:<sha256>``."""
    return f"scan:{attachment_id}:{sha256}"


REFUSAL_MESSAGES: dict[AttachmentRefusal, str] = {
    AttachmentRefusal.TYPE_REFUSED: (
        "Comments keep screenshots and documents. Send a suspicious file to the sandbox "
        "from the work item instead."
    ),
    AttachmentRefusal.TOO_LARGE: (
        "A file is too large: at most 10 MiB, 40 megapixels for an image, 5 files and "
        "20 MiB per comment."
    ),
    AttachmentRefusal.SCANNER_MISSING: (
        "Documents cannot be attached because no virus scanner is configured. "
        "Screenshots and images are accepted."
    ),
    AttachmentRefusal.REFERENCE_UNKNOWN: (
        "The text places a file with attachment:<name> that is not attached to the comment."
    ),
    AttachmentRefusal.NOT_AVAILABLE: (
        "This document cannot be downloaded: it has not been scanned clean."
    ),
}


def refused(reason: AttachmentRefusal, index: int) -> ApiError:
    return ApiError(
        422,
        ErrorCode.VALIDATION_FAILED,
        REFUSAL_MESSAGES[reason],
        {"field": "attachments", "index": index, "reason": reason.value},
    )


def check_references(text_md: str, file_names: Sequence[str]) -> None:
    """Every ``attachment:<name>`` of the text names one of the comment's files (A8),
    else ``422`` with ``details`` ``{"field": "textMd", "reason":
    "attachment_reference_unknown"}``. The name is never echoed."""
    known = {attachment_href(name) for name in file_names}
    if any(ref not in known for ref in attachment_references(text_md)):
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            REFUSAL_MESSAGES[AttachmentRefusal.REFERENCE_UNKNOWN],
            {"field": "textMd", "reason": AttachmentRefusal.REFERENCE_UNKNOWN.value},
        )


STATE_KEY = "attachment_documents_accepted"


def install(app: FastAPI) -> None:
    """Read the scanner settings when the app is built: a value outside its bounds stops
    the start (``AttachmentSettingsError`` names the variables, never their values)."""
    setattr(app.state, STATE_KEY, build_scanner(load_settings()) is not None)


def get_documents_accepted(request: Request) -> bool:
    """FastAPI dependency: whether documents are accepted, that is a scanner is configured
    (``VIBESOAR_ATTACHMENT_SCANNER`` is ``mock`` or ``clamd``). Deny by default."""
    accepted = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(accepted, bool):
        accepted = build_scanner(load_settings()) is not None
        setattr(request.app.state, STATE_KEY, accepted)
    return accepted


@dataclass(frozen=True)
class Prepared:
    """One accepted file, as it will be stored."""

    file_name: str
    kind: AttachmentKind
    media_type: AttachmentMediaType
    data: bytes
    sha256: str
    width: int | None
    height: int | None

    @property
    def scan_status(self) -> AttachmentScanStatus:
        if self.kind is AttachmentKind.IMAGE:
            return AttachmentScanStatus.NOT_NEEDED
        return AttachmentScanStatus.SCANNING


def _refusal(error: AttachmentRefusedError) -> AttachmentRefusal:
    return AttachmentRefusal(error.code.value)


def _prepare_one(upload: AttachmentUpload, index: int, documents_accepted: bool) -> Prepared:
    data = upload.content()
    try:
        sniffed = sniff(data, upload.file_name, upload.media_type or None)
        if sniffed.kind is not SniffedKind.IMAGE:
            if not documents_accepted:
                raise refused(AttachmentRefusal.SCANNER_MISSING, index)
            try:
                media_type = AttachmentMediaType(sniffed.media_type)
            except ValueError:
                raise refused(AttachmentRefusal.TYPE_REFUSED, index) from None
            return Prepared(
                file_name=upload.file_name,
                kind=AttachmentKind.DOCUMENT,
                media_type=media_type,
                data=data,
                sha256=hashlib.sha256(data).hexdigest(),
                width=None,
                height=None,
            )
        image = reencode_image(data)
    except AttachmentRefusedError as error:
        raise refused(_refusal(error), index) from None
    if len(image.data) > MAX_STORED_ATTACHMENT_BYTES:
        raise refused(AttachmentRefusal.TOO_LARGE, index)
    return Prepared(
        file_name=upload.file_name,
        kind=AttachmentKind.IMAGE,
        media_type=AttachmentMediaType(image.media_type),
        data=image.data,
        sha256=image.sha256,
        width=image.width,
        height=image.height,
    )


def _prepare_all(uploads: Sequence[AttachmentUpload], documents_accepted: bool) -> list[Prepared]:
    return [_prepare_one(u, i, documents_accepted) for i, u in enumerate(uploads)]


async def prepare(
    uploads: Sequence[AttachmentUpload], *, documents_accepted: bool
) -> list[Prepared]:
    """Sniff, check and re-encode every upload, off the event loop (decoding base64 and
    re-encoding an image take a fraction of a second each). The first refused file stops
    the comment: nothing is stored."""
    if not uploads:
        return []
    return await asyncio.to_thread(_prepare_all, uploads, documents_accepted)


async def store(
    session: AsyncSession,
    *,
    ticket_id: str,
    entry_id: UUID,
    actor_id: str,
    files: Sequence[Prepared],
    now: datetime,
) -> list[AttachmentRow]:
    """Insert the files of a flushed comment and queue a scan for each document.

    ``created_at`` is the comment's time plus one microsecond per position, so the feed
    lists the files in upload order. The scan jobs are inserted in this transaction: a job
    exists exactly when its document does.
    """
    rows = [
        AttachmentRow(
            id=uuid4(),
            ticket_id=ticket_id,
            entry_id=entry_id,
            file_name=f.file_name,
            media_type=f.media_type,
            kind=f.kind,
            size_bytes=len(f.data),
            sha256=f.sha256,
            width=f.width,
            height=f.height,
            scan_status=f.scan_status,
            scanner_signature=None,
            content=f.data,
            created_by=actor_id,
            created_at=now + timedelta(microseconds=index),
        )
        for index, f in enumerate(files)
    ]
    session.add_all(rows)
    await session.flush()
    for row in rows:
        if row.scan_status is AttachmentScanStatus.SCANNING:
            await defer_scan(session, row.id, row.sha256)
    for row in rows:
        log.info(
            "activity.attachment_stored",
            ticket_id=ticket_id,
            entry_id=str(entry_id),
            attachment_id=str(row.id),
            kind=row.kind.value,
            size=row.size_bytes,
            sha256=row.sha256,
            scan_status=row.scan_status.value,
        )
    return rows


async def defer_scan(session: AsyncSession, attachment_id: UUID, sha256: str) -> None:
    """Queue ``scan_attachment`` like ``kernel.queue`` queues action runs. A job that
    already waits for the same file is fine."""
    await defer_unless_queued(
        session,
        queue=SCAN_QUEUE,
        task_name=SCAN_TASK,
        priority=PERSON_WAITS_PRIORITY,
        queueing_lock=scan_lock(attachment_id, sha256),
        args={"attachment_id": str(attachment_id)},
    )


def audit_details(rows: Sequence[AttachmentRow]) -> dict[str, JsonValue]:
    """What ``comment.created`` (the audit record) says about the files: no name."""
    files: list[JsonValue] = [
        {
            "id": str(r.id),
            "kind": r.kind.value,
            "sizeBytes": r.size_bytes,
            "sha256": r.sha256,
            "scanStatus": r.scan_status.value,
        }
        for r in rows
    ]
    return {"attachments": files, "attachmentCount": len(rows)}


async def for_entries(
    session: AsyncSession, entry_ids: Sequence[UUID]
) -> dict[UUID, list[AttachmentRow]]:
    """The files of these comments in upload order, without their content (deferred)."""
    if not entry_ids:
        return {}
    rows = await session.scalars(
        select(AttachmentRow)
        .where(AttachmentRow.entry_id.in_(list(entry_ids)))
        .order_by(AttachmentRow.created_at, AttachmentRow.id)
    )
    found: dict[UUID, list[AttachmentRow]] = {}
    for row in rows:
        found.setdefault(row.entry_id, []).append(row)
    return found


def to_contract(row: AttachmentRow, *, created_by: str | None = None) -> CommentAttachment:
    """``created_by`` replaces the uploader where the reader may not learn who it was
    (the requester view keeps staff anonymous)."""
    return CommentAttachment(
        id=str(row.id),
        ticket_id=row.ticket_id,
        entry_id=str(row.entry_id),
        file_name=row.file_name,
        media_type=row.media_type,
        kind=row.kind,
        size_bytes=row.size_bytes,
        sha256=row.sha256,
        width=row.width,
        height=row.height,
        scan_status=row.scan_status,
        scanner_signature=row.scanner_signature,
        created_by=created_by or row.created_by,
        created_at=row.created_at,
    )


def links(ticket_id: str, rows: Sequence[AttachmentRow]) -> AttachmentLinks | None:
    """What the comment's ``attachment:<name>`` images resolve to, or ``None``."""
    if not rows:
        return None
    return AttachmentLinks(ticket_id, {r.file_name: str(r.id) for r in rows})


ATTACHMENT_CSP = "sandbox; default-src 'none'"
CACHE_CONTROL = "private, no-store"


def content_type(media_type: AttachmentMediaType) -> str:
    """The stored, sniffed type; text is UTF-8 (the sniffer accepts nothing else)."""
    if media_type.value.startswith("text/"):
        return f"{media_type.value}; charset=utf-8"
    return media_type.value


def content_disposition(kind: AttachmentKind, file_name: str) -> str:
    """``inline`` for an image, ``attachment`` for a document (A7), with the name as an
    ASCII fallback and as RFC 5987 UTF-8. Names never hold control characters or path
    separators (contract and database), so nothing can break out of the header."""
    disposition = "inline" if kind is AttachmentKind.IMAGE else "attachment"
    fallback = "".join(c if 0x20 <= ord(c) < 0x7F and c not in '"\\%;' else "_" for c in file_name)
    return f"{disposition}; filename=\"{fallback}\"; filename*=UTF-8''{quote(file_name, safe='')}"


def download_headers(row: AttachmentRow) -> dict[str, str]:
    """The headers of ADR 0023 A7, exactly."""
    return {
        "Content-Type": content_type(row.media_type),
        "Content-Disposition": content_disposition(row.kind, row.file_name),
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": ATTACHMENT_CSP,
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": CACHE_CONTROL,
    }
