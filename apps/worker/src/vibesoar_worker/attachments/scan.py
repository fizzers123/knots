"""Scan one document of a comment (ADR 0023 A5, AT-004).

A document is stored as ``scanning``. One scan:

1. Reads the row; only now the deferred ``content`` column is loaded. A missing row (the
   comment or work item was deleted), an image (``not_needed``) or a document that is
   already ``clean`` or ``infected`` is left as it is (``skipped``), so a second run of the
   same job changes nothing.
2. Scans the bytes with the configured :class:`~vibesoar_attachments.AttachmentScanner`.
3. Writes the outcome under a row lock, in one transaction with its outbox event:

   - ``clean``: the document can be downloaded. Event ``comment_attachment.clean``.
   - ``infected``: never served. Event ``comment_attachment.infected`` with ``ticketId``,
     so the activity consumer writes one system note on the work item ("KNOTS noted that a
     file attached to a comment was flagged by the virus scanner (signature …) and is
     blocked") and the audit writer one record.
   - ``failed``: only on the last attempt (or at once for a failure that no retry can
     fix); before that the scan is ``retry`` and the status stays ``scanning``. Event
     ``comment_attachment.scan_failed``. The document is held for a platform admin.

   ``clean`` and ``scan_failed`` carry the work item as ``workItemId``, not ``ticketId``:
   one audit record each and no activity entry (the feed shows the status on the file).

Events, logs and metrics carry ids, the kind, media type, size, SHA-256, the scanner id,
the signature name and reason codes; never a file name or content.

The idempotency key of a scan is ``scan:<attachment id>:<sha256>``: the queueing lock of
its job and ``idempotencyKey`` in its event. The content is insert-only (migration 0026),
so the key names exactly one scan result.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

import structlog
from prometheus_client import Counter
from pydantic import JsonValue
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_attachments import AttachmentScanner, ScanFailure, ScanOutcome, ScanResult
from vibesoar_contracts.activity import AttachmentScanStatus
from vibesoar_db.models import CommentAttachment, OutboxEvent

log = structlog.get_logger("vibesoar.attachments")

AGGREGATE_TYPE = "comment_attachment"
CLEAN_EVENT = "comment_attachment.clean"
INFECTED_EVENT = "comment_attachment.infected"
FAILED_EVENT = "comment_attachment.scan_failed"
NOTE_VERB = "noted that"
"""The note reads "KNOTS noted that a file attached to a comment was flagged …"."""

SCANNABLE = frozenset({AttachmentScanStatus.SCANNING, AttachmentScanStatus.FAILED})
"""``failed`` is scannable again: a platform admin may queue a held document once more."""

SCANNER_MISSING = "scanner_missing"
"""No scanner configured in this process (``VIBESOAR_ATTACHMENT_SCANNER=none``)."""
SCANNER_UNAVAILABLE = "scanner_unavailable"
"""The breaker is open after an outage: the scanner was not called."""
SCANNER_CRASHED = "scanner_crashed"
"""The adapter raised, which it must not do; treated as a failed scan."""

OUTAGE_FAILURES = frozenset({ScanFailure.CONNECTION, ScanFailure.TIMEOUT, ScanFailure.MOCK})
"""Failures that say the scanner is down; they open the breaker."""
PERMANENT_FAILURES = frozenset({ScanFailure.TOO_LARGE})
"""Failures no retry can fix: the document is held at once."""

SCANS = Counter(
    "vibesoar_attachment_scans_total",
    "Document scans per scanner and outcome (clean, infected, retry, failed, skipped).",
    ["scanner", "outcome"],
)


def idempotency_key(attachment_id: UUID, sha256: str) -> str:
    """``scan:<attachment id>:<sha256>``, the queueing lock of the scan job."""
    return f"scan:{attachment_id}:{sha256}"


def infected_note(signature: str) -> str:
    """The object of the system note; the signature is a bounded token (``ScanResult``)."""
    return (
        "a file attached to a comment was flagged by the virus scanner "
        f"(signature {signature}) and is blocked"
    )


class StepOutcome(StrEnum):
    CLEAN = "clean"
    INFECTED = "infected"
    FAILED = "failed"
    """Held: the last attempt failed, or the failure is permanent."""
    RETRY = "retry"
    """The scan failed and the job is tried again; the status stays ``scanning``."""
    SKIPPED = "skipped"
    """Nothing to do: the row is gone, an image, or already decided."""


@dataclass(frozen=True, slots=True)
class ScanStep:
    """What one run did. ``reason`` is a code: the skip reason or the failure."""

    outcome: StepOutcome
    reason: str | None = None


class ScannerBreaker:
    """After an outage-like failure the scanner is not called for ``cooldown_seconds``.

    Jobs in that window fail fast and are retried with their backoff, so an outage costs
    the worker at most one scanner timeout per window, not one per document, and the
    worker keeps its slots for every other task (NFR-12). A clean or infected result
    closes the breaker.
    """

    def __init__(
        self, cooldown_seconds: float = 30.0, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._cooldown = cooldown_seconds
        self._clock = clock
        self._open_until: float | None = None

    def is_open(self) -> bool:
        return self._open_until is not None and self._clock() < self._open_until

    def record(self, result: ScanResult) -> None:
        if result.outcome is not ScanOutcome.FAILED:
            self._open_until = None
        elif result.failure in OUTAGE_FAILURES:
            self._open_until = self._clock() + self._cooldown


@dataclass(frozen=True, slots=True)
class _Verdict:
    outcome: ScanOutcome
    signature: str | None = None
    reason: str | None = None
    permanent: bool = False


@dataclass(frozen=True, slots=True)
class _Row:
    id: UUID
    ticket_id: str
    entry_id: UUID
    media_type: str
    size_bytes: int
    sha256: str
    status: AttachmentScanStatus


async def _verdict(
    scanner: AttachmentScanner | None, breaker: ScannerBreaker, data: bytes
) -> _Verdict:
    """The adapter must not raise: a crash is a failed scan, and the breaker counts it as an
    outage."""
    if scanner is None:
        return _Verdict(ScanOutcome.FAILED, reason=SCANNER_MISSING)
    if breaker.is_open():
        return _Verdict(ScanOutcome.FAILED, reason=SCANNER_UNAVAILABLE)
    try:
        result = await scanner.scan(data)
    except Exception as error:
        log.warning("attachment.scanner_crashed", error=type(error).__name__)
        breaker.record(ScanResult.failed(ScanFailure.CONNECTION))
        return _Verdict(ScanOutcome.FAILED, reason=SCANNER_CRASHED)
    breaker.record(result)
    if result.outcome is ScanOutcome.FAILED:
        failure = result.failure or ScanFailure.SCANNER_ERROR
        return _Verdict(
            ScanOutcome.FAILED, reason=failure.value, permanent=failure in PERMANENT_FAILURES
        )
    if result.outcome is ScanOutcome.INFECTED:
        return _Verdict(ScanOutcome.INFECTED, signature=result.signature or "unknown-signature")
    return _Verdict(ScanOutcome.CLEAN)


async def _load(session: AsyncSession, attachment_id: UUID) -> _Row | None:
    found = (
        await session.execute(
            select(
                CommentAttachment.ticket_id,
                CommentAttachment.entry_id,
                CommentAttachment.media_type,
                CommentAttachment.size_bytes,
                CommentAttachment.sha256,
                CommentAttachment.scan_status,
            ).where(CommentAttachment.id == attachment_id)
        )
    ).one_or_none()
    if found is None:
        return None
    return _Row(
        id=attachment_id,
        ticket_id=found.ticket_id,
        entry_id=found.entry_id,
        media_type=str(found.media_type),
        size_bytes=found.size_bytes,
        sha256=found.sha256,
        status=AttachmentScanStatus(found.scan_status),
    )


def _event(row: _Row, verdict: _Verdict, scanner_id: str) -> OutboxEvent:
    status = _STATUS[verdict.outcome]
    payload: dict[str, JsonValue] = {
        "attachmentId": str(row.id),
        "entryId": str(row.entry_id),
        "kind": "document",
        "mediaType": row.media_type,
        "sizeBytes": row.size_bytes,
        "sha256": row.sha256,
        "scanStatus": status.value,
        "scanner": scanner_id,
        "idempotencyKey": idempotency_key(row.id, row.sha256),
    }
    if verdict.outcome is ScanOutcome.INFECTED:
        signature = verdict.signature or "unknown-signature"
        payload |= {
            "ticketId": row.ticket_id,
            "signature": signature,
            "verb": NOTE_VERB,
            "object": infected_note(signature),
        }
        event_type = INFECTED_EVENT
    else:
        payload["workItemId"] = row.ticket_id
        if verdict.outcome is ScanOutcome.FAILED:
            payload["failure"] = verdict.reason
            event_type = FAILED_EVENT
        else:
            event_type = CLEAN_EVENT
    return OutboxEvent(
        event_type=event_type,
        aggregate_type=AGGREGATE_TYPE,
        aggregate_id=str(row.id),
        actor_id=None,
        payload=payload,
    )


_STATUS = {
    ScanOutcome.CLEAN: AttachmentScanStatus.CLEAN,
    ScanOutcome.INFECTED: AttachmentScanStatus.INFECTED,
    ScanOutcome.FAILED: AttachmentScanStatus.FAILED,
}
_STEP = {
    ScanOutcome.CLEAN: StepOutcome.CLEAN,
    ScanOutcome.INFECTED: StepOutcome.INFECTED,
    ScanOutcome.FAILED: StepOutcome.FAILED,
}


def _finish(scanner_id: str, attachment_id: UUID, step: ScanStep, *, final: bool) -> ScanStep:
    SCANS.labels(scanner=scanner_id, outcome=step.outcome.value).inc()
    log.info(
        "attachment.scan_step",
        attachment_id=str(attachment_id),
        scanner=scanner_id,
        outcome=step.outcome.value,
        reason=step.reason,
        final_attempt=final,
    )
    return step


async def scan_once(
    sessions: async_sessionmaker[AsyncSession],
    scanner: AttachmentScanner | None,
    attachment_id: UUID,
    *,
    final_attempt: bool,
    breaker: ScannerBreaker,
) -> ScanStep:
    """Scan one attachment and record the outcome. ``sessions`` must be system scoped
    (``vibesoar_db.rls.system_sessions``): only system scope may move the scan status.

    A failure on an attachment that failed already writes no second record for the same
    state."""
    scanner_id = scanner.scanner_id if scanner is not None else "none"

    def done(step: ScanStep) -> ScanStep:
        return _finish(scanner_id, attachment_id, step, final=final_attempt)

    async with sessions() as session, session.begin():
        row = await _load(session, attachment_id)
        if row is None:
            return done(ScanStep(StepOutcome.SKIPPED, "missing"))
        if row.status not in SCANNABLE:
            return done(ScanStep(StepOutcome.SKIPPED, row.status.value))
        content = await session.scalar(
            select(CommentAttachment.content).where(CommentAttachment.id == attachment_id)
        )
    if content is None:
        return done(ScanStep(StepOutcome.SKIPPED, "missing"))

    verdict = await _verdict(scanner, breaker, content)
    del content
    if verdict.outcome is ScanOutcome.FAILED and not (final_attempt or verdict.permanent):
        return done(ScanStep(StepOutcome.RETRY, verdict.reason))

    async with sessions() as session, session.begin():
        current = await session.scalar(
            select(CommentAttachment.scan_status)
            .where(CommentAttachment.id == attachment_id)
            .with_for_update()
        )
        if current is None:
            return done(ScanStep(StepOutcome.SKIPPED, "missing"))
        status = AttachmentScanStatus(current)
        decided_meanwhile_by_another_run = status not in SCANNABLE
        if decided_meanwhile_by_another_run:
            return done(ScanStep(StepOutcome.SKIPPED, status.value))
        step = ScanStep(_STEP[verdict.outcome], verdict.reason)
        failed_already = status is AttachmentScanStatus.FAILED
        if verdict.outcome is ScanOutcome.FAILED and failed_already:
            return done(step)
        await session.execute(
            update(CommentAttachment)
            .where(CommentAttachment.id == attachment_id)
            .values(scan_status=_STATUS[verdict.outcome], scanner_signature=verdict.signature)
        )
        session.add(_event(row, verdict, scanner_id))
    return done(step)
