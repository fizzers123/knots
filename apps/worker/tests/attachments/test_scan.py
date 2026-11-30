"""One scan: clean, EICAR flagged with its system note, retries, the held ``failed``,
idempotency, the breaker, and no file name or content anywhere."""

import json
from uuid import UUID

import pytest
import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_attachments import MockScanner, ScanFailure, ScanResult
from vibesoar_audit.writer import append_all
from vibesoar_contracts.activity import AttachmentKind, AttachmentMediaType, AttachmentScanStatus
from vibesoar_contracts.enums import ActivityKind, Classification
from vibesoar_db.models import ActivityEntry, AuditRecord, CommentAttachment, OutboxEvent
from vibesoar_worker.attachments import (
    CLEAN_EVENT,
    FAILED_EVENT,
    INFECTED_EVENT,
    ScannerBreaker,
    ScanStep,
    StepOutcome,
    idempotency_key,
    scan_once,
)

from .conftest import CID, FILE_NAME, INTERNAL, PDF, AddFile, Sessions, eicar

NOTE = (
    "KNOTS noted that a file attached to a comment was flagged by the virus scanner "
    "(signature Eicar-Test-Signature) and is blocked"
)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class FixedScanner:
    """Always answers the same result."""

    scanner_id = "fixed"

    def __init__(self, result: ScanResult) -> None:
        self.result = result
        self.scans = 0

    async def scan(self, data: bytes) -> ScanResult:
        self.scans += 1
        return self.result


class CrashingScanner:
    """An adapter that breaks its contract and raises."""

    scanner_id = "crashing"

    async def scan(self, data: bytes) -> ScanResult:
        raise RuntimeError("socket closed")


def no_breaker() -> ScannerBreaker:
    return ScannerBreaker(cooldown_seconds=0)


async def run(
    sessions: Sessions,
    scanner: MockScanner | FixedScanner | CrashingScanner | None,
    attachment_id: UUID,
    *,
    final: bool = False,
    breaker: ScannerBreaker | None = None,
) -> ScanStep:
    return await scan_once(
        sessions.worker,
        scanner,
        attachment_id,
        final_attempt=final,
        breaker=breaker or no_breaker(),
    )


async def state(sessions: Sessions, attachment_id: UUID) -> tuple[str, str | None]:
    async with sessions.owner() as session:
        row = (
            await session.execute(
                select(CommentAttachment.scan_status, CommentAttachment.scanner_signature).where(
                    CommentAttachment.id == attachment_id
                )
            )
        ).one()
    return str(row.scan_status), row.scanner_signature


async def events(sessions: Sessions, attachment_id: UUID) -> list[OutboxEvent]:
    async with sessions.owner() as session:
        rows = await session.scalars(
            select(OutboxEvent)
            .where(OutboxEvent.aggregate_id == str(attachment_id))
            .order_by(OutboxEvent.id)
        )
        return list(rows)


async def drain(sessions: Sessions) -> None:
    """The activity consumer and the audit writer, as their processes run them."""
    async with sessions.owner() as session, session.begin():
        await process_pending(session, limit=1000)
    async with sessions.owner() as session, session.begin():
        await session.run_sync(lambda s: append_all(s))


async def entries_and_records(session: AsyncSession, event: OutboxEvent) -> tuple[int, int]:
    entries = await session.scalar(
        select(func.count())
        .select_from(ActivityEntry)
        .where(ActivityEntry.event_ref == str(event.event_id))
    )
    records = await session.scalar(
        select(func.count())
        .select_from(AuditRecord)
        .where(AuditRecord.details["eventId"].astext == str(event.event_id))
    )
    return int(entries or 0), int(records or 0)


async def test_a_clean_document_becomes_downloadable_with_one_audit_record(
    sessions: Sessions, add_file: AddFile
) -> None:
    file_id = await add_file(PDF)
    scanner = MockScanner()

    step = await run(sessions, scanner, file_id)

    assert step == ScanStep(StepOutcome.CLEAN)
    assert await state(sessions, file_id) == ("clean", None)
    [event] = await events(sessions, file_id)
    assert event.event_type == CLEAN_EVENT
    assert event.actor_id is None
    assert "ticketId" not in event.payload, "no note for a clean file"
    assert event.payload["workItemId"] == INTERNAL
    assert event.payload["idempotencyKey"] == idempotency_key(file_id, str(event.payload["sha256"]))
    assert event.payload["scanner"] == "mock"
    await drain(sessions)
    async with sessions.owner() as session:
        assert await entries_and_records(session, event) == (0, 1)


async def test_eicar_is_blocked_with_one_system_note_and_one_audit_record(
    sessions: Sessions, add_file: AddFile
) -> None:
    file_id = await add_file(b"%PDF-1.7\n" + eicar() + b"\n%%EOF\n")

    step = await run(sessions, MockScanner(), file_id)

    assert step == ScanStep(StepOutcome.INFECTED)
    assert await state(sessions, file_id) == ("infected", "Eicar-Test-Signature")
    [event] = await events(sessions, file_id)
    assert event.event_type == INFECTED_EVENT
    assert event.payload["ticketId"] == INTERNAL
    assert event.payload["signature"] == "Eicar-Test-Signature"
    await drain(sessions)
    async with sessions.owner() as session:
        assert await entries_and_records(session, event) == (1, 1)
        note = await session.scalar(
            select(ActivityEntry).where(ActivityEntry.event_ref == str(event.event_id))
        )
        assert note is not None
        assert (note.ticket_id, note.kind, note.actor_id) == (INTERNAL, ActivityKind.SYSTEM, None)
        assert note.text_md == NOTE
        record = await session.scalar(
            select(AuditRecord).where(AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        assert record is not None
        assert record.action == INFECTED_EVENT
        assert record.resource == f"comment_attachment:{file_id}"
        assert FILE_NAME not in json.dumps(record.details)


async def test_the_note_on_a_cid_work_item_is_classified_cid(
    sessions: Sessions, add_file: AddFile
) -> None:
    file_id = await add_file(eicar(), ticket_id=CID, media_type=AttachmentMediaType.TEXT)
    await run(sessions, MockScanner(), file_id)
    [event] = await events(sessions, file_id)
    await drain(sessions)
    async with sessions.owner() as session:
        note = await session.scalar(
            select(ActivityEntry).where(ActivityEntry.event_ref == str(event.event_id))
        )
    assert note is not None
    assert (note.ticket_id, note.classification) == (CID, Classification.CID)


async def test_no_file_name_or_content_in_events_or_logs(
    sessions: Sessions, add_file: AddFile
) -> None:
    content = b"%PDF-1.7\n" + eicar()
    ids = [await add_file(PDF), await add_file(content)]
    with structlog.testing.capture_logs() as logs:
        for file_id in ids:
            await run(sessions, MockScanner(), file_id)
        await run(sessions, MockScanner(failures=1), await add_file(PDF))
    payloads = [e.payload for file_id in ids for e in await events(sessions, file_id)]
    dumped = json.dumps(logs, default=str) + json.dumps(payloads)
    assert FILE_NAME not in dumped
    assert "EICAR-STANDARD" not in dumped
    assert "fictional demo report" not in dumped
    assert {entry["event"] for entry in logs} >= {"attachment.scanned", "attachment.scan_step"}


@pytest.mark.parametrize("infected", [False, True])
async def test_a_second_run_changes_nothing(
    sessions: Sessions, add_file: AddFile, infected: bool
) -> None:
    file_id = await add_file(eicar() if infected else PDF, media_type=AttachmentMediaType.TEXT)
    scanner = MockScanner()
    first = await run(sessions, scanner, file_id)
    before = (await state(sessions, file_id), len(await events(sessions, file_id)))

    again = await run(sessions, scanner, file_id, final=True)

    assert first.outcome is (StepOutcome.INFECTED if infected else StepOutcome.CLEAN)
    assert again == ScanStep(StepOutcome.SKIPPED, "infected" if infected else "clean")
    assert scanner.scans == 1, "a decided file is not read or scanned again"
    assert (await state(sessions, file_id), len(await events(sessions, file_id))) == before


async def test_images_and_missing_rows_are_skipped(sessions: Sessions, add_file: AddFile) -> None:
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 24
    image = await add_file(
        png,
        kind=AttachmentKind.IMAGE,
        media_type=AttachmentMediaType.PNG,
        status=AttachmentScanStatus.NOT_NEEDED,
        width=1,
        height=1,
    )
    scanner = MockScanner()
    assert await run(sessions, scanner, image) == ScanStep(StepOutcome.SKIPPED, "not_needed")
    missing = UUID("00000000-0000-4000-8000-000000000000")
    assert await run(sessions, scanner, missing) == ScanStep(StepOutcome.SKIPPED, "missing")
    assert scanner.scans == 0
    assert await events(sessions, image) == []


async def test_failures_retry_then_the_last_attempt_holds_the_file_as_failed(
    sessions: Sessions, add_file: AddFile
) -> None:
    file_id = await add_file(PDF)
    scanner = MockScanner(failures=4)

    for _ in range(3):
        step = await run(sessions, scanner, file_id)
        assert step == ScanStep(StepOutcome.RETRY, ScanFailure.MOCK.value)
        assert await state(sessions, file_id) == ("scanning", None)
    assert await events(sessions, file_id) == [], "nothing is written while retrying"

    held = await run(sessions, scanner, file_id, final=True)

    assert held == ScanStep(StepOutcome.FAILED, ScanFailure.MOCK.value)
    assert await state(sessions, file_id) == ("failed", None)
    [event] = await events(sessions, file_id)
    assert event.event_type == FAILED_EVENT
    assert event.payload["failure"] == "mock_failure"
    assert "ticketId" not in event.payload
    await drain(sessions)
    async with sessions.owner() as session:
        assert await entries_and_records(session, event) == (0, 1)


async def test_a_retry_that_succeeds_writes_only_the_outcome(
    sessions: Sessions, add_file: AddFile
) -> None:
    file_id = await add_file(PDF)
    scanner = MockScanner(failures=2)
    outcomes = [(await run(sessions, scanner, file_id)).outcome for _ in range(3)]
    assert outcomes == [StepOutcome.RETRY, StepOutcome.RETRY, StepOutcome.CLEAN]
    assert [e.event_type for e in await events(sessions, file_id)] == [CLEAN_EVENT]


async def test_a_held_file_can_be_scanned_again(sessions: Sessions, add_file: AddFile) -> None:
    file_id = await add_file(PDF)
    await run(sessions, MockScanner(failures=1), file_id, final=True)
    assert await state(sessions, file_id) == ("failed", None)

    again = await run(sessions, MockScanner(failures=1), file_id, final=True)
    assert again.outcome is StepOutcome.FAILED
    assert len(await events(sessions, file_id)) == 1, "held already: no second record"

    assert (await run(sessions, MockScanner(), file_id)).outcome is StepOutcome.CLEAN
    assert await state(sessions, file_id) == ("clean", None)
    assert [e.event_type for e in await events(sessions, file_id)] == [FAILED_EVENT, CLEAN_EVENT]


async def test_a_permanent_failure_is_held_at_once(sessions: Sessions, add_file: AddFile) -> None:
    file_id = await add_file(PDF)
    scanner = FixedScanner(ScanResult.failed(ScanFailure.TOO_LARGE))
    assert await run(sessions, scanner, file_id) == ScanStep(StepOutcome.FAILED, "too_large")
    assert await state(sessions, file_id) == ("failed", None)


async def test_without_a_scanner_the_file_is_retried_then_held(
    sessions: Sessions, add_file: AddFile
) -> None:
    file_id = await add_file(PDF)
    assert await run(sessions, None, file_id) == ScanStep(StepOutcome.RETRY, "scanner_missing")
    held = await run(sessions, None, file_id, final=True)
    assert held == ScanStep(StepOutcome.FAILED, "scanner_missing")
    [event] = await events(sessions, file_id)
    assert (event.payload["scanner"], event.payload["failure"]) == ("none", "scanner_missing")


async def test_a_crashing_adapter_is_a_failed_scan(sessions: Sessions, add_file: AddFile) -> None:
    file_id = await add_file(PDF)
    step = await run(sessions, CrashingScanner(), file_id)
    assert step == ScanStep(StepOutcome.RETRY, "scanner_crashed")
    assert await state(sessions, file_id) == ("scanning", None)


async def test_the_breaker_spares_the_scanner_during_an_outage(
    sessions: Sessions, add_file: AddFile
) -> None:
    clock = Clock()
    breaker = ScannerBreaker(cooldown_seconds=30, clock=clock)
    scanner = MockScanner(failures=1)
    first, second = await add_file(PDF), await add_file(PDF)

    assert (await run(sessions, scanner, first, breaker=breaker)).reason == "mock_failure"
    assert breaker.is_open()
    skipped = await run(sessions, scanner, second, breaker=breaker)
    assert skipped == ScanStep(StepOutcome.RETRY, "scanner_unavailable")
    assert scanner.scans == 1, "the scanner is not called while the breaker is open"

    clock.now += 31
    assert (await run(sessions, scanner, second, breaker=breaker)).outcome is StepOutcome.CLEAN
    assert not breaker.is_open()
    assert scanner.scans == 2


def test_only_outages_open_the_breaker() -> None:
    clock = Clock()
    breaker = ScannerBreaker(cooldown_seconds=30, clock=clock)
    breaker.record(ScanResult.failed(ScanFailure.PROTOCOL))
    assert not breaker.is_open()
    breaker.record(ScanResult.failed(ScanFailure.TIMEOUT))
    assert breaker.is_open()
    breaker.record(ScanResult.infected("Eicar-Test-Signature"))
    assert not breaker.is_open()
