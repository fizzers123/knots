"""AN-061: a reveal holder downloads a case file, and every download is a sensitive read.

``downloadInsiderCaseFile`` serves a case file to a holder of a running reveal of the owning
team only, as an attachment, its stored hash checked before the first byte leaves; every
download is one ``insider.file_read`` audit record and one activity entry naming the file by
its pseudonymised name, and the reveal shows its use (``RevealRequest.fileReads``). Everyone
else gets the answer of a file that does not exist (404): the team without a reveal, HR and
Legal (even as named readers: IR3, never the evidence payloads), the auditor, the admin, the
SOC; after the reveal ends, the holder too. A stored hash that does not match is refused,
recorded and noted. A legal hold does not block reading. Another site cannot start a
download (``Sec-Fetch-Site``).

Fictional: the demo DLP story ``SEC-INC-48198`` and its subject (``conftest``)."""

import hashlib
import re
import sys
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.activity.notes import escape
from vibesoar_audit.writer import append_all
from vibesoar_contracts.activity import AttachmentKind, AttachmentMediaType, AttachmentScanStatus
from vibesoar_contracts.enums import ActivityKind, Classification
from vibesoar_db.models import ActivityEntry, AuditRecord, CommentAttachment, OutboxEvent
from vibesoar_db.rls import system_writes

from .conftest import (
    REASON,
    SUBJECT_ALIASES,
    Caller,
    assert_one_entry_and_record,
    frozen_now,
    open_case,
    outbox_count,
    outbox_since,
    system,
    world,
)

PNG = bytes.fromhex("89504e470d0a1a0a0000000d49484452")
FILE_NAME = "u10227-usb-export.png"
"""A file name that names the subject (the login): every reader sees it pseudonymised."""
READ_KIND = re.compile(r"(^|[._])read$")
"""``e2e/src/readGuard.ts`` ``readKind``: the actions the read-only walkthrough allows as
reads of sensitive data. A download must be one of them."""
OUTSIDERS = ("irt3", "hbaer", "ylang", "aweber", "tadmin", "rkeller", "nmarti")


async def _case(
    client: httpx.AsyncClient, caller: Caller, *, who: str = "pfrei", classification: str = "cid"
) -> str:
    caller.now = frozen_now()
    opened = await open_case(client, caller, who=who, classification=classification)
    assert opened.status_code == 201, opened.text
    case_id = str(opened.json()["ticketId"])
    caller.use(who)
    started = await client.post(f"/insider-cases/{case_id}/investigation")
    assert started.status_code == 200, started.text
    return case_id


async def _file(
    session: AsyncSession,
    case_id: str,
    *,
    content: bytes = PNG,
    name: str = FILE_NAME,
    media_type: AttachmentMediaType = AttachmentMediaType.PNG,
    scan: AttachmentScanStatus | None = None,
) -> str:
    """A comment of the case with one file, straight into the database (the module takes no
    files itself: they come with the trigger's evidence). A document is stored ``scanning``;
    the worker's scan moves it (system scope)."""
    entry_id = uuid.uuid4()
    file_id = uuid.uuid4()
    image = media_type in {AttachmentMediaType.PNG, AttachmentMediaType.JPEG}
    async with system_writes(session):
        session.add(
            ActivityEntry(
                id=entry_id,
                ticket_id=case_id,
                kind=ActivityKind.COMMENT,
                actor_id="pfrei",
                text_md="Subject A's export, as the DLP gateway kept it.",
                classification=Classification.CONFIDENTIAL,
                created_at=datetime(2026, 11, 2, tzinfo=UTC),
            )
        )
        await session.flush()
        session.add(
            CommentAttachment(
                id=file_id,
                ticket_id=case_id,
                entry_id=entry_id,
                file_name=name,
                media_type=media_type,
                kind=AttachmentKind.IMAGE if image else AttachmentKind.DOCUMENT,
                size_bytes=len(content),
                sha256=hashlib.sha256(content).hexdigest(),
                width=1 if image else None,
                height=1 if image else None,
                scan_status=AttachmentScanStatus.NOT_NEEDED
                if image
                else AttachmentScanStatus.SCANNING,
                content=content,
                created_by="pfrei",
            )
        )
        await session.flush()
        status = scan or AttachmentScanStatus.CLEAN
        if not image and status is not AttachmentScanStatus.SCANNING:
            await session.execute(
                text("UPDATE comment_attachments SET scan_status = :s WHERE id = :i"),
                {"s": status.value, "i": file_id},
            )
    return str(file_id)


async def _reveal(
    client: httpx.AsyncClient,
    caller: Caller,
    case_id: str,
    readers: list[str],
    requester: str = "pfrei",
) -> str:
    caller.use(requester)
    asked = await client.post(
        f"/insider-cases/{case_id}/reveals",
        json={"reason": REASON, "readers": readers, "durationDays": 14},
    )
    assert asked.status_code == 201, asked.text
    reveal_id = str(asked.json()["id"])
    for who in ("hbaer", "ylang"):
        caller.use(who)
        decided = await client.post(
            f"/insider-cases/{case_id}/reveals/{reveal_id}/decision",
            json={"decision": "approve", "note": "Proportionate to the trigger."},
        )
        assert decided.status_code == 200, decided.text
    return reveal_id


def _url(case_id: str, file_id: str) -> str:
    return f"/insider-cases/{case_id}/files/{file_id}"


async def _refused_as_nothing(
    client: httpx.AsyncClient, caller: Caller, case_id: str, file_id: str, who: str
) -> None:
    """The answer of a file that does not exist, for ``who``."""
    caller.use(who)
    refused = await client.get(_url(case_id, file_id))
    nothing = await client.get(_url(case_id, str(uuid.uuid4())))
    assert refused.status_code == 404, (who, refused.status_code, refused.text)
    assert refused.json() == nothing.json(), who


def _named_subject(value: str) -> bool:
    return any(alias.casefold() in value.casefold() for alias in SUBJECT_ALIASES)


async def test_the_reveal_holder_downloads_the_file_with_its_hash_checked_once_recorded(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller)
        file_id = await _file(session, case_id)
        reveal_id = await _reveal(client, caller, case_id, ["irt2"])

        caller.use("pfrei")
        evidence = (await client.get(f"/insider-cases/{case_id}/evidence")).json()
        [listed] = evidence["attachments"]
        label = listed["fileName"]
        assert not _named_subject(label), "a reveal holder too sees the pseudonymised name"
        assert re.fullmatch(r"Subject [A-Z]{1,2}-usb-export\.png", label), label

        before = await outbox_count(session)
        downloaded = await client.get(_url(case_id, file_id))
        assert downloaded.status_code == 200, downloaded.text
        assert downloaded.content == PNG
        assert downloaded.headers["content-type"] == "image/png"
        disposition = downloaded.headers["content-disposition"]
        assert disposition.startswith("attachment;"), "never inline, an image included"
        assert not _named_subject(disposition)
        assert label.replace(" ", "%20") in disposition
        assert downloaded.headers["x-content-type-options"] == "nosniff"
        assert downloaded.headers["cache-control"] == "no-store"
        assert downloaded.headers["content-security-policy"].startswith(
            "sandbox; default-src 'none'"
        )
        assert downloaded.headers["cross-origin-resource-policy"] == "same-origin"

        events = await outbox_since(session, before)
        [event] = events
        assert (event.event_type, event.aggregate_type, event.aggregate_id) == (
            "insider.file_read",
            "insider_case",
            case_id,
        )
        assert event.actor_id == "pfrei"
        assert event.payload["attachmentId"] == file_id
        assert event.payload["revealId"] == reveal_id
        assert event.payload["sha256"] == hashlib.sha256(PNG).hexdigest()
        assert event.payload["fileNameSha256"] == hashlib.sha256(label.encode()).hexdigest()
        assert label not in str(event.payload), "the audit payload holds the name's hash only"
        assert not _named_subject(str(event.payload))
        await assert_one_entry_and_record(session, events)

        [entry] = await system(
            session, select(ActivityEntry).where(ActivityEntry.event_ref == str(event.event_id))
        )
        assert (entry.kind, entry.actor_id, entry.ticket_id) == (
            ActivityKind.SYSTEM,
            "pfrei",
            case_id,
        )
        assert "downloaded the case file" in entry.text_md
        assert escape(label) in entry.text_md
        assert not _named_subject(entry.text_md)

        caller.use("irt2")
        assert (await client.get(_url(case_id, file_id))).status_code == 200, "a named reader"


@dataclass
class _CrossingClock:
    """A wall clock read on one side of a boundary first and on the other side ever after:
    what the test meets when a minute or a UTC day ends between the download and its
    assertion (AN-099)."""

    before: datetime
    after: datetime
    read: bool = False

    def __call__(self) -> datetime:
        if self.read:
            return self.after
        self.read = True
        return self.before


def _today() -> datetime:
    return frozen_now().replace(hour=0, minute=0, second=0)


def _across_a_minute() -> _CrossingClock:
    """The minute of the failure AN-092 saw (``readAt`` 22:25:57Z against 22:26), yesterday:
    in the past for the database, inside the reveal's 14 days."""
    before = _today() - timedelta(days=1) + timedelta(hours=22, minutes=25, seconds=57)
    return _CrossingClock(before, before + timedelta(seconds=4))


def _across_midnight() -> _CrossingClock:
    """Yesterday's UTC midnight: the date and the minute both change."""
    midnight = _today() - timedelta(days=1)
    return _CrossingClock(midnight - timedelta(seconds=3), midnight + timedelta(seconds=1))


@pytest.mark.parametrize(
    "crossing",
    [None, _across_a_minute, _across_midnight],
    ids=["wall-clock", "across-a-minute", "across-midnight"],
)
async def test_every_download_is_a_sensitive_read_wherever_reads_are_listed(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    crossing: Callable[[], _CrossingClock] | None,
) -> None:
    """A reviewer sees that the reveal was used to download file X at time T: the audit
    trail (searched by action and by the case, as the auditor), the reveal's use on the
    case (``fileReads``, as Legal, the auditor and the team read it) and the case's
    activity (as Legal and the auditor read it). ``searchAuditRecords`` filters on exactly
    the columns ``action`` and ``resource``: the auditor finds every download by its action
    and beside the case's reads. Each time is checked against the clock its download was
    made at, never a second read of the wall clock: with the clock crossing a minute or
    UTC midnight after the first read the test still holds (AN-099)."""
    if crossing is not None:
        monkeypatch.setattr(sys.modules[__name__], "frozen_now", crossing())
    with world():
        case_id = await _case(client, caller)
        file_id = await _file(session, case_id)
        reveal_id = await _reveal(client, caller, case_id, ["irt2"])
        caller.use("pfrei")
        downloads = {"pfrei": caller.now}
        assert (await client.get(_url(case_id, file_id))).status_code == 200
        downloads["irt2"] = downloads["pfrei"] + timedelta(minutes=5)
        caller.now = downloads["irt2"]
        caller.use("irt2")
        assert (await client.get(_url(case_id, file_id))).status_code == 200
        assert (await client.get(f"/insider-cases/{case_id}")).status_code == 200
        await process_pending(session, limit=1000)
        await session.run_sync(lambda s: append_all(s))

        [record, *_] = await system(
            session, select(AuditRecord).where(AuditRecord.action == "insider.file_read")
        )
        assert READ_KIND.search(record.action), "a read of sensitive data (readGuard.readKind)"
        assert record.resource == f"insider_case:{case_id}"
        by_action = await system(
            session, select(AuditRecord).where(AuditRecord.action == "insider.file_read")
        )
        by_case = await system(
            session, select(AuditRecord).where(AuditRecord.resource == f"insider_case:{case_id}")
        )
        assert sorted(r.actor_id or "" for r in by_action) == ["irt2", "pfrei"]
        assert {r.action for r in by_case} >= {"insider.case_read", "insider.file_read"}
        for found in by_action:
            payload = found.details["payload"]
            assert isinstance(payload, dict)
            assert (payload["attachmentId"], payload["revealId"]) == (file_id, reveal_id)
            downloaded_at = downloads[found.actor_id or ""]
            assert str(payload["readAt"]).startswith(downloaded_at.date().isoformat())

        for who in ("ylang", "aweber", "pfrei"):
            caller.use(who)
            case = await client.get(f"/insider-cases/{case_id}")
            assert case.status_code == 200, (who, case.text)
            [reveal] = [r for r in case.json()["reveals"] if r["id"] == reveal_id]
            uses = reveal["fileReads"]
            assert [(u["readBy"], u["attachmentId"]) for u in uses] == [
                ("pfrei", file_id),
                ("irt2", file_id),
            ], who
            assert uses[0]["readAt"].startswith(downloads["pfrei"].strftime("%Y-%m-%dT%H:%M"))
            assert uses[0]["sha256"] == hashlib.sha256(PNG).hexdigest()
            if who != "aweber":
                assert not _named_subject(uses[0]["fileName"]), who

        for who in ("ylang", "aweber"):
            caller.use(who)
            feed = await client.get(f"/insider-cases/{case_id}/activity")
            assert feed.status_code == 200, (who, feed.text)
            notes = [e for e in feed.json()["items"] if "downloaded the case file" in e["textMd"]]
            assert sorted(n["actorId"] for n in notes) == ["irt2", "pfrei"], who
            assert all(not _named_subject(n["textMd"]) for n in notes), who


async def test_the_team_without_a_reveal_hr_legal_auditor_and_admin_are_refused(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller)
        file_id = await _file(session, case_id)
        await _refused_as_nothing(client, caller, case_id, file_id, "pfrei")
        await _reveal(client, caller, case_id, ["irt2"])
        before = await outbox_count(session)
        for who in OUTSIDERS:
            await _refused_as_nothing(client, caller, case_id, file_id, who)
        assert await outbox_since(session, before) == [], "a refusal writes nothing"


async def test_a_named_hr_or_legal_reader_of_the_reveal_is_refused(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The contract allows HR and Legal as named readers; the service never serves them a
    file (ADR 0029 IR3: never the evidence payloads), although they see the identity."""
    with world():
        case_id = await _case(client, caller)
        file_id = await _file(session, case_id)
        await _reveal(client, caller, case_id, ["hstutz", "mkessler"])
        for who in ("hstutz", "mkessler"):
            caller.use(who)
            subject = await client.get(f"/insider-cases/{case_id}/subject")
            assert subject.status_code == 200, (who, subject.text)
            await _refused_as_nothing(client, caller, case_id, file_id, who)
        caller.use("pfrei")
        assert (await client.get(_url(case_id, file_id))).status_code == 200


async def test_after_the_reveal_ends_the_holder_is_refused(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller)
        file_id = await _file(session, case_id)
        await _reveal(client, caller, case_id, ["irt2"])
        approved_at = caller.now
        caller.use("pfrei")
        caller.now = approved_at + timedelta(days=14) - timedelta(seconds=1)
        assert (await client.get(_url(case_id, file_id))).status_code == 200
        caller.now = approved_at + timedelta(days=14)
        for who in ("pfrei", "irt2"):
            await _refused_as_nothing(client, caller, case_id, file_id, who)


async def test_closing_the_case_ends_the_download(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller)
        file_id = await _file(session, case_id)
        await _reveal(client, caller, case_id, [])
        caller.use("pfrei")
        closed = await client.post(
            f"/insider-cases/{case_id}/close",
            json={"rationale": "The export matched an approved transfer of the same day."},
        )
        assert closed.status_code == 200, closed.text
        await _refused_as_nothing(client, caller, case_id, file_id, "pfrei")


async def test_a_case_raised_to_cid_above_the_holders_clearance_refuses(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """AN-054: the raise ends a reveal naming a reader without ``cid``; the download goes
    with it, for every holder of that reveal."""
    with world():
        case_id = await _case(client, caller, who="esutter", classification="confidential")
        file_id = await _file(session, case_id)
        await _reveal(client, caller, case_id, ["irtconf"], requester="esutter")
        caller.use("irtconf")
        assert (await client.get(_url(case_id, file_id))).status_code == 200
        caller.use("esutter")
        raised = await client.post(
            f"/insider-cases/{case_id}/classification",
            json={
                "classification": "cid",
                "note": "The export holds client data of the private bank.",
            },
        )
        assert raised.status_code == 200, raised.text
        for who in ("irtconf", "esutter"):
            await _refused_as_nothing(client, caller, case_id, file_id, who)


async def test_a_file_whose_stored_hash_does_not_match_is_refused_and_reported(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The database refuses such a row (``sha256_is_content``, the guard trigger); the check
    catches what bypasses them. The test bypasses them as the owner, inside its rolled back
    transaction."""
    with world():
        case_id = await _case(client, caller)
        file_id = await _file(session, case_id)
        reveal_id = await _reveal(client, caller, case_id, [])
        await session.execute(text("RESET ROLE"))
        await session.execute(
            text(
                "ALTER TABLE comment_attachments "
                "DROP CONSTRAINT ck_comment_attachments_sha256_is_content"
            )
        )
        await session.execute(
            text("ALTER TABLE comment_attachments DISABLE TRIGGER comment_attachments_guard")
        )
        await session.execute(
            text("UPDATE comment_attachments SET content = :c WHERE id = :i"),
            {"c": PNG[:-1] + b"\x00", "i": uuid.UUID(file_id)},
        )
        await session.execute(text("SET LOCAL ROLE app_rw"))

        caller.use("pfrei")
        before = await outbox_count(session)
        refused = await client.get(_url(case_id, file_id))
        assert refused.status_code == 409, refused.text
        assert refused.json()["details"]["reason"] == "file_hash_mismatch"
        assert PNG[:4] not in refused.content
        events = await outbox_since(session, before)
        [event] = events
        assert (event.event_type, event.aggregate_type) == (
            "insider.file_hash_mismatch",
            "insider_case",
        )
        assert event.payload["revealId"] == reveal_id
        assert event.payload["sha256"] != event.payload["computedSha256"]
        await assert_one_entry_and_record(session, events)
        [record] = await system(
            session,
            select(AuditRecord).where(AuditRecord.details["eventId"].astext == str(event.event_id)),
        )
        assert record.outcome == "failure"
        caller.use("irt2")
        feed = (await client.get(f"/insider-cases/{case_id}/activity")).json()["items"]
        refusals = [e["textMd"] for e in feed if "was refused the case file" in e["textMd"]]
        assert len(refusals) == 1, [e["textMd"] for e in feed]
        assert "its bytes do not match their stored hash" in refusals[0], refusals[0]
        assert not _named_subject(refusals[0])


async def test_a_legal_hold_does_not_block_reading(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller)
        file_id = await _file(session, case_id)
        caller.use("ylang")
        held = await client.post(
            "/legal-holds",
            json={
                "legalReference": "LH-2026-061",
                "reason": "Legal ordered the evidence of the case to be kept unchanged.",
                "ticketIds": [case_id],
            },
        )
        assert held.status_code == 201, held.text
        await _reveal(client, caller, case_id, [])
        caller.use("pfrei")
        assert (await client.get(f"/insider-cases/{case_id}")).json()["legalHoldIds"]
        assert (await client.get(_url(case_id, file_id))).status_code == 200


async def test_the_stored_type_leaves_only_from_the_allowlist_and_only_when_clean(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller)
        pdf = await _file(
            session,
            case_id,
            content=b"%PDF-1.4\n%fictional\n",
            name="report.pdf",
            media_type=AttachmentMediaType.PDF,
        )
        docx = await _file(
            session,
            case_id,
            content=b"PK\x03\x04fictional",
            name="notes.docx",
            media_type=AttachmentMediaType.DOCX,
        )
        csv = await _file(
            session,
            case_id,
            content=b"a,b\n1,2\n",
            name="log.csv",
            media_type=AttachmentMediaType.CSV,
        )
        scanning = await _file(
            session,
            case_id,
            content=b"%PDF-1.4\n%scanning\n",
            name="pending.pdf",
            media_type=AttachmentMediaType.PDF,
            scan=AttachmentScanStatus.SCANNING,
        )
        await _reveal(client, caller, case_id, [])
        caller.use("pfrei")
        expected = {
            pdf: "application/pdf",
            docx: "application/octet-stream",
            csv: "text/csv; charset=utf-8",
        }
        for file_id, media_type in expected.items():
            answer = await client.get(_url(case_id, file_id))
            assert answer.status_code == 200, answer.text
            assert answer.headers["content-type"] == media_type
            assert answer.headers["content-disposition"].startswith("attachment;")
        before = await outbox_count(session)
        pending = await client.get(_url(case_id, scanning))
        assert pending.status_code == 409, pending.text
        assert pending.json()["details"] == {
            "reason": "attachment_not_available",
            "scanStatus": "scanning",
        }
        assert await outbox_since(session, before) == []


async def test_another_site_cannot_start_a_download(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller)
        file_id = await _file(session, case_id)
        await _reveal(client, caller, case_id, [])
        caller.use("pfrei")
        before = await outbox_count(session)
        for site in ("cross-site", "same-site", "Cross-Site", "unknown"):
            refused = await client.get(_url(case_id, file_id), headers={"Sec-Fetch-Site": site})
            assert refused.status_code == 403, (site, refused.text)
            assert refused.json()["details"]["reason"] == "cross_site_refused"
        nowhere = await client.get(
            _url("SEC-ITP-99999", file_id), headers={"Sec-Fetch-Site": "cross-site"}
        )
        assert nowhere.status_code == 403, "refused before anything is read: no oracle"
        assert await outbox_since(session, before) == []
        for site in ("same-origin", "none"):
            served = await client.get(_url(case_id, file_id), headers={"Sec-Fetch-Site": site})
            assert served.status_code == 200, (site, served.text)


async def test_a_file_of_another_work_item_and_the_generic_route_answer_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The closed door holds for a reveal holder: ``getAttachment`` answers a case file as
    a ticket that does not exist, and the case route serves only the case's own files."""
    with world():
        case_id = await _case(client, caller)
        other_id = await _case(client, caller)
        file_id = await _file(session, case_id)
        other_file = await _file(session, other_id)
        await _reveal(client, caller, case_id, [])
        caller.use("pfrei")
        generic = await client.get(f"/tickets/{case_id}/attachments/{file_id}")
        missing = await client.get(f"/tickets/SEC-INC-99999/attachments/{file_id}")
        assert (generic.status_code, generic.json()) == (missing.status_code, missing.json())
        assert generic.status_code == 404
        await _refused_as_nothing(client, caller, case_id, other_file, "pfrei")
        assert (await client.get(_url(case_id, file_id))).status_code == 200


async def test_reads_never_count_a_foreign_outbox_row_as_use(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """``fileReads`` lists only a holder's reads while the reveal ran: an outbox row of
    anyone else or outside the window is no use of this reveal (and no 500)."""
    with world():
        case_id = await _case(client, caller)
        file_id = await _file(session, case_id)
        reveal_id = await _reveal(client, caller, case_id, [])
        revealed_at = caller.now
        async with system_writes(session):
            for actor, moment in (
                ("irt3", revealed_at),
                ("pfrei", revealed_at - timedelta(days=1)),
            ):
                session.add(
                    OutboxEvent(
                        event_type="insider.file_read",
                        aggregate_type="insider_case",
                        aggregate_id=case_id,
                        actor_id=actor,
                        payload={
                            "ticketId": case_id,
                            "revealId": reveal_id,
                            "attachmentId": file_id,
                            "sha256": hashlib.sha256(PNG).hexdigest(),
                            "readAt": moment.isoformat(),
                        },
                        activity_processed_at=revealed_at,
                    )
                )
        caller.use("pfrei")
        case = await client.get(f"/insider-cases/{case_id}")
        assert case.status_code == 200, case.text
        [reveal] = case.json()["reveals"]
        assert reveal["fileReads"] == []
