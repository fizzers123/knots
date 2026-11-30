"""AN-022: who sees what (ADR 0029 IR3), the workflow (IR1), comments, collection requests
(IRG6) and extensions (IR6), each mutating call one audit record and one activity entry."""

from datetime import timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from .conftest import (
    NOW,
    SUBJECT_ALIASES,
    Caller,
    assert_one_entry_and_record,
    open_case,
    outbox_count,
    outbox_since,
    world,
)

RATIONALE = "The copy was the approved hand-over list agreed with the line manager."
COLLECTION = {
    "sources": ["exchange-mailbox"],
    "windowStart": "2026-09-01T00:00:00Z",
    "windowEnd": "2026-11-01T00:00:00Z",
    "reason": "Review whether the client list was also mailed out before the USB copy.",
}


async def _opened(
    client: httpx.AsyncClient,
    caller: Caller,
    *,
    description: str = "",
    trigger: dict[str, str] | None = None,
) -> str:
    opened = await open_case(client, caller, description=description, trigger=trigger)
    assert opened.status_code == 201, opened.text
    return str(opened.json()["ticketId"])


async def test_the_soc_reads_only_the_stub_and_others_nothing(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        case_id = await _opened(client, caller)
        caller.use("rkeller")
        stub = await client.get(f"/insider-cases/{case_id}/stub")
        assert stub.status_code == 200, stub.text
        assert stub.json() == {
            "id": case_id,
            "type": "insider_case",
            "state": "open",
            "assignmentGroupId": "insider-risk",
            "createdAt": "2026-11-17T10:00:00Z",
            "reviewAt": "2026-12-17T10:00:00Z",
            "title": "Insider risk case",
        }
        for path in ("", "/activity", "/evidence", "/subject"):
            assert (await client.get(f"/insider-cases/{case_id}{path}")).status_code == 404
        for who in ("tadmin", "nmarti", "hbaer", "ylang"):
            caller.use(who)
            assert (await client.get(f"/insider-cases/{case_id}/stub")).status_code == 404, who
            assert (await client.get(f"/insider-cases/{case_id}")).status_code == 404, who


async def test_the_auditor_reads_the_case_pseudonymised_never_the_evidence(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _opened(client, caller, description="Seen on LAPTOP-ZH-0322 by u10227.")
        caller.use("aweber")
        before = await outbox_count(session)
        case = await client.get(f"/insider-cases/{case_id}")
        assert case.status_code == 200, case.text
        assert [e.event_type for e in await outbox_since(session, before)] == ["insider.case_read"]
        assert not any(a.casefold() in case.text.casefold() for a in SUBJECT_ALIASES)
        assert (await client.get(f"/insider-cases/{case_id}/activity")).status_code == 200
        assert (await client.get(f"/insider-cases/{case_id}/evidence")).status_code == 404
        refused = await client.post(f"/insider-cases/{case_id}/comments", json={"textMd": "x"})
        assert refused.status_code == 403, refused.text


async def test_the_workflow_runs_only_through_the_case_routes(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _opened(client, caller)
        caller.use("irt2")
        before = await outbox_count(session)
        started = await client.post(f"/insider-cases/{case_id}/investigation")
        assert started.status_code == 200, started.text
        assert (started.json()["state"], started.json()["assigneeId"]) == ("investigating", "pfrei")
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        again = await client.post(f"/insider-cases/{case_id}/investigation")
        assert again.json()["details"]["reason"] == "case_not_open"

        before = await outbox_count(session)
        referred = await client.post(
            f"/insider-cases/{case_id}/referral",
            json={"outcome": "referred_hr", "reference": "HR-ER-2026-0117"},
        )
        assert referred.status_code == 200, referred.text
        assert referred.json()["outcome"]["kind"] == "referred_hr"
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        no_finding = await client.post(
            f"/insider-cases/{case_id}/close", json={"rationale": RATIONALE}
        )
        assert no_finding.json()["details"]["reason"] == "case_not_investigating"

        before = await outbox_count(session)
        closed = await client.post(
            f"/insider-cases/{case_id}/close",
            json={"receivingReference": "HR-ER-2026-0117-D", "receivingRecordedOn": "2026-12-01"},
        )
        assert closed.status_code == 200, closed.text
        assert closed.json()["state"] == "closed"
        assert closed.json()["outcome"]["receivingReference"] == "HR-ER-2026-0117-D"
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        caller.use("rkeller")
        assert (await client.post(f"/insider-cases/{case_id}/investigation")).status_code == 404


async def test_a_whistleblowing_case_never_leaves_open_without_legal(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        case_id = await _opened(
            client,
            caller,
            trigger={
                "kind": "whistleblowing_report",
                "reference": "WB-2026-0007",
                "summary": "A whistleblowing report names the person; the report stays there.",
            },
        )
        started = await client.post(f"/insider-cases/{case_id}/investigation")
        assert started.status_code == 409, started.text
        assert started.json()["details"]["reason"] == "legal_approval_missing"


async def test_comments_are_stored_pseudonymised(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The activity lists the opening's note and the comment."""
    with world():
        case_id = await _opened(client, caller)
        before = await outbox_count(session)
        added = await client.post(
            f"/insider-cases/{case_id}/comments",
            json={"textMd": "Demo Employee C (u10227) badge log matches LAPTOP-ZH-0322."},
        )
        assert added.status_code == 201, added.text
        assert not any(a.casefold() in added.text.casefold() for a in SUBJECT_ALIASES)
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        listed = await client.get(f"/insider-cases/{case_id}/activity")
        assert listed.status_code == 200, listed.text
        kinds = sorted(e["kind"] for e in listed.json()["items"])
        assert kinds == ["comment", "system"]
        caller.use("rkeller")
        assert (
            await client.post(f"/insider-cases/{case_id}/comments", json={"textMd": "x"})
        ).status_code == 404


async def test_a_collection_is_a_past_window_legal_approves(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _opened(client, caller)
        watch = {**COLLECTION, "windowEnd": "2026-11-30T00:00:00Z"}
        refused = await client.post(f"/insider-cases/{case_id}/collections", json=watch)
        assert refused.json()["details"]["reason"] == "watchlist_not_allowed", refused.text
        too_long = {**COLLECTION, "windowStart": "2026-01-01T00:00:00Z"}
        refused = await client.post(f"/insider-cases/{case_id}/collections", json=too_long)
        assert refused.json()["details"]["reason"] == "collection_window_too_long"
        before = await outbox_count(session)
        requested = await client.post(f"/insider-cases/{case_id}/collections", json=COLLECTION)
        assert requested.status_code == 201, requested.text
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        collection_id = requested.json()["id"]
        decide = f"/insider-cases/{case_id}/collections/{collection_id}/decision"
        own = await client.post(decide, json={"decision": "approve", "note": ""})
        assert own.status_code in {403, 404}, own.text
        caller.use("hbaer")
        assert (await client.post(decide, json={"decision": "approve"})).status_code == 404
        caller.use("ylang")
        before = await outbox_count(session)
        approved = await client.post(decide, json={"decision": "approve", "note": "Proportionate."})
        assert approved.status_code == 200, approved.text
        assert (approved.json()["status"], approved.json()["decidedBy"]) == ("approved", "ylang")
        await assert_one_entry_and_record(session, await outbox_since(session, before))


async def test_legal_extends_the_review_date_within_the_ceilings(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _opened(client, caller)
        reason = "HR's interview with the subject is scheduled after the review date."
        too_long = await client.post(
            f"/insider-cases/{case_id}/extensions", json={"days": 31, "reason": reason}
        )
        assert too_long.json()["details"]["reason"] == "extension_too_long", too_long.text
        before = await outbox_count(session)
        requested = await client.post(
            f"/insider-cases/{case_id}/extensions", json={"days": 30, "reason": reason}
        )
        assert requested.status_code == 201, requested.text
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        caller.use("mkessler")
        before = await outbox_count(session)
        extended = await client.post(
            f"/insider-cases/{case_id}/extensions/{requested.json()['id']}/decision",
            json={"decision": "approve", "note": ""},
        )
        assert extended.status_code == 200, extended.text
        assert extended.json()["reviewAt"] == "2027-01-16T10:00:00Z"
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        caller.use("pfrei")
        case = (await client.get(f"/insider-cases/{case_id}")).json()
        assert case["reviewAt"] == "2027-01-16T10:00:00Z"


async def test_past_the_review_date_no_new_evidence(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        case_id = await _opened(client, caller)
        caller.now = NOW + timedelta(days=30)
        case = (await client.get(f"/insider-cases/{case_id}")).json()
        assert case["reviewOverdue"] is True
        refused = await client.post(f"/insider-cases/{case_id}/collections", json=COLLECTION)
        assert refused.json()["details"]["reason"] == "review_overdue", refused.text
        comment = await client.post(f"/insider-cases/{case_id}/comments", json={"textMd": "x"})
        assert comment.json()["details"]["reason"] == "review_overdue"


async def test_the_case_lists_its_requests_newest_first_to_its_readers_only(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """AN-025: the case answers its reveal, collection and extension requests (newest first)
    to exactly the readers ``getInsiderCase`` serves; a reveal shows its state, readers,
    window and deciders, never the identity.

    A second reveal request, a minute later, comes first. The case's other readers read the
    same lists, Legal with its step pending too; nobody else reads them: the SOC has the
    stub, the others nothing.
    """
    with world():
        case_id = await _opened(client, caller)
        assert (await client.post(f"/insider-cases/{case_id}/investigation")).status_code == 200
        reason = "HR needs to know whether the DLP alert matches its open referral."
        first = await client.post(
            f"/insider-cases/{case_id}/reveals",
            json={"reason": reason, "readers": ["irt2"], "durationDays": 7},
        )
        assert first.status_code == 201, first.text
        caller.use("hbaer")
        decide = f"/insider-cases/{case_id}/reveals/{first.json()['id']}/decision"
        assert (await client.post(decide, json={"decision": "approve"})).status_code == 200
        caller.use("pfrei")
        collection = await client.post(f"/insider-cases/{case_id}/collections", json=COLLECTION)
        assert collection.status_code == 201, collection.text
        extension = await client.post(
            f"/insider-cases/{case_id}/extensions",
            json={"days": 30, "reason": "HR's interview is scheduled after the review date."},
        )
        assert extension.status_code == 201, extension.text

        case = (await client.get(f"/insider-cases/{case_id}")).json()
        assert [r["id"] for r in case["reveals"]] == [first.json()["id"]]
        reveal = case["reveals"][0]
        assert (reveal["status"], reveal["approvedBy"], reveal["readers"]) == (
            "requested",
            ["hbaer"],
            ["irt2"],
        )
        assert (reveal["durationDays"], reveal["expiresAt"]) == (7, None)
        assert set(reveal) <= {
            "id", "ticketId", "requestedBy", "requestedAt", "reason", "readers",
            "durationDays", "status", "approvedBy", "approvedAt", "expiresAt", "fileReads",
            "masked",
        }  # fmt: skip  # a set of field names, several per line
        assert reveal["masked"] is False, "AN-063: the team reads the reason in clear"
        assert reveal["fileReads"] == [], "AN-061: no file read under a reveal not approved"
        assert [c["id"] for c in case["collections"]] == [collection.json()["id"]]
        assert [e["id"] for e in case["extensions"]] == [extension.json()["id"]]
        assert case["reveal"] is None

        caller.now = NOW + timedelta(minutes=1)
        second = await client.post(
            f"/insider-cases/{case_id}/reveals", json={"reason": reason, "readers": []}
        )
        assert second.status_code == 201, second.text
        listed = (await client.get(f"/insider-cases/{case_id}")).json()["reveals"]
        assert [r["id"] for r in listed] == [second.json()["id"], first.json()["id"]]

        for reader in ("irt2", "aweber", "ylang"):
            caller.use(reader)
            read = await client.get(f"/insider-cases/{case_id}")
            assert read.status_code == 200, (reader, read.text)
            assert len(read.json()["reveals"]) == 2, reader
            assert not any(a.casefold() in read.text.casefold() for a in SUBJECT_ALIASES)
        for outsider in ("rkeller", "tadmin", "nmarti", "hr-outsider"):
            caller.use(outsider)
            refused = await client.get(f"/insider-cases/{case_id}")
            assert refused.status_code == 404, (outsider, refused.text)
            assert "reveals" not in refused.text
