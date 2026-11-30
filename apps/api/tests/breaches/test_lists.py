"""AN-013: ``listBreachDrafts`` and ``listBreachNotices`` (ADR 0028 PD3), for the approver
of the controller's DPO team (AN-014).

Newest first, at most 100, each with its status (``lapsed`` once the assessment moved on),
the revision it was written from, its hash, the decision and, for a notice, the sending.
Each call is one sensitive-read audit record and no activity entry. On a ``cid`` breach
the texts and mailing references read masked.
"""

from datetime import timedelta

import httpx
from pydantic import TypeAdapter
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.breaches import (
    MAX_BREACH_RECORDS,
    BreachApprovalStatus,
    BreachDraft,
    BreachNotice,
)
from vibesoar_db.models import BreachDraftRow
from vibesoar_policy import CID_MASK

from . import helpers as h
from .conftest import Caller, outbox_count, outbox_since
from .test_register import cid_breach, cid_dpo

DRAFTS: TypeAdapter[list[BreachDraft]] = TypeAdapter(list[BreachDraft])
NOTICES: TypeAdapter[list[BreachNotice]] = TypeAdapter(list[BreachNotice])


async def test_the_approver_lists_the_drafts_newest_first_with_their_status(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    ticket = signed.ticket_id
    first = BreachDraft.model_validate((await h.draft(client, caller, ticket)).json())
    assert (await h.decide_draft(client, caller, first)).status_code == 200
    second = BreachDraft.model_validate(
        (await h.draft(client, caller, ticket, rule="follow_up")).json()
    )
    caller.use("dpo-ch-2")
    response = await client.get(f"/breaches/{ticket}/drafts")
    assert response.status_code == 200, response.text
    found = DRAFTS.validate_python(response.json())
    assert [d.id for d in found] == [second.id, first.id]
    assert [(d.status, d.assessment_revision) for d in found] == [
        (BreachApprovalStatus.PENDING, 1),
        (BreachApprovalStatus.APPROVED, 1),
    ]
    assert (found[1].decided_by, found[1].sha256, found[1].rule_id) == (
        "dpo-ch-2",
        first.sha256,
        "report",
    )
    await h.assess(client, caller, ticket, h.content(riskRating="risk"), base=1)
    caller.use("dpo-ch-2")
    lapsed = DRAFTS.validate_python((await client.get(f"/breaches/{ticket}/drafts")).json())
    assert [d.status for d in lapsed] == [BreachApprovalStatus.LAPSED] * 2


async def test_the_notices_carry_their_decision_and_sending(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    letter = await h.notice(client, caller, signed.ticket_id)
    assert (await h.decide_notice(client, caller, letter)).status_code == 200
    assert (await h.sent(client, caller, letter, caller.now)).status_code == 200
    pending = await h.notice(client, caller, signed.ticket_id)
    caller.use("aweber")
    response = await client.get(f"/breaches/{signed.ticket_id}/notices")
    assert response.status_code == 200, response.text
    newest, oldest = NOTICES.validate_python(response.json())
    assert (newest.id, newest.status, newest.sent) == (
        pending.id,
        BreachApprovalStatus.PENDING,
        None,
    )
    assert oldest.status is BreachApprovalStatus.APPROVED
    assert oldest.sent is not None
    assert (oldest.sent.recipient_count, oldest.sent.mailing_reference) == (350, "MAIL-DEMO-0042")
    assert (oldest.template_id, oldest.assessment_revision, oldest.decided_by) == (
        "letter",
        1,
        "dpo-ch-2",
    )


async def test_each_list_is_one_sensitive_read_and_no_activity(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    signed = await h.signed_off_breach(client, caller)
    found = BreachDraft.model_validate((await h.draft(client, caller, signed.ticket_id)).json())
    caller.use("dpo-ch-2")
    for tail, verb, ids in (
        ("drafts", "breach_drafts_read", {"draftIds": [found.id]}),
        ("notices", "breach_notices_read", {"noticeIds": []}),
    ):
        before = await outbox_count(session)
        assert (await client.get(f"/breaches/{signed.ticket_id}/{tail}")).status_code == 200
        (read,) = await outbox_since(session, before)
        assert read.event_type == f"ticket.{verb}"
        assert read.activity_processed_at is not None, "never an activity entry"
        assert (read.aggregate_id, read.actor_id) == (signed.ticket_id, "dpo-ch-2")
        assert {k: read.payload[k] for k in ids} == ids


async def test_at_most_one_hundred_drafts_are_listed(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    signed = await h.signed_off_breach(client, caller)
    found = BreachDraft.model_validate((await h.draft(client, caller, signed.ticket_id)).json())
    await session.execute(text("SET LOCAL ROLE app_rw"))
    for index in range(MAX_BREACH_RECORDS):
        session.add(
            BreachDraftRow(
                ticket_id=signed.ticket_id,
                regime_id="fadp-art24",
                rule_id="report",
                text_md=found.text_md,
                sha256=found.sha256,
                cid_removed=False,
                assessment_revision=1,
                author_id="dpo-ch-1",
                created_at=caller.now - timedelta(days=1, minutes=index),
            )
        )
    await session.flush()
    caller.use("dpo-ch-2")
    listed = DRAFTS.validate_python(
        (await client.get(f"/breaches/{signed.ticket_id}/drafts")).json()
    )
    assert len(listed) == MAX_BREACH_RECORDS
    assert listed[0].id == found.id, "the newest first"


async def test_on_a_cid_breach_the_lists_read_the_texts_masked(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """A member of the controller's own DPO team without ``cid`` clearance and the auditor
    read the texts and the mailing reference masked, the rest in full (the cid-cleared
    DPOs reveal them, AN-046)."""
    ticket = await cid_breach(client, caller)
    caller.principal = cid_dpo("dpo-ch-1")
    created = await client.post(
        f"/breaches/{ticket}/drafts",
        json={"regimeId": "fadp-art24", "ruleId": "report", "textMd": "Named clients' letters."},
    )
    assert created.status_code == 201, created.text
    noticed = await client.post(
        f"/breaches/{ticket}/notices",
        json={
            "templateId": "letter",
            "sections": [{"section": k, "textMd": v} for k, v in h.SECTIONS.items()],
        },
    )
    assert noticed.status_code == 201, noticed.text
    letter = BreachNotice.model_validate(noticed.json())
    not_the_opener = "dpo-ch-3"
    caller.principal = cid_dpo(not_the_opener)
    decided = await client.post(
        f"/breaches/{ticket}/notices/{letter.id}/decision",
        json={"decision": "approve", "sha256": letter.sha256},
    )
    assert decided.status_code == 200, decided.text
    caller.principal = cid_dpo("dpo-ch-1")
    assert (await h.sent(client, caller, letter, caller.now, by="")).status_code == 200
    for reader in ("dpo-ch-3", "aweber"):
        caller.use(reader)
        drafts = await client.get(f"/breaches/{ticket}/drafts")
        notices = await client.get(f"/breaches/{ticket}/notices")
        assert "Named clients" not in drafts.text
        assert "MAIL-DEMO-0042" not in notices.text
        assert "fake invoices" not in notices.text
        (draft,) = DRAFTS.validate_python(drafts.json())
        (notice,) = NOTICES.validate_python(notices.json())
        assert (draft.text_md, draft.rule_id, draft.status) == (
            CID_MASK,
            "report",
            BreachApprovalStatus.PENDING,
        )
        assert {s.text_md for s in notice.sections} == {CID_MASK}
        assert notice.sent is not None
        assert (notice.sent.mailing_reference, notice.sent.recipient_count) == (CID_MASK, 350)
