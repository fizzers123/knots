"""AN-013 acceptance: authority drafts and data-subject notices (ADR 0028 PD3).

- A submission for ``gdpr-art33`` needs an approved draft (``409 draft_not_approved``),
  through AN-011's seam, now answered by the breach store.
- A draft is stored with its hash, CID removed, and refused when a CID pattern remains.
- A notice without a required section is never approved (``notice_section_missing``).
- Four-eyes: the author never approves; a notice is recorded as sent only once approved,
  with the count and never the recipients.
"""

from datetime import timedelta

import httpx
import pytest

from vibesoar_api.breaches.store import BreachStore
from vibesoar_api.compliance.privacy import breach_records
from vibesoar_contracts.breaches import BreachApprovalStatus, BreachDraft, BreachNotice

from . import helpers as h
from .conftest import Caller

EU_CONTENT = h.content(
    dataCategories=["contact", "account_financial"],
    subjectCategories=["clients"],
    subjectJurisdictions=["LU"],
    likelihood="medium",
    severity="high",
    riskRating="high",
    rationaleMd="Client correspondence was exfiltrated at the print provider.",
)
IBAN = "CH93 0076 2011 6238 5295 7"
"""The well-known example IBAN of the Swiss standard (valid checksum, no real account)."""


async def eu_breach(client: httpx.AsyncClient, caller: Caller) -> str:
    """A stand-alone breach of the EU subsidiary, opened and assessed by dpo-eu-1, signed
    off by dpo-eu-2, with the GDPR Art. 33 notification decided as applying."""
    ticket = await h.create(
        client,
        caller,
        by="dpo-eu-1",
        controller="eu-subsidiary",
        parent=None,
        title="Print spool files exfiltrated at the print provider",
    )
    await h.assign(client, caller, ticket, "dpo-eu-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assessed = await h.assess(client, caller, ticket, EU_CONTENT, by="dpo-eu-1")
    assert (await h.ask_sign_off(client, caller, assessed, by="dpo-eu-1")).status_code == 200
    signed = await h.decide_sign_off(client, caller, ticket, assessed.sha256, by="dpo-eu-2")
    assert signed.status_code == 200, signed.text
    caller.use("dpo-eu-1")
    decided = await client.put(
        f"/tickets/{ticket}/reporting/gdpr-art33/assessment",
        json={"applies": True, "criteriaMet": ["controller-eu", "risk"], "rationale": "Risk."},
    )
    assert decided.status_code == 200, decided.text
    return ticket


def notification(caller: Caller) -> dict[str, object]:
    return {
        "ruleId": "notification",
        "submittedAt": (caller.now - timedelta(minutes=1)).isoformat(),
        "authorityReference": "CNPD-DEMO-0001",
    }


async def test_the_breach_store_answers_the_compliance_seam() -> None:
    assert isinstance(breach_records(), BreachStore)


async def test_a_gdpr_art33_submission_without_an_approved_draft_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await eu_breach(client, caller)
    path = f"/tickets/{ticket}/reporting/gdpr-art33/submissions"
    refused = await client.post(path, json=notification(caller))
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "draft_not_approved"

    created = await h.draft(
        client, caller, ticket, regime="gdpr-art33", rule="notification", by="dpo-eu-1"
    )
    assert created.status_code == 201, created.text
    found = BreachDraft.model_validate(created.json())
    assert found.status is BreachApprovalStatus.PENDING
    caller.use("dpo-eu-1")
    still = await client.post(path, json=notification(caller))
    assert still.json()["details"]["reason"] == "draft_not_approved", "a pending draft"

    other = await h.draft(
        client, caller, ticket, regime="gdpr-art33", rule="follow_up", by="dpo-eu-1"
    )
    other_found = BreachDraft.model_validate(other.json())
    assert (await h.decide_draft(client, caller, other_found, by="dpo-eu-2")).status_code == 200
    caller.use("dpo-eu-1")
    wrong_rule = await client.post(path, json=notification(caller))
    assert wrong_rule.json()["details"]["reason"] == "draft_not_approved", "another rule"

    approved = await h.decide_draft(client, caller, found, by="dpo-eu-2")
    assert approved.status_code == 200, approved.text
    caller.use("dpo-eu-1")
    accepted = await client.post(path, json=notification(caller))
    assert accepted.status_code == 201, accepted.text


async def test_a_submission_dated_before_its_drafts_approval_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """AN-090: what was sent was approved first. A submission dated before the draft's
    approval (beyond the five minutes a time given to the minute may differ) is refused,
    so a late notification is never recorded as on time by backdating it; a submission
    dated before the breach's awareness too."""
    ticket = await eu_breach(client, caller)
    path = f"/tickets/{ticket}/reporting/gdpr-art33/submissions"
    created = await h.draft(
        client, caller, ticket, regime="gdpr-art33", rule="notification", by="dpo-eu-1"
    )
    found = BreachDraft.model_validate(created.json())
    opened = caller.now
    caller.now = opened + timedelta(hours=2)
    assert (await h.decide_draft(client, caller, found, by="dpo-eu-2")).status_code == 200
    caller.use("dpo-eu-1")
    early = {**notification(caller), "submittedAt": (opened + timedelta(hours=1)).isoformat()}
    refused = await client.post(path, json=early)
    assert refused.status_code == 422, refused.text
    assert refused.json()["details"] == {
        "field": "submittedAt",
        "reason": "submitted_before_approval",
    }
    before = {**notification(caller), "submittedAt": (opened - timedelta(days=1)).isoformat()}
    refused = await client.post(path, json=before)
    assert refused.status_code == 422, refused.text
    assert refused.json()["details"] == {
        "field": "submittedAt",
        "reason": "submitted_before_awareness",
    }
    accepted = await client.post(path, json=notification(caller))
    assert accepted.status_code == 201, accepted.text


async def test_the_author_never_approves_their_draft(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    found = BreachDraft.model_validate((await h.draft(client, caller, signed.ticket_id)).json())
    refused = await h.decide_draft(client, caller, found, by="dpo-ch-1")
    assert refused.status_code == 403, refused.text
    assert refused.json()["details"]["reason"] == "self_approval"


async def test_a_draft_is_stored_with_its_hash_and_e_mail_addresses_removed(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    response = await h.draft(
        client,
        caller,
        signed.ticket_id,
        text="Ask jana.meier@bank.example for the mailbox audit; 350 persons concerned.",
    )
    assert response.status_code == 201, response.text
    found = BreachDraft.model_validate(response.json())
    assert found.cid_removed is True
    assert "jana.meier@bank.example" not in found.text_md
    assert "[removed]" in found.text_md
    assert len(found.sha256) == 64


@pytest.mark.parametrize(
    "value", [IBAN, "4111 1111 1111 1111", "756.1234.5678.97"], ids=["iban", "card", "ahv"]
)
async def test_a_draft_with_a_cid_pattern_is_refused(
    client: httpx.AsyncClient, caller: Caller, value: str
) -> None:
    signed = await h.signed_off_breach(client, caller)
    refused = await h.draft(client, caller, signed.ticket_id, text=f"Affected account {value}.")
    assert refused.status_code == 422, refused.text
    assert refused.json()["details"]["reason"] == "cid_pattern_remains"


async def test_a_draft_written_before_a_later_revision_lapses(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    found = BreachDraft.model_validate((await h.draft(client, caller, signed.ticket_id)).json())
    await h.assess(client, caller, signed.ticket_id, h.content(riskRating="risk"), base=1)
    refused = await h.decide_draft(client, caller, found)
    assert refused.status_code == 409
    assert refused.json()["details"]["reason"] == "draft_lapsed"


async def test_a_notice_without_a_required_section_is_never_approved(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    sections = {k: v for k, v in h.SECTIONS.items() if k != "contact"}
    found = await h.notice(client, caller, signed.ticket_id, sections=sections)
    assert found.status is BreachApprovalStatus.PENDING
    refused = await h.decide_notice(client, caller, found)
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"] == {
        "reason": "notice_section_missing",
        "missingSections": ["contact"],
    }
    rejected = await h.decide_notice(client, caller, found, decision="reject")
    assert rejected.status_code == 200, rejected.text
    assert BreachNotice.model_validate(rejected.json()).status is BreachApprovalStatus.REJECTED


async def test_a_notice_is_recorded_as_sent_once_approved_and_only_once(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    found = await h.notice(client, caller, signed.ticket_id)
    early = await h.sent(client, caller, found, caller.now)
    assert early.status_code == 409
    assert early.json()["details"]["reason"] == "notice_not_approved"
    assert (await h.decide_notice(client, caller, found, by="dpo-ch-1")).status_code == 403
    assert (await h.decide_notice(client, caller, found)).status_code == 200
    future = await h.sent(client, caller, found, caller.now + timedelta(hours=1))
    assert future.status_code == 422
    recorded = await h.sent(client, caller, found, caller.now)
    assert recorded.status_code == 200, recorded.text
    result = BreachNotice.model_validate(recorded.json())
    assert result.sent is not None
    assert (result.sent.recipient_count, result.confirmed_by) == (350, "dpo-ch-1")
    again = await h.sent(client, caller, found, caller.now)
    assert again.json()["details"]["reason"] == "notice_already_sent"


async def test_a_notice_section_with_a_cid_pattern_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    caller.use("dpo-ch-1")
    response = await client.post(
        f"/breaches/{signed.ticket_id}/notices",
        json={
            "templateId": "letter",
            "sections": [{"section": "breach_type", "textMd": f"Your account {IBAN}."}],
        },
    )
    assert response.status_code == 422, response.text
    assert response.json()["details"]["reason"] == "cid_pattern_remains"
