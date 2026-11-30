"""AN-013 acceptance: a breach closes only with complete documentation (ADR 0028 PD4),
every applicable clock met or done, every notice sent or decided (PD1).

The documentation parts are tested one by one through the closure check itself: a
sign-off is never asked for an incomplete assessment (``test_sign_off``), so no breach
can stand signed off with a part missing.
"""

from datetime import timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.breaches.records import load_breach
from vibesoar_api.breaches.workflow import closure_blockers
from vibesoar_api.compliance.catalog import get_catalog
from vibesoar_contracts.breaches import BreachAssessmentContent, BreachDraft, DocumentationPart

from . import helpers as h
from .conftest import PRINCIPALS, Caller

PART_FIELD: dict[DocumentationPart, dict[str, object]] = {
    DocumentationPart.BREACH_TYPES: {"breachTypes": []},
    DocumentationPart.DATA_CATEGORIES: {"dataCategories": []},
    DocumentationPart.SUBJECT_CATEGORIES: {"subjectCategories": []},
    DocumentationPart.SUBJECTS_APPROX: {"subjectsApprox": None},
    DocumentationPart.RECORDS_APPROX: {"recordsApprox": None},
    DocumentationPart.CONSEQUENCES: {"consequencesMd": ""},
    DocumentationPart.RISK_RATING: {"riskRating": None},
    DocumentationPart.MEASURES: {"measuresMd": ""},
}


@pytest.mark.parametrize("part", list(PART_FIELD), ids=[p.value for p in PART_FIELD])
async def test_a_breach_never_closes_with_a_part_of_its_documentation_missing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, part: DocumentationPart
) -> None:
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    await h.assess(client, caller, ticket, h.content(**PART_FIELD[part]))
    breach = await load_breach(session, PRINCIPALS["dpo-ch-1"], ticket, caller.now)
    blocker = await closure_blockers(session, breach, get_catalog())
    assert blocker is not None
    assert blocker.details == {"reason": "documentation_incomplete", "missingParts": [part.value]}


def test_the_rationale_is_always_part_of_the_documentation() -> None:
    """The ninth part: the contract refuses an assessment without a rationale at all."""
    assert DocumentationPart.RATIONALE not in PART_FIELD
    with pytest.raises(ValueError, match="rationale"):
        BreachAssessmentContent.model_validate({"rationaleMd": ""})


async def decide(client: httpx.AsyncClient, ticket: str, regime: str, criteria: list[str]) -> None:
    response = await client.put(
        f"/tickets/{ticket}/reporting/{regime}/assessment",
        json={"applies": bool(criteria), "criteriaMet": criteria, "rationale": "Decided."},
    )
    assert response.status_code == 200, response.text


async def fadp_reported(
    client: httpx.AsyncClient, caller: Caller, information: dict[str, object]
) -> str:
    """A CH breach, signed off, the FADP report submitted, notifying. ``information``: the
    assessment's decision on informing the data subjects."""
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assessed = await h.assess(client, caller, ticket, h.content(**information))
    assert (await h.ask_sign_off(client, caller, assessed)).status_code == 200
    assert (await h.decide_sign_off(client, caller, ticket, assessed.sha256)).status_code == 200
    caller.use("dpo-ch-1")
    await decide(client, ticket, "fadp-art24", ["controller-ch", "high-risk"])
    await decide(client, ticket, "gdpr-art33", [])
    await decide(client, ticket, "gdpr-art34", [])
    created = await h.draft(client, caller, ticket)
    assert created.status_code == 201, created.text
    found = BreachDraft.model_validate(created.json())
    assert (await h.decide_draft(client, caller, found)).status_code == 200
    caller.use("dpo-ch-1")
    assert (await h.transition(client, ticket, "notifying")).status_code == 200
    submitted = await client.post(
        f"/tickets/{ticket}/reporting/fadp-art24/submissions",
        json={
            "ruleId": "report",
            "submittedAt": (caller.now - timedelta(minutes=5)).isoformat(),
            "authorityReference": "FDPIC-DEMO-0042",
        },
    )
    assert submitted.status_code == 201, submitted.text
    return ticket


@pytest.mark.parametrize(
    "information",
    [
        {"subjectInformationNeeded": "no"},
        {
            "subjectInformationNeeded": "dispensed",
            "subjectInformationGround": "public_announcement",
        },
    ],
    ids=["not_needed", "dispensed"],
)
async def test_a_documented_dispensation_counts_for_the_subject_clock(
    client: httpx.AsyncClient, caller: Caller, information: dict[str, object]
) -> None:
    """AN-011 lets the FADP ``subjects`` clock run when no notice is needed: the signed-off
    dispensation is what is done for it."""
    ticket = await fadp_reported(client, caller, information)
    closed = await h.transition(client, ticket, "closed")
    assert closed.status_code == 200, closed.text


async def test_without_a_dispensation_the_subject_clock_needs_the_notice(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await fadp_reported(client, caller, {"subjectInformationNeeded": "yes"})
    refused = await h.transition(client, ticket, "closed")
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"] == {
        "reason": "deadline_open",
        "deadlines": ["fadp-art24:subjects"],
    }
    letter = await h.notice(client, caller, ticket)
    assert (await h.decide_notice(client, caller, letter)).status_code == 200
    caller.use("dpo-ch-1")
    unsent = await h.transition(client, ticket, "closed")
    assert unsent.json()["details"]["reason"] == "deadline_open", "approved is not sent"
    assert (await h.sent(client, caller, letter, caller.now)).status_code == 200
    second = await h.notice(client, caller, ticket)
    pending = await h.transition(client, ticket, "closed")
    assert pending.json()["details"] == {"reason": "notice_open", "noticeIds": [second.id]}
    assert (await h.decide_notice(client, caller, second, decision="reject")).status_code == 200
    caller.use("dpo-ch-1")
    assert (await h.transition(client, ticket, "closed")).status_code == 200


async def test_closing_after_the_sign_off_needs_every_regime_decided_and_none_applying(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    ticket = signed.ticket_id
    caller.use("dpo-ch-1")
    undecided = await h.transition(client, ticket, "closed")
    assert undecided.status_code == 409
    assert undecided.json()["details"] == {
        "reason": "obligation_undecided",
        "regimeIds": ["fadp-art24", "gdpr-art33", "gdpr-art34"],
    }
    await decide(client, ticket, "gdpr-art33", [])
    await decide(client, ticket, "gdpr-art34", [])
    await decide(client, ticket, "fadp-art24", ["controller-ch", "high-risk"])
    applies = await h.transition(client, ticket, "closed")
    assert applies.json()["details"]["reason"] == "obligation_applies"
    await decide(client, ticket, "fadp-art24", [])
    nothing = await h.transition(client, ticket, "notifying")
    assert nothing.json()["details"]["reason"] == "no_obligation_applies"
    needs_notice = await h.transition(client, ticket, "closed")
    assert needs_notice.json()["details"]["reason"] == "notice_missing"


async def test_a_closed_breach_stays_as_it_is(client: httpx.AsyncClient, caller: Caller) -> None:
    ticket = await fadp_reported(client, caller, {"subjectInformationNeeded": "no"})
    assert (await h.transition(client, ticket, "closed")).status_code == 200
    caller.use("dpo-ch-1")
    edit = await client.put(
        f"/breaches/{ticket}/assessment", json={"baseRevision": 1, "content": h.COMPLETE}
    )
    assert edit.status_code == 409
    assert edit.json()["details"]["reason"] == "assessment_locked"
    reopen = await h.transition(client, ticket, "notifying")
    assert reopen.status_code == 409
