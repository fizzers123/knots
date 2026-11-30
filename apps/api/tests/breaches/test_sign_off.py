"""AN-013 acceptance: the DPO's sign-off (ADR 0028 PD3, PD7).

Signed only by an ``approver`` of the controller's DPO team through its ``group`` step,
never by the assessor, the breach's creator or requester, an ``approver`` outside the DPO
teams or a member of the other controller's team, and never after a later edit. A mismatch
between the ``rbac`` breach steps and the ``privacy`` controllers refuses every decision.
"""

import httpx

from vibesoar_contracts.breaches import BreachApprovalStatus, BreachAssessment
from vibesoar_policy.active import use_attributes, use_policy

from . import helpers as h
from .conftest import Caller, next_rbac

WRONG_GROUP = (
    (
        "assessment: [{ roles: approver, scope: group, group: dpo-ch }]",
        "assessment: [{ roles: approver, scope: group, group: dpo-eu }]",
    ),
)
"""The CH controller's sign-off step names the EU team: ``breach_steps_mismatch``."""


async def waiting(client: httpx.AsyncClient, caller: Caller) -> BreachAssessment:
    """A CH breach assessed by dpo-ch-1 (revision 1), its sign-off asked."""
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assessed = await h.assess(client, caller, ticket)
    asked = await h.ask_sign_off(client, caller, assessed)
    assert asked.status_code == 200, asked.text
    found = BreachAssessment.model_validate(asked.json())
    assert found.sign_off is not None
    assert found.sign_off.status is BreachApprovalStatus.PENDING
    return found


async def test_the_dpo_team_signs_off_and_the_breach_is_signed_off(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    found = await waiting(client, caller)
    signed = await h.decide_sign_off(client, caller, found.ticket_id, found.sha256)
    assert signed.status_code == 200, signed.text
    result = BreachAssessment.model_validate(signed.json())
    assert result.sign_off is not None
    assert result.sign_off.status is BreachApprovalStatus.APPROVED
    assert result.sign_off.decided_by == "dpo-ch-2"
    assert (await client.get(f"/tickets/{found.ticket_id}")).json()["state"] == "signed_off"


async def test_the_assessor_never_signs_off(client: httpx.AsyncClient, caller: Caller) -> None:
    found = await waiting(client, caller)
    refused = await h.decide_sign_off(client, caller, found.ticket_id, found.sha256, by="dpo-ch-1")
    assert refused.status_code == 403, refused.text
    assert refused.json()["details"]["reason"] == "self_approval"


async def test_the_other_controllers_team_never_signs_off(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    found = await waiting(client, caller)
    refused = await h.decide_sign_off(client, caller, found.ticket_id, found.sha256, by="dpo-eu-1")
    assert refused.status_code == 404, "the EU team does not even read a CH breach"


async def test_an_approver_outside_the_dpo_teams_never_signs_off(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    found = await waiting(client, caller)
    refused = await h.decide_sign_off(client, caller, found.ticket_id, found.sha256, by="sbrunner")
    assert refused.status_code == 404, refused.text


async def test_the_breachs_creator_never_signs_off(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await h.create(client, caller, by="dpo-ch-2", parent=None)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assessed = await h.assess(client, caller, ticket)
    assert (await h.ask_sign_off(client, caller, assessed)).status_code == 200
    refused = await h.decide_sign_off(client, caller, ticket, assessed.sha256, by="dpo-ch-2")
    assert refused.status_code == 403, refused.text
    assert refused.json()["details"]["reason"] == "self_approval"
    signed = await h.decide_sign_off(client, caller, ticket, assessed.sha256, by="dpo-ch-3")
    assert signed.status_code == 200, signed.text


async def test_a_sign_off_after_a_later_edit_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    found = await waiting(client, caller)
    edited = await h.assess(
        client,
        caller,
        found.ticket_id,
        h.content(measuresMd="Sessions revoked, passwords reset, suppliers and clients warned."),
        by="dpo-ch-3",
        base=1,
    )
    assert edited.revision == 2
    assert edited.sign_off is not None
    assert edited.sign_off.status is BreachApprovalStatus.LAPSED
    refused = await h.decide_sign_off(client, caller, found.ticket_id, found.sha256)
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "sign_off_lapsed"
    stale = await h.decide_sign_off(client, caller, found.ticket_id, edited.sha256)
    assert stale.status_code == 409, "revision 2 was never asked to be signed"


async def test_a_mismatch_of_the_rbac_steps_refuses_every_decision(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    found = await waiting(client, caller)
    wrong = next_rbac(WRONG_GROUP)
    with use_policy(wrong.policy), use_attributes(wrong.attributes):
        refused = await h.decide_sign_off(client, caller, found.ticket_id, found.sha256)
        for by in ("dpo-ch-2", "dpo-ch-3", "dpo-eu-1", "dpo-eu-2"):
            again = await h.decide_sign_off(client, caller, found.ticket_id, found.sha256, by=by)
            assert again.status_code in {404, 409}, (by, again.text)
            if again.status_code == 409:
                assert again.json()["details"]["reason"] == "breach_steps_mismatch", by
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "breach_steps_mismatch"
    caller.use("dpo-ch-1")
    assert (await client.get(f"/tickets/{found.ticket_id}")).json()["state"] == "assessing"


async def test_a_rejection_keeps_the_breach_assessing_and_ends_the_request(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    found = await waiting(client, caller)
    rejected = await h.decide_sign_off(
        client, caller, found.ticket_id, found.sha256, decision="reject", note="Count unclear."
    )
    assert rejected.status_code == 200, rejected.text
    result = BreachAssessment.model_validate(rejected.json())
    assert result.sign_off is not None
    assert result.sign_off.status is BreachApprovalStatus.REJECTED
    assert (await client.get(f"/tickets/{found.ticket_id}")).json()["state"] == "assessing"
    again = await h.ask_sign_off(client, caller, result)
    assert again.status_code == 409
    assert again.json()["details"]["reason"] == "revision_already_decided"


async def test_only_the_sign_off_moves_a_breach_to_signed_off(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    found = await waiting(client, caller)
    caller.use("dpo-ch-1")
    refused = await h.transition(client, found.ticket_id, "signed_off")
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "sign_off_required"


async def test_assessing_needs_an_assignee(client: httpx.AsyncClient, caller: Caller) -> None:
    ticket = await h.create(client, caller)
    caller.use("dpo-ch-1")
    refused = await h.transition(client, ticket, "assessing")
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "assignee_required"


async def test_an_incomplete_assessment_is_never_asked_to_be_signed(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    partial = await h.assess(client, caller, ticket, h.content(measuresMd=None, likelihood=None))
    refused = await h.ask_sign_off(client, caller, partial)
    assert refused.status_code == 409
    details = refused.json()["details"]
    assert (details["reason"], details["missingParts"], details["missingFields"]) == (
        "assessment_incomplete",
        ["measures"],
        ["likelihood"],
    )


async def test_an_edit_after_the_sign_off_returns_the_breach_to_assessing(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    edited = await h.assess(
        client, caller, signed.ticket_id, h.content(riskRating="risk"), by="dpo-ch-3", base=1
    )
    assert edited.sign_off is not None
    assert edited.sign_off.status is BreachApprovalStatus.LAPSED
    assert (await client.get(f"/tickets/{signed.ticket_id}")).json()["state"] == "assessing"
