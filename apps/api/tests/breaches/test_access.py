"""AN-013 acceptance: who sees what (NFR-04, ADR 0028 PD4, PD7).

``platform_admin`` gets 404 on every breach route; ``auditor`` reads the assessment and the
register and gets 403 on every write. Under the shipped ``rbac`` version nobody reads or
opens a breach (deny by default until the version naming ``data_breach`` is promoted).
"""

from collections.abc import Mapping
from dataclasses import dataclass

import httpx
import pytest

from vibesoar_contracts.breaches import BreachDraft
from vibesoar_policy.active import use_policy
from vibesoar_policy.baseline import BASELINE

from . import helpers as h
from .conftest import DISCOVERED, Caller


@dataclass(frozen=True)
class Call:
    operation: str
    method: str
    path: str
    body: Mapping[str, object] | None = None


async def a_breach_with_everything_pending(
    client: httpx.AsyncClient, caller: Caller
) -> tuple[str, str, str, str]:
    """A CH breach, signed off, with a pending draft and a pending notice, and a second
    breach waiting for its sign-off. Returns (signed, draft id, notice id, waiting)."""
    signed = await h.signed_off_breach(client, caller)
    found = BreachDraft.model_validate((await h.draft(client, caller, signed.ticket_id)).json())
    notice = await h.notice(client, caller, signed.ticket_id)
    waiting = await h.create(client, caller)
    await h.assign(client, caller, waiting, "dpo-ch-1")
    assert (await h.transition(client, waiting, "assessing")).status_code == 200
    assessed = await h.assess(client, caller, waiting)
    assert (await h.ask_sign_off(client, caller, assessed)).status_code == 200
    return signed.ticket_id, found.id, notice.id, waiting


def writes(ticket: str, draft: str, notice: str, waiting: str, sha: str) -> list[Call]:
    decision = {"decision": "approve", "sha256": sha}
    return [
        Call(
            "createBreach",
            "POST",
            "/breaches",
            {
                "controllerId": "example-privatbank-ag",
                "title": "A further breach",
                "discoveredAt": h.AWARE.isoformat(),
                "discoveredRationale": "Reported by the service desk.",
            },
        ),
        Call(
            "correctBreachDiscoveredAt",
            "PUT",
            f"/breaches/{ticket}/discovered-at",
            {
                "discoveredAt": DISCOVERED.isoformat(),
                "reason": "The first mail of the analyst came earlier.",
            },
        ),
        Call(
            "decideBreachDiscoveredAt",
            "POST",
            f"/breaches/{ticket}/discovered-at/decision",
            decision,
        ),
        Call(
            "updateBreachAssessment",
            "PUT",
            f"/breaches/{waiting}/assessment",
            {"baseRevision": 1, "content": h.COMPLETE},
        ),
        Call(
            "requestBreachSignOff",
            "POST",
            f"/breaches/{waiting}/sign-off",
            {"revision": 1, "sha256": sha},
        ),
        Call("decideBreachSignOff", "POST", f"/breaches/{waiting}/sign-off/decision", decision),
        Call(
            "createBreachDraft",
            "POST",
            f"/breaches/{ticket}/drafts",
            {"regimeId": "fadp-art24", "ruleId": "report", "textMd": "A draft."},
        ),
        Call("decideBreachDraft", "POST", f"/breaches/{ticket}/drafts/{draft}/decision", decision),
        Call(
            "createBreachNotice",
            "POST",
            f"/breaches/{ticket}/notices",
            {"templateId": "letter", "sections": [{"section": "contact", "textMd": "The DPO."}]},
        ),
        Call(
            "decideBreachNotice", "POST", f"/breaches/{ticket}/notices/{notice}/decision", decision
        ),
        Call(
            "recordBreachNoticeSent",
            "POST",
            f"/breaches/{ticket}/notices/{notice}/sent",
            {
                "channel": "letter",
                "recipientCount": 3,
                "sentAt": h.AWARE.isoformat(),
                "mailingReference": "MAIL-DEMO-1",
            },
        ),
    ]


def reads(ticket: str) -> list[Call]:
    return [
        Call("getBreachAssessment", "GET", f"/breaches/{ticket}/assessment"),
        Call("getBreachDiscovery", "GET", f"/breaches/{ticket}/discovered-at"),
        Call("listBreachDrafts", "GET", f"/breaches/{ticket}/drafts"),
        Call("listBreachNotices", "GET", f"/breaches/{ticket}/notices"),
        Call("listBreachRegister", "GET", "/breaches/register"),
        Call("getBreachVocabularies", "GET", "/breaches/vocabularies"),
        Call("exportBreachRegister", "GET", "/breaches/register/export?format=csv"),
    ]


async def call(client: httpx.AsyncClient, item: Call) -> httpx.Response:
    return await client.request(item.method, item.path, json=item.body)


async def every_call(client: httpx.AsyncClient, caller: Caller) -> list[Call]:
    ticket, draft, notice, waiting = await a_breach_with_everything_pending(client, caller)
    caller.use("dpo-ch-1")
    sha = (await client.get(f"/breaches/{waiting}/assessment")).json()["sha256"]
    return reads(ticket) + writes(ticket, draft, notice, waiting, sha)


async def test_platform_admin_gets_404_on_every_breach_route(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    calls = await every_call(client, caller)
    assert len({c.operation for c in calls}) == 18
    caller.use("tadmin")
    for item in calls:
        response = await call(client, item)
        assert response.status_code == 404, (item.operation, response.text)


async def test_the_auditor_reads_and_gets_403_on_every_write(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    calls = await every_call(client, caller)
    caller.use("aweber")
    read_calls = reads(calls[0].path.split("/")[2])
    for item in read_calls:
        response = await call(client, item)
        assert response.status_code == 200, (item.operation, response.text)
    for item in calls[len(read_calls) :]:
        response = await call(client, item)
        assert response.status_code == 403, (item.operation, response.text)


async def test_another_teams_approver_and_the_soc_see_no_assessment_draft_or_notice(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    for name in ("dpo-eu-1", "sbrunner", "lmeier"):
        caller.use(name)
        for tail in ("assessment", "drafts", "notices"):
            response = await client.get(f"/breaches/{signed.ticket_id}/{tail}")
            assert response.status_code == 404, (name, tail)


@pytest.mark.parametrize("name", ["rkeller", "dpo-ch-1", "aweber"])
async def test_under_the_shipped_rbac_nobody_reads_or_opens_a_breach(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    signed = await h.signed_off_breach(client, caller)
    caller.use(name)
    with use_policy(BASELINE):
        read = await client.get(f"/breaches/{signed.ticket_id}/assessment")
        register = await client.get("/breaches/register")
        opened = await client.post(
            "/breaches",
            json={
                "controllerId": "example-privatbank-ag",
                "parentId": "SEC-INC-48213",
                "title": "A breach",
                "discoveredAt": h.AWARE.isoformat(),
                "discoveredRationale": "Seen.",
            },
        )
    assert (read.status_code, register.status_code) == (404, 404), name
    assert opened.status_code in {403, 404}, (name, opened.text)
