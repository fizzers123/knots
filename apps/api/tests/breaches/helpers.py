"""Steps of a breach through the API, for the tests (fictional data only)."""

from collections.abc import Mapping
from datetime import datetime, timedelta

import httpx

from vibesoar_contracts.breaches import BreachAssessment, BreachDraft, BreachNotice

from .conftest import DISCOVERED, INCIDENT, PRINCIPALS, Caller

AWARE = DISCOVERED + timedelta(minutes=30)
"""When the Swiss controller became aware (after the incident's discovery)."""

COMPLETE: dict[str, object] = {
    "breachTypes": ["confidentiality"],
    "occurredFrom": "2026-10-26T18:00:00Z",
    "occurredTo": "2026-10-27T07:40:00Z",
    "dataCategories": ["contact", "account_financial", "credentials"],
    "subjectCategories": ["counterparties", "employees"],
    "subjectsApprox": {"min": 300, "max": 400, "estimate": True},
    "recordsApprox": {"min": 800, "max": 1200, "estimate": True},
    "subjectJurisdictions": ["CH"],
    "dataProtected": "none",
    "consequencesMd": "Follow-up phishing and invoice fraud are likely.",
    "likelyHarms": ["fraud", "phishing_follow_up"],
    "measuresMd": "Sessions revoked, passwords reset, suppliers warned.",
    "likelihood": "high",
    "severity": "medium",
    "riskRating": "high",
    "subjectInformationNeeded": "yes",
    "rationaleMd": "Invoices with bank details were readable with the stolen cookies.",
}


def content(**changes: object) -> dict[str, object]:
    found = dict(COMPLETE)
    for key, value in changes.items():
        if value is None:
            found.pop(key, None)
        else:
            found[key] = value
    return found


async def create(
    client: httpx.AsyncClient,
    caller: Caller,
    *,
    by: str = "rkeller",
    controller: str = "example-privatbank-ag",
    parent: str | None = INCIDENT,
    **extra: object,
) -> str:
    caller.use(by)
    body: dict[str, object] = {
        "controllerId": controller,
        "title": "Mailbox reachable with stolen session cookies",
        "discoveredAt": AWARE.isoformat(),
        "discoveredRationale": "The analyst confirmed mailbox access with the stolen cookies.",
        **extra,
    }
    if parent is not None:
        body["parentId"] = parent
    response = await client.post("/breaches", json=body)
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


async def assign(client: httpx.AsyncClient, caller: Caller, ticket: str, to: str) -> None:
    caller.use(to)
    response = await client.post(f"/tickets/{ticket}/assignment", json={"assigneeId": to})
    assert response.status_code == 200, response.text


async def transition(client: httpx.AsyncClient, ticket: str, to_state: str) -> httpx.Response:
    return await client.post(f"/tickets/{ticket}/transitions", json={"toState": to_state})


async def assess(
    client: httpx.AsyncClient,
    caller: Caller,
    ticket: str,
    body: Mapping[str, object] | None = None,
    *,
    by: str = "dpo-ch-1",
    base: int = 0,
) -> BreachAssessment:
    caller.use(by)
    response = await client.put(
        f"/breaches/{ticket}/assessment",
        json={"baseRevision": base, "content": dict(COMPLETE if body is None else body)},
    )
    assert response.status_code == 200, response.text
    return BreachAssessment.model_validate(response.json())


async def ask_sign_off(
    client: httpx.AsyncClient, caller: Caller, assessment: BreachAssessment, *, by: str = "dpo-ch-1"
) -> httpx.Response:
    caller.use(by)
    return await client.post(
        f"/breaches/{assessment.ticket_id}/sign-off",
        json={"revision": assessment.revision, "sha256": assessment.sha256},
    )


async def decide_sign_off(
    client: httpx.AsyncClient,
    caller: Caller,
    ticket: str,
    sha256: str,
    *,
    by: str = "dpo-ch-2",
    decision: str = "approve",
    note: str = "",
) -> httpx.Response:
    caller.use(by)
    return await client.post(
        f"/breaches/{ticket}/sign-off/decision",
        json={"decision": decision, "sha256": sha256, "note": note},
    )


async def signed_off_breach(client: httpx.AsyncClient, caller: Caller) -> BreachAssessment:
    """A CH breach from the incident, assessed by dpo-ch-1 and signed off by dpo-ch-2."""
    ticket = await create(client, caller)
    await assign(client, caller, ticket, "dpo-ch-1")
    assert (await transition(client, ticket, "assessing")).status_code == 200
    assessed = await assess(client, caller, ticket)
    assert (await ask_sign_off(client, caller, assessed)).status_code == 200
    signed = await decide_sign_off(client, caller, ticket, assessed.sha256)
    assert signed.status_code == 200, signed.text
    return BreachAssessment.model_validate(signed.json())


async def draft(
    client: httpx.AsyncClient,
    caller: Caller,
    ticket: str,
    *,
    regime: str = "fadp-art24",
    rule: str = "report",
    text: str = "A credential stealer reached a mailbox; about 350 persons are concerned.",
    by: str = "dpo-ch-1",
) -> httpx.Response:
    caller.use(by)
    return await client.post(
        f"/breaches/{ticket}/drafts", json={"regimeId": regime, "ruleId": rule, "textMd": text}
    )


async def decide_draft(
    client: httpx.AsyncClient,
    caller: Caller,
    found: BreachDraft,
    *,
    by: str = "dpo-ch-2",
    decision: str = "approve",
) -> httpx.Response:
    caller.use(by)
    return await client.post(
        f"/breaches/{found.ticket_id}/drafts/{found.id}/decision",
        json={"decision": decision, "sha256": found.sha256},
    )


SECTIONS = {
    "breach_type": "Contact data and invoices were readable for some hours.",
    "consequences": "You may receive fake invoices or phishing mails.",
    "measures": "We revoked the sessions; please check invoices before paying.",
    "contact": "The data protection officer, dpo office of the bank.",
}


async def notice(
    client: httpx.AsyncClient,
    caller: Caller,
    ticket: str,
    *,
    sections: Mapping[str, str] = SECTIONS,
    by: str = "dpo-ch-1",
) -> BreachNotice:
    caller.use(by)
    response = await client.post(
        f"/breaches/{ticket}/notices",
        json={
            "templateId": "letter",
            "sections": [{"section": k, "textMd": v} for k, v in sections.items()],
        },
    )
    assert response.status_code == 201, response.text
    return BreachNotice.model_validate(response.json())


async def decide_notice(
    client: httpx.AsyncClient,
    caller: Caller,
    found: BreachNotice,
    *,
    by: str = "dpo-ch-2",
    decision: str = "approve",
) -> httpx.Response:
    caller.use(by)
    return await client.post(
        f"/breaches/{found.ticket_id}/notices/{found.id}/decision",
        json={"decision": decision, "sha256": found.sha256},
    )


async def sent(
    client: httpx.AsyncClient,
    caller: Caller,
    found: BreachNotice,
    at: datetime,
    *,
    by: str = "dpo-ch-1",
) -> httpx.Response:
    """``by=""`` keeps the caller as set."""
    if by:
        caller.use(by)
    return await client.post(
        f"/breaches/{found.ticket_id}/notices/{found.id}/sent",
        json={
            "channel": "letter",
            "recipientCount": 350,
            "sentAt": at.isoformat(),
            "mailingReference": "MAIL-DEMO-0042",
        },
    )


__all__ = ["PRINCIPALS"]
