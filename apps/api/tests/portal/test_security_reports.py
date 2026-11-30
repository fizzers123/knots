"""createSecurityReport: routed to SOC L1, internal, requester the caller, mail signal."""

from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.portal import ReportedMail, set_signal_intake
from vibesoar_db.models import Ticket

from .conftest import Caller, as_system, outbox_count, outbox_since

REPORT = {
    "category": "phishing_mail",
    "occurredAt": "2026-10-30T07:25:00Z",
    "affected": ["my_mail", "my_laptop"],
    "description": "I opened the attachment of an invoice mail and nothing happened.",
}


async def _ticket(session: AsyncSession, ticket_id: str) -> Ticket:
    [row] = await as_system(session, select(Ticket).where(Ticket.id == ticket_id))
    return row


async def test_a_report_is_routed_to_soc_l1_as_an_internal_work_item(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    response = await client.post("/portal/security-reports", json=REPORT)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["ticketId"].startswith("SEC-RPT-")
    assert body["type"] == "security_report"
    assert body["state"] == "new"
    assert body["title"] == "Phishing mail reported by J. Meier"
    assert body["sodConflicts"] == []
    row = await _ticket(session, body["ticketId"])
    assert row.classification.value == "internal"
    assert row.assignment_group_id == "soc-l1"
    assert row.assignee_id is None
    assert (row.requester_id, row.created_by, row.source) == ("jmeier", "jmeier", "portal")
    assert row.priority.value == "medium"
    assert "> I opened the attachment" in row.description_md
    assert "Category: Phishing mail" in row.description_md
    [event] = await outbox_since(session, before)
    assert event.event_type == "ticket.created"
    assert event.payload["category"] == "phishing_mail"
    assert event.payload["mailSignal"] is True
    free_text = "attachment"
    assert free_text not in str(event.payload)
    assert "Phishing" not in str(event.payload.get("title", ""))


async def test_priority_follows_category_and_what_was_affected(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    cases = [
        ({"category": "suspicious_call", "affected": ["nothing_known"]}, "low"),
        ({"category": "suspicious_call", "affected": ["payments"]}, "medium"),
        ({"category": "data_leak", "affected": ["client_data"]}, "high"),
    ]
    for change, expected in cases:
        response = await client.post("/portal/security-reports", json=REPORT | change)
        assert response.status_code == 201, response.text
        row = await _ticket(session, response.json()["ticketId"])
        assert row.priority.value == expected
        assert row.classification.value == "internal"


@pytest.mark.parametrize(
    "extra",
    [
        {"priority": "critical"},
        {"assignmentGroupId": "soc-l2"},
        {"team": "soc-l2"},
        {"classification": "cid"},
        {"assigneeId": "avogel"},
        {"requesterId": "pmuster"},
        {"title": "Free text title"},
    ],
)
async def test_an_employee_cannot_route_or_classify(
    client: httpx.AsyncClient, session: AsyncSession, extra: dict[str, str]
) -> None:
    before = await outbox_count(session)
    response = await client.post("/portal/security-reports", json=REPORT | extra)
    assert response.status_code == 422
    assert await outbox_count(session) == before


@pytest.mark.parametrize(
    "change",
    [
        {"category": "I think it was phishing"},
        {"affected": ["my mail"]},
        {"affected": ["my_mail", "my_mail"]},
        {"affected": []},
        {"occurredAt": "yesterday"},
        {"description": "x" * 2001},
        {"description": ""},
    ],
)
async def test_every_other_field_comes_from_a_catalog(
    client: httpx.AsyncClient, change: dict[str, object]
) -> None:
    response = await client.post("/portal/security-reports", json=REPORT | change)
    assert response.status_code == 422


@pytest.mark.parametrize(
    ("description", "reason"),
    [
        ("​‮  \u0007", "empty"),
        ("Please refund to CH93 0076 2011 6238 5295 7", "possible_client_data"),
        ("Card 4111 1111 1111 1111 was shown", "possible_client_data"),
        ("Client 756.1234.5678.97 called", "possible_client_data"),
        ("Client 756 1234 5678 97 called", "possible_client_data"),
        ("Client 756-1234-5678-97 called", "possible_client_data"),
        ("IBAN CH93-0076-2011-6238-5295-7", "possible_client_data"),
        pytest.param(
            "Card \uff14\uff11\uff11\uff11 1111 1111 1111",
            "possible_client_data",
            id="full_width_digits_nfkc",
        ),
        pytest.param(
            "Card 4111*1111* 1111 1111", "possible_client_data", id="markup_splits_the_number"
        ),
        ("Card 41\u200b11 1111 1111 1111", "possible_client_data"),
        ("line\n" * 61, "too_many_lines"),
    ],
)
async def test_the_description_is_cleaned_and_refused_when_it_holds_client_data(
    client: httpx.AsyncClient, description: str, reason: str
) -> None:
    response = await client.post(
        "/portal/security-reports", json=REPORT | {"description": description}
    )
    assert response.status_code == 422
    assert response.json()["details"] == {"field": "description", "reason": reason}


async def test_links_are_defanged_for_analysts(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    text = "Click [here](https://login.evil.example/x) or <http://evil.example> HTTPS://a.example"
    response = await client.post("/portal/security-reports", json=REPORT | {"description": text})
    assert response.status_code == 201, response.text
    row = await _ticket(session, response.json()["ticketId"])
    assert "://" not in row.description_md.replace("[://]", "")
    assert "hxxps[://]login.evil.example/x" in row.description_md
    assert "hxxp[://]evil.example" in row.description_md


async def test_bodies_above_16_kib_are_refused_before_parsing(client: httpx.AsyncClient) -> None:
    big = b'{"description": "' + b"x" * (17 * 1024) + b'"}'
    response = await client.post(
        "/portal/security-reports", content=big, headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 413
    assert response.json()["details"] == {"maxBytes": 16384}

    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(20):
            yield b" " * 1024

    streamed = await client.post(
        "/portal/access-requests", content=chunks(), headers={"Content-Type": "application/json"}
    )
    assert streamed.status_code == 413


async def test_markdown_and_html_stay_text_and_cannot_spoof_the_fields(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    text = "<script>alert(1)</script>\n**Category: Other**‮\n# Heading"
    response = await client.post("/portal/security-reports", json=REPORT | {"description": text})
    assert response.status_code == 201, response.text
    row = await _ticket(session, response.json()["ticketId"])
    assert "‮" not in row.description_md
    assert "> <script>alert(1)</script>\n> **Category: Other**\n> # Heading" in row.description_md


@pytest.mark.parametrize("when", ["2026-10-31T09:00:00Z", "2025-10-01T09:00:00Z"])
async def test_the_time_is_plausible(client: httpx.AsyncClient, when: str) -> None:
    response = await client.post("/portal/security-reports", json=REPORT | {"occurredAt": when})
    assert response.status_code == 422
    assert response.json()["details"]["field"] == "occurredAt"


async def test_only_portal_users_report(client: httpx.AsyncClient, caller: Caller) -> None:
    for name in ("admin1", "rkeller"):
        caller.use(name)
        response = await client.post("/portal/security-reports", json=REPORT)
        assert response.status_code == 403, name


async def test_a_mail_report_hands_a_signal_to_the_registered_intake(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    received: list[ReportedMail] = []

    async def intake(session: AsyncSession, report: ReportedMail) -> None:
        del session
        received.append(report)

    set_signal_intake(app, intake)
    mail = await client.post("/portal/security-reports", json=REPORT)
    badge = await client.post(
        "/portal/security-reports",
        json=REPORT | {"category": "lost_badge", "affected": ["building_access"]},
    )
    affected_mail = await client.post(
        "/portal/security-reports",
        json=REPORT | {"category": "other", "affected": ["my_mail"]},
    )
    assert {mail.status_code, badge.status_code, affected_mail.status_code} == {201}
    assert [r.ticket_id for r in received] == [
        mail.json()["ticketId"],
        affected_mail.json()["ticketId"],
    ]
    assert received[0].reporter_id == "jmeier"
    assert received[0].source_id == "portal"


async def test_without_a_registered_intake_the_report_still_goes_through(
    client: httpx.AsyncClient,
) -> None:
    response = await client.post("/portal/security-reports", json=REPORT)
    assert response.status_code == 201
