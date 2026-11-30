"""Acceptance: the draft for SEC-INC-48213 has IOCs, root cause and measures, and no CID."""

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.compliance import ReportDraft

from .conftest import CID_INCIDENT, FW_REQ, INCIDENT, Caller, outbox_count, outbox_since

IOCS = (
    "203.0.113.47",
    "update-check.example",
    "invoices-portal.example",
    "billing@invoices-portal.example",
    "e4a92c7f1b5d3086a2e4c9f71b5d3a08e6c2a4f9d1b7e305c8a2e6f4d0b9c713",
    "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261",
)
CID_ENTITY_IN_THE_GRAPH = (
    "Example Muster",
    "CL-000-0042",
    "Mandate files",
    "fs-zh01-mandates",
)
"""Visible to skaufmann, who is cleared for CID."""
PEOPLE_NAMES_LOGINS_ADDRESSES_AND_DIRECTORY_IDS = (
    "Julia Meier",
    "Marco Steiner",
    "jmeier",
    "msteiner",
    "@privatbank.example",
    "S-1-5-21",
    "CN=",
)
NOT_ALLOWED = (*CID_ENTITY_IN_THE_GRAPH, *PEOPLE_NAMES_LOGINS_ADDRESSES_AND_DIRECTORY_IDS)


async def draft(
    client: httpx.AsyncClient, rule: str = "initial", ticket: str = INCIDENT, regime: str = "finma"
) -> httpx.Response:
    return await client.post(f"/tickets/{ticket}/reporting/{regime}/drafts", json={"ruleId": rule})


@pytest.mark.parametrize("who", ["rkeller", "skaufmann"])
async def test_draft_for_sec_inc_48213(client: httpx.AsyncClient, caller: Caller, who: str) -> None:
    caller.use(who)
    response = await draft(client)
    assert response.status_code == 200, response.text
    result = ReportDraft.model_validate(response.json())
    assert result.rule_id == "initial"
    assert result.cid_removed
    text = result.text_md
    for ioc in IOCS:
        assert ioc in text, ioc
    root_cause = text.split("## Root cause", 1)[1].split("## Measures taken", 1)[0]
    assert "phishing mail" in root_cause
    assert "CVE-2025-0411" in root_cause
    assert "fixed in version 24.09" in root_cause
    measures = text.split("## Measures taken", 1)[1]
    assert "Device isolated by EDR: LAPTOP-ZH-0412" in measures
    assert "Endpoint isolate on LAPTOP-ZH-0412" in measures
    assert "Firewall block ioc on 203.0.113.47 (waiting for approval)" in measures
    for value in NOT_ALLOWED:
        assert value.lower() not in text.lower(), value
    assert "Decision support, not legal advice." in text
    assert "| Due | 2026-10-28 07:42 UTC |" in text


async def test_draft_emits_one_event_without_the_text(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    assert (await draft(client, rule="full")).status_code == 200
    (event,) = await outbox_since(session, before)
    assert event.event_type == "reporting.draft_created"
    assert event.payload["ruleId"] == "full"
    assert event.payload["cidRemoved"] is True
    assert "textMd" not in event.payload


async def test_draft_of_a_cid_ticket(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("skaufmann")
    response = await draft(client, ticket=CID_INCIDENT)
    assert response.status_code == 200
    text = ReportDraft.model_validate(response.json()).text_md
    assert "[CID removed]" in text
    assert "Client statement sent to the wrong recipient" not in text
    assert "Muster" not in text
    assert "0000-0000" not in text


async def test_draft_errors(client: httpx.AsyncClient, caller: Caller) -> None:
    unknown_rule = await draft(client, rule="final")
    assert unknown_rule.status_code == 422
    assert unknown_rule.json()["details"]["field"] == "ruleId"
    assert (await draft(client, regime="nowhere")).status_code == 404
    extra = await client.post(
        f"/tickets/{INCIDENT}/reporting/finma/drafts", json={"ruleId": "initial", "keepCid": True}
    )
    assert extra.status_code == 422
    caller.use("lmeier")
    assert (await draft(client)).status_code == 404
    assert (await draft(client, ticket=FW_REQ)).status_code == 404, "no regime for requests"
