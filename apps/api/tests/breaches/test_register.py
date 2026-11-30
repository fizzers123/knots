"""AN-013: the breach register (ADR 0028 PD4) and CID on a ``cid`` breach (NFR-07).

Every breach is in it, reported or not; each DPO team sees its own controller's breaches,
the auditor every breach. On a ``cid`` breach only the controller's DPO team with ``cid``
clearance reveals the CID (AN-046, ``revealByTicketType``, ``test_cid_reveal.py``). A
member of the team without ``cid`` clearance and the auditor read the title, the
rationale, the free text of the assessment, the sign-off note and the mailing references
masked; the export leaves the rationale out.
"""

import csv
import io
import json

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.breaches import service as breach_service
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.breaches import BreachAssessment, BreachRegisterExport, BreachRiskRating
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db.models import BreachAssessmentRevision
from vibesoar_policy import CID_MASK

from . import helpers as h
from .conftest import Caller, make_principal

RATIONALE = "Statements of named clients were readable at the provider."


def cid_dpo(user_id: str) -> Principal:
    return make_principal(user_id, Role.APPROVER, groups=("dpo-ch",), clearance=Classification.CID)


async def test_each_team_sees_its_own_controllers_breaches_and_the_auditor_all(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ch = await h.create(client, caller)
    eu = await h.create(client, caller, by="dpo-eu-1", controller="eu-subsidiary", parent=None)
    seen: dict[str, set[str]] = {}
    for name in ("dpo-ch-1", "dpo-eu-1", "aweber"):
        caller.use(name)
        response = await client.get("/breaches/register")
        assert response.status_code == 200, response.text
        seen[name] = {i["ticketId"] for i in response.json()["items"]}
    assert seen == {"dpo-ch-1": {ch}, "dpo-eu-1": {eu}, "aweber": {ch, eu}}
    caller.use("aweber")
    only_eu = await client.get("/breaches/register?controllerId=eu-subsidiary")
    assert [i["ticketId"] for i in only_eu.json()["items"]] == [eu]


async def test_an_unassessed_breach_is_in_the_register_with_its_missing_parts(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await h.create(client, caller)
    caller.use("dpo-ch-1")
    (item,) = (await client.get("/breaches/register")).json()["items"]
    assert item["documentationComplete"] is False
    assert "measures" in item["missingParts"]


async def test_the_export_holds_the_register_fields_as_json_lines_and_csv(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    signed = await h.signed_off_breach(client, caller)
    caller.use("aweber")
    lines = (await client.get("/breaches/register/export")).text.splitlines()
    (row,) = [BreachRegisterExport.model_validate(json.loads(line)) for line in lines]
    assert (row.ticket_id, row.signed_off_by, row.documentation_complete) == (
        signed.ticket_id,
        "dpo-ch-2",
        True,
    )
    assert "title" not in json.loads(lines[0])
    text = (await client.get("/breaches/register/export?format=csv")).text
    (record,) = list(csv.DictReader(io.StringIO(text)))
    assert record["ticketId"] == signed.ticket_id
    assert json.loads(record["dataCategories"]) == ["contact", "account_financial", "credentials"]


async def cid_breach(client: httpx.AsyncClient, caller: Caller) -> str:
    """A ``cid`` breach of the CH controller, assessed by one cid-cleared DPO and signed
    off with a note by another."""
    caller.principal = cid_dpo("dpo-ch-2")
    response = await client.post(
        "/breaches",
        json={
            "controllerId": "example-privatbank-ag",
            "title": "Statements of named clients exfiltrated",
            "discoveredAt": h.AWARE.isoformat(),
            "discoveredRationale": "The provider reported it.",
            "classification": "cid",
        },
    )
    assert response.status_code == 201, response.text
    ticket = str(response.json()["id"])
    caller.principal = cid_dpo("dpo-ch-1")
    assigned = await client.post(f"/tickets/{ticket}/assignment", json={"assigneeId": "dpo-ch-1"})
    assert assigned.status_code == 200, assigned.text
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    body = h.content(dataCategories=["contact", "client_identifying"], rationaleMd=RATIONALE)
    saved = await client.put(
        f"/breaches/{ticket}/assessment", json={"baseRevision": 0, "content": body}
    )
    assert saved.status_code == 200, saved.text
    found = BreachAssessment.model_validate(saved.json())
    asked = await client.post(
        f"/breaches/{ticket}/sign-off", json={"revision": 1, "sha256": found.sha256}
    )
    assert asked.status_code == 200, asked.text
    caller.principal = cid_dpo("dpo-ch-3")
    signed = await client.post(
        f"/breaches/{ticket}/sign-off/decision",
        json={"decision": "approve", "sha256": found.sha256, "note": "Checked the client list."},
    )
    assert signed.status_code == 200, signed.text
    return ticket


async def test_on_a_cid_breach_the_team_without_cid_and_the_auditor_read_it_masked(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """AN-046: the cid-cleared DPOs who assessed and signed it off reveal it; the same
    team's members without ``cid`` clearance (``PRINCIPALS``) and the auditor do not. A
    team member without cid clearance reads the breach masked, but the register
    (``breach.register_read`` needs the breach's clearance) leaves it out."""
    ticket = await cid_breach(client, caller)
    for reader in ("dpo-ch-1", "dpo-ch-3", "aweber"):
        caller.use(reader)
        raw = await client.get(f"/breaches/{ticket}/assessment")
        assert raw.status_code == 200, (reader, raw.text)
        assert RATIONALE not in raw.text
        assert "Checked the client list" not in raw.text
        found = BreachAssessment.model_validate(raw.json())
        assert found.content.rationale_md == CID_MASK, reader
        assert found.content.consequences_md == CID_MASK, reader
        assert found.sign_off is not None
        assert found.sign_off.note == CID_MASK
        assert found.content.data_categories == ["contact", "client_identifying"], "not masked"
        register = await client.get("/breaches/register")
        export = (await client.get("/breaches/register/export")).text
        assert RATIONALE not in register.text
        assert RATIONALE not in export
        team_member_without_cid = reader != "aweber"
        if team_member_without_cid:
            assert register.json()["items"] == [], reader
            continue
        (item,) = register.json()["items"]
        assert (item["title"], item.get("rationaleMd")) == (CID_MASK, None), reader
        assert json.loads(export.splitlines()[0])["rationaleMd"] is None


async def test_internal_audit_without_cid_lists_a_cid_breach_masked(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """AN-090 (ADR 0028 PD4): every breach is in the register, and internal audit reads it
    "read only, CID masked". The demo's auditor holds `confidential` only: a `cid` breach
    is listed, and exported, with its free text masked; the DPO team's members without
    `cid` still find it left out (their register needs the breach's clearance)."""
    ticket = await cid_breach(client, caller)
    caller.principal = make_principal("aweber", Role.AUDITOR, clearance=Classification.CONFIDENTIAL)
    register = await client.get("/breaches/register")
    assert register.status_code == 200, register.text
    (item,) = [i for i in register.json()["items"] if i["ticketId"] == ticket]
    assert (item["title"], item.get("rationaleMd")) == (CID_MASK, None)
    assert item["controllerId"] == "example-privatbank-ag"
    assert RATIONALE not in register.text
    export = (await client.get("/breaches/register/export")).text
    assert ticket in export
    assert RATIONALE not in export
    caller.use("dpo-ch-1")
    assert (await client.get("/breaches/register")).json()["items"] == []


async def test_a_masked_editor_keeps_the_stored_text_by_sending_the_mask(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caller who works the breach without the reveal. AN-046: a cid-cleared DPO of the
    team reveals; the masked edit stays the defence for anyone who does not."""
    ticket = await cid_breach(client, caller)
    caller.principal = cid_dpo("dpo-ch-1")
    monkeypatch.setattr(breach_service, "may_reveal_cid", lambda *_: False)
    back = await client.post(f"/tickets/{ticket}/transitions", json={"toState": "assessing"})
    assert back.status_code == 200, back.text
    masked = BreachAssessment.model_validate(
        (await client.get(f"/breaches/{ticket}/assessment")).json()
    )
    body = masked.content.model_copy(update={"risk_rating": BreachRiskRating.RISK})
    saved = await client.put(
        f"/breaches/{ticket}/assessment",
        json={"baseRevision": 1, "content": body.model_dump(mode="json", by_alias=True)},
    )
    assert saved.status_code == 200, saved.text
    assert BreachAssessment.model_validate(saved.json()).revision == 2
    stored = await session.scalar(
        select(BreachAssessmentRevision.content).where(
            BreachAssessmentRevision.ticket_id == ticket, BreachAssessmentRevision.revision == 2
        )
    )
    assert stored is not None
    assert (stored["rationaleMd"], stored["riskRating"]) == (RATIONALE, "risk")
    assert stored["consequencesMd"] == h.COMPLETE["consequencesMd"]
