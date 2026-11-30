"""``maskedFields`` on a breach's records (AN-079, NFR-07): a reader without need to know
(a member of the DPO team without ``cid`` clearance, the auditor) gets the name of every
value the API replaced; a cid-cleared DPO of the team gets an empty list. The marker stays
in the values for API clients that read it.

Also the one place where the server reads the marker back: ``updateBreachAssessment``
keeps the stored text of a field a masked editor sends back as the marker
(``service._clean_content``). For a cleared editor the marker is ordinary text, checked like
any other text: the last test shows what a cleared DPO who really types it gets."""

import httpx
from pydantic import TypeAdapter

from vibesoar_contracts.breaches import (
    BreachAssessment,
    BreachAssessmentMaskedField,
    BreachDiscovery,
    BreachDiscoveryMaskedField,
    BreachDraft,
    BreachDraftMaskedField,
    BreachNotice,
    BreachNoticeMaskedField,
)
from vibesoar_policy import CID_MASK

from . import helpers as h
from .conftest import Caller
from .test_register import cid_breach, cid_dpo

DRAFTS = TypeAdapter(list[BreachDraft])
NOTICES = TypeAdapter(list[BreachNotice])
UNCLEARED = ("dpo-ch-3", "aweber")
"""A member of the controller's DPO team with ``confidential`` clearance, the auditor."""
REGISTER_READER = "aweber"
"""The auditor: the team's members without cid are left out of the register."""


async def _with_records(client: httpx.AsyncClient, caller: Caller) -> str:
    """:func:`cid_breach` with a draft and a notice that was approved and sent."""
    ticket = await cid_breach(client, caller)
    caller.principal = cid_dpo("dpo-ch-1")
    drafted = await client.post(
        f"/breaches/{ticket}/drafts",
        json={"regimeId": "fadp-art24", "ruleId": "report", "textMd": "Named clients' letters."},
    )
    assert drafted.status_code == 201, drafted.text
    noticed = await client.post(
        f"/breaches/{ticket}/notices",
        json={
            "templateId": "letter",
            "sections": [{"section": k, "textMd": v} for k, v in h.SECTIONS.items()],
        },
    )
    assert noticed.status_code == 201, noticed.text
    letter = BreachNotice.model_validate(noticed.json())
    caller.principal = cid_dpo("dpo-ch-3")
    decided = await client.post(
        f"/breaches/{ticket}/notices/{letter.id}/decision",
        json={"decision": "approve", "sha256": letter.sha256},
    )
    assert decided.status_code == 200, decided.text
    caller.principal = cid_dpo("dpo-ch-1")
    assert (await h.sent(client, caller, letter, caller.now, by="")).status_code == 200
    return ticket


async def test_a_reader_without_need_to_know_gets_every_masked_field(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await _with_records(client, caller)
    for reader in UNCLEARED:
        caller.use(reader)
        assessment = BreachAssessment.model_validate(
            (await client.get(f"/breaches/{ticket}/assessment")).json()
        )
        assert assessment.content.measures_md == CID_MASK, "the marker stays in the value"
        assert assessment.masked_fields == [
            BreachAssessmentMaskedField.CONTENT_CONSEQUENCES_MD,
            BreachAssessmentMaskedField.CONTENT_MEASURES_MD,
            BreachAssessmentMaskedField.CONTENT_RATIONALE_MD,
            BreachAssessmentMaskedField.SIGN_OFF_NOTE,
        ], reader
        (draft,) = DRAFTS.validate_python((await client.get(f"/breaches/{ticket}/drafts")).json())
        assert draft.masked_fields == [BreachDraftMaskedField.TEXT_MD], reader
        (notice,) = NOTICES.validate_python(
            (await client.get(f"/breaches/{ticket}/notices")).json()
        )
        assert notice.masked_fields == [
            BreachNoticeMaskedField.SECTIONS_TEXT_MD,
            BreachNoticeMaskedField.SENT_MAILING_REFERENCE,
        ], reader
        ticket_body = (await client.get(f"/tickets/{ticket}")).json()
        assert ticket_body["maskedFields"] == ["title", "descriptionMd"], reader
        discovery = BreachDiscovery.model_validate(
            (await client.get(f"/breaches/{ticket}/discovered-at")).json()
        )
        assert discovery.discovered_rationale == CID_MASK
        assert discovery.masked_fields == [BreachDiscoveryMaskedField.DISCOVERED_RATIONALE]
    caller.use(REGISTER_READER)
    (item,) = (await client.get("/breaches/register")).json()["items"]
    assert item["title"] == CID_MASK
    assert item["maskedFields"] == ["title", "rationaleMd", "notices.mailingReference"]
    assert "maskedFields" not in (await client.get("/breaches/register/export")).text


async def test_an_empty_free_text_is_left_as_it_is_and_not_named(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await cid_breach(client, caller)
    caller.principal = cid_dpo("dpo-ch-1")
    current = BreachAssessment.model_validate(
        (await client.get(f"/breaches/{ticket}/assessment")).json()
    )
    body = h.content(
        dataCategories=["contact", "client_identifying"], consequencesMd="", measuresMd=""
    )
    saved = await client.put(
        f"/breaches/{ticket}/assessment",
        json={"baseRevision": current.revision, "content": body},
    )
    assert saved.status_code == 200, saved.text
    caller.use("aweber")
    found = BreachAssessment.model_validate(
        (await client.get(f"/breaches/{ticket}/assessment")).json()
    )
    assert (found.content.consequences_md, found.content.measures_md) == ("", "")
    assert found.masked_fields == [BreachAssessmentMaskedField.CONTENT_RATIONALE_MD]


async def test_a_cleared_dpo_of_the_team_gets_empty_lists(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await _with_records(client, caller)
    caller.principal = cid_dpo("dpo-ch-1")
    assessment = BreachAssessment.model_validate(
        (await client.get(f"/breaches/{ticket}/assessment")).json()
    )
    assert assessment.masked_fields == []
    assert assessment.sign_off is not None
    assert assessment.sign_off.note != CID_MASK
    (draft,) = DRAFTS.validate_python((await client.get(f"/breaches/{ticket}/drafts")).json())
    (notice,) = NOTICES.validate_python((await client.get(f"/breaches/{ticket}/notices")).json())
    assert (draft.masked_fields, notice.masked_fields) == ([], [])
    assert (await client.get(f"/tickets/{ticket}")).json()["maskedFields"] == []
    discovery = (await client.get(f"/breaches/{ticket}/discovered-at")).json()
    assert discovery["maskedFields"] == []
    assert discovery["discoveredRationale"] != CID_MASK
    (item,) = (await client.get("/breaches/register")).json()["items"]
    assert item["maskedFields"] == []


async def test_a_cleared_dpo_who_types_the_marker_saves_it_as_text(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The marker is ordinary text for a cleared editor: ``_clean_content`` reads an incoming
    marker as "unchanged" only for a masked editor. The text is stored as typed, read back
    as text and never named masked."""
    ticket = await cid_breach(client, caller)
    caller.principal = cid_dpo("dpo-ch-1")
    current = BreachAssessment.model_validate(
        (await client.get(f"/breaches/{ticket}/assessment")).json()
    )
    body = h.content(dataCategories=["contact", "client_identifying"], measuresMd=CID_MASK)
    saved = await client.put(
        f"/breaches/{ticket}/assessment",
        json={"baseRevision": current.revision, "content": body},
    )
    assert saved.status_code == 200, saved.text
    stored = BreachAssessment.model_validate(saved.json())
    assert stored.content.measures_md == CID_MASK
    assert stored.masked_fields == []
    caller.principal = cid_dpo("dpo-ch-3")
    again = BreachAssessment.model_validate(
        (await client.get(f"/breaches/{ticket}/assessment")).json()
    )
    assert (again.content.measures_md, again.masked_fields) == (CID_MASK, [])
