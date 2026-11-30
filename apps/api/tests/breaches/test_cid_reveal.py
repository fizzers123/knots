"""AN-046: ``cid`` clearance and the CID reveal for the controller's DPO team.

The analyst version (``config/rbac/next``) gives ``approver`` ``revealByTicketType:
{ data_breach: work }``. A member of the breach's DPO team with ``cid`` clearance (the
realm's dpo-eu people) saves a client-identifying assessment, reads the breach unmasked
and signs it off; every read that shows the CID unmasked is one sensitive-read audit
record that says so (``cidRevealed``, NFR-06). A DPO of the other team, a general
approver, the auditor and the platform admin never see it unmasked. A bound approver's
``cid`` counts on no other ticket (the parent incident stays masked). The two clearance
checks of the breach module ask ``type_clearance``, never the raw IdP value.
"""

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.breaches import BreachAssessment
from vibesoar_contracts.enums import Classification, Role
from vibesoar_policy import CID_MASK
from vibesoar_policy.active import use_attributes, use_policy

from . import helpers as h
from .conftest import (
    PRINCIPALS,
    Caller,
    dpo,
    make_principal,
    next_rbac_without_reveal,
    outbox_count,
    outbox_since,
)

RATIONALE = "Client correspondence of about 140 clients was exfiltrated at the print provider."
NOTE = "Checked the list of affected print jobs."
CID_CONTENT = h.content(
    dataCategories=["contact", "client_identifying", "account_financial"],
    subjectCategories=["clients"],
    subjectJurisdictions=["LU"],
    likelihood="medium",
    severity="high",
    riskRating="high",
    rationaleMd=RATIONALE,
)


@pytest.fixture
def cleared(monkeypatch: pytest.MonkeyPatch) -> None:
    """The realm's dpo-eu people: ``approver`` in ``dpo-eu`` with ``clearance: cid``."""
    for name in ("dpo-eu-1", "dpo-eu-2"):
        monkeypatch.setitem(PRINCIPALS, name, dpo(name, "dpo-eu", Classification.CID))


async def eu_cid_breach(client: httpx.AsyncClient, caller: Caller) -> str:
    """SEC-INC-48213's child for the EU controller (rkeller works the incident), taken and
    assessed by dpo-eu-1 with client-identifying data, signed off by dpo-eu-2."""
    ticket = await h.create(client, caller, controller="eu-subsidiary")
    await h.assign(client, caller, ticket, "dpo-eu-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assessed = await h.assess(client, caller, ticket, CID_CONTENT, by="dpo-eu-1")
    assert (await h.ask_sign_off(client, caller, assessed, by="dpo-eu-1")).status_code == 200
    signed = await h.decide_sign_off(
        client, caller, ticket, assessed.sha256, by="dpo-eu-2", note=NOTE
    )
    assert signed.status_code == 200, signed.text
    return ticket


@pytest.mark.usefixtures("cleared")
async def test_a_dpo_eu_dpo_assesses_and_reads_the_cid_breach_unmasked(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await eu_cid_breach(client, caller)
    for reader in ("dpo-eu-1", "dpo-eu-2"):
        caller.use(reader)
        found = BreachAssessment.model_validate(
            (await client.get(f"/breaches/{ticket}/assessment")).json()
        )
        assert found.content.rationale_md == RATIONALE, reader
        assert found.sign_off is not None
        assert found.sign_off.note == NOTE, reader
        assert found.revision == 1
        shown = (await client.get(f"/tickets/{ticket}")).json()
        assert shown["classification"] == "cid"
        assert shown["title"] != CID_MASK, reader
        (item,) = (await client.get("/breaches/register")).json()["items"]
        assert item["title"] != CID_MASK, reader


@pytest.mark.usefixtures("cleared")
async def test_every_reveal_is_one_sensitive_read_record_that_says_so(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await eu_cid_breach(client, caller)
    for name, revealed in (("dpo-eu-1", True), ("aweber", False)):
        caller.use(name)
        for path, verb in (
            ("assessment", "ticket.breach_assessment_read"),
            ("drafts", "ticket.breach_drafts_read"),
            ("notices", "ticket.breach_notices_read"),
        ):
            before = await outbox_count(session)
            assert (await client.get(f"/breaches/{ticket}/{path}")).status_code == 200
            (record,) = await outbox_since(session, before)
            assert (record.event_type, record.aggregate_id, record.actor_id) == (
                verb,
                ticket,
                name,
            )
            assert record.activity_processed_at is not None, "never an activity entry"
            assert record.payload["cidRevealed"] is revealed, (name, path)
            assert RATIONALE not in str(record.payload)
        before = await outbox_count(session)
        assert (await client.get(f"/tickets/{ticket}")).status_code == 200
        (read,) = await outbox_since(session, before)
        assert (read.aggregate_id, read.actor_id) == (ticket, name)


@pytest.mark.parametrize(
    "reader",
    [
        pytest.param("dpo-ch-1", id="the-other-controllers-dpo-team"),
        pytest.param("sbrunner", id="a-general-approver-the-owner-team-of-rbac"),
        pytest.param("tadmin", id="the-platform-admin-cid-in-the-idp"),
    ],
)
@pytest.mark.usefixtures("cleared")
async def test_nobody_outside_the_team_reads_the_breach(
    client: httpx.AsyncClient, caller: Caller, reader: str
) -> None:
    ticket = await eu_cid_breach(client, caller)
    caller.use(reader)
    for path in (f"/breaches/{ticket}/assessment", f"/tickets/{ticket}"):
        response = await client.get(path)
        assert response.status_code == 404, (reader, path)
        assert RATIONALE not in response.text
    listed = await client.get("/breaches/register")
    assert RATIONALE not in listed.text
    assert ticket not in listed.text


@pytest.mark.usefixtures("cleared")
async def test_cid_cleared_outsiders_and_the_auditor_never_see_it_unmasked(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """A dpo-ch DPO and a general approver with ``cid`` in the IdP: still nothing; the
    auditor (``cid`` in the IdP) reads it, masked."""
    ticket = await eu_cid_breach(client, caller)
    outsiders = (
        dpo("dpo-ch-1", "dpo-ch", Classification.CID),
        make_principal(
            "sbrunner", Role.APPROVER, groups=("ciso-office",), clearance=Classification.CID
        ),
    )
    for principal in outsiders:
        caller.principal = principal
        assert (await client.get(f"/breaches/{ticket}/assessment")).status_code == 404
    caller.use("aweber")
    found = BreachAssessment.model_validate(
        (await client.get(f"/breaches/{ticket}/assessment")).json()
    )
    assert found.content.rationale_md == CID_MASK
    assert found.sign_off is not None
    assert found.sign_off.note == CID_MASK
    (item,) = (await client.get("/breaches/register")).json()["items"]
    assert item["title"] == CID_MASK


async def test_without_cid_clearance_the_dpo_eu_dpo_cannot_assess_it(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The realm before AN-046: ``confidential``. The save is refused (the story's old
    stop, ``classification_above_clearance``)."""
    ticket = await h.create(client, caller, controller="eu-subsidiary")
    await h.assign(client, caller, ticket, "dpo-eu-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    refused = await client.put(
        f"/breaches/{ticket}/assessment", json={"baseRevision": 0, "content": CID_CONTENT}
    )
    assert refused.status_code == 403
    assert refused.json()["details"]["reason"] == "classification_above_clearance"


@pytest.mark.usefixtures("cleared")
async def test_the_clearance_checks_ask_type_clearance_not_the_raw_claim(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Under the version without ``revealByTicketType`` a bound approver's ``cid`` counts
    nowhere: both checks of the breach module refuse (before AN-046 they read
    ``principal.max_classification`` and let it pass)."""
    ticket = await h.create(client, caller, controller="eu-subsidiary")
    await h.assign(client, caller, ticket, "dpo-eu-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    rbac = next_rbac_without_reveal()
    with use_policy(rbac.policy), use_attributes(rbac.attributes):
        caller.use("dpo-eu-1")
        saved = await client.put(
            f"/breaches/{ticket}/assessment", json={"baseRevision": 0, "content": CID_CONTENT}
        )
        opened = await client.post(
            "/breaches",
            json={
                "controllerId": "eu-subsidiary",
                "title": "Client letters at the print provider",
                "discoveredAt": h.AWARE.isoformat(),
                "discoveredRationale": "The provider reported it.",
                "classification": "cid",
            },
        )
    assert saved.status_code == 403, saved.text
    assert saved.json()["details"]["reason"] == "classification_above_clearance"
    assert opened.status_code == 403, opened.text
    assert opened.json()["details"]["reason"] == "classification_above_clearance"
