"""AN-013: opening a breach and its assessment (ADR 0028 PD1, PD2).

Opening: from the incident by the analyst who works it, stand-alone by a DPO team member;
routed to the controller's DPO team; awareness never after the creation and never before
the parent's. Assessment: revisions against the revision seen, the suggestion of the
active ``privacy`` version, the hints of the parent's graph, the vocabularies, no CID
pattern, and a CID category makes the breach ``cid``.
"""

from datetime import timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.breaches import BreachAssessment, BreachRiskRating
from vibesoar_contracts.enums import ActivityKind, Classification, EntityKind, Role
from vibesoar_db.models import ActivityEntry, BreachAssessmentRevision, Entity
from vibesoar_db.rls import apply_system_scope

from . import helpers as h
from .conftest import DISCOVERED, INCIDENT, NOW, Caller, make_principal

CID_ENTITY = "user:client-muster"


async def test_a_dpo_opens_a_stand_alone_breach_for_their_own_team_only(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await h.create(client, caller, by="dpo-eu-1", controller="eu-subsidiary", parent=None)
    caller.use("dpo-eu-1")
    assert (await client.get(f"/tickets/{ticket}")).json()["assignmentGroupId"] == "dpo-eu"
    caller.use("dpo-eu-1")
    other = await client.post(
        "/breaches",
        json={
            "controllerId": "example-privatbank-ag",
            "title": "Statement mailed to the wrong client",
            "discoveredAt": h.AWARE.isoformat(),
            "discoveredRationale": "The client called the bank.",
        },
    )
    assert other.status_code == 403, other.text


async def test_an_analyst_opens_a_breach_only_from_a_ticket_they_work(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("rkeller")
    alone = await client.post(
        "/breaches",
        json={
            "controllerId": "example-privatbank-ag",
            "title": "A breach",
            "discoveredAt": h.AWARE.isoformat(),
            "discoveredRationale": "Seen.",
        },
    )
    assert alone.status_code == 404, alone.text


async def test_awareness_is_never_after_the_creation_nor_before_the_parent(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("rkeller")
    base = {
        "controllerId": "example-privatbank-ag",
        "parentId": "SEC-INC-48213",
        "title": "Mailbox reachable",
        "discoveredRationale": "Seen.",
    }
    later = await client.post(
        "/breaches", json={**base, "discoveredAt": (NOW + timedelta(minutes=1)).isoformat()}
    )
    assert later.json()["details"]["reason"] == "discovered_after_creation"
    earlier = await client.post(
        "/breaches", json={**base, "discoveredAt": (DISCOVERED - timedelta(minutes=1)).isoformat()}
    )
    assert earlier.json()["details"]["reason"] == "discovered_before_parent"


async def test_awareness_is_corrected_only_to_an_earlier_time(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await h.create(client, caller)
    caller.use("dpo-ch-1")
    reason = "The analyst's first mail came earlier than noted."
    later = await client.put(
        f"/breaches/{ticket}/discovered-at",
        json={"discoveredAt": (h.AWARE + timedelta(hours=1)).isoformat(), "reason": reason},
    )
    assert later.status_code == 409
    assert later.json()["details"]["reason"] == "discovered_only_earlier"
    before_parent = await client.put(
        f"/breaches/{ticket}/discovered-at",
        json={"discoveredAt": (DISCOVERED - timedelta(hours=1)).isoformat(), "reason": reason},
    )
    assert before_parent.json()["details"]["reason"] == "discovered_before_parent"
    corrected = await client.put(
        f"/breaches/{ticket}/discovered-at",
        json={"discoveredAt": DISCOVERED.isoformat(), "reason": reason},
    )
    assert corrected.status_code == 200, corrected.text
    caller.use("rkeller")
    assert (await client.get(f"/tickets/{ticket}")).status_code == 200


async def test_revisions_are_kept_and_saved_against_the_revision_seen(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await h.create(client, caller)
    first = await h.assess(client, caller, ticket)
    assert (first.revision, first.assessed_by) == (1, "dpo-ch-1")
    second = await h.assess(
        client, caller, ticket, h.content(riskRating="risk"), by="dpo-ch-2", base=1
    )
    assert (second.revision, second.assessed_by) == (2, "dpo-ch-2")
    caller.use("dpo-ch-1")
    stale = await client.put(
        f"/breaches/{ticket}/assessment", json={"baseRevision": 1, "content": h.COMPLETE}
    )
    assert stale.status_code == 409
    assert stale.json()["details"] == {"reason": "stale_revision", "currentRevision": 2}
    rows = await session.scalars(
        select(BreachAssessmentRevision.revision).where(
            BreachAssessmentRevision.ticket_id == ticket
        )
    )
    assert sorted(rows) == [1, 2]


async def test_the_suggested_rating_and_its_inputs_come_from_the_privacy_version(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Credentials raise the severity to medium (floor), medium x medium is a risk."""
    ticket = await h.create(client, caller)
    low = h.content(likelihood="medium", severity="low", riskRating="unlikely")
    found = await h.assess(client, caller, ticket, low)
    assert found.suggested_rating is BreachRiskRating.RISK
    assert found.suggestion_inputs == ["matrix_medium_medium", "floor_sensitive_or_credentials"]


async def test_the_parents_graph_gives_hints_only(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """A reader of the parent gets the hints; so does the DPO since AN-058."""
    ticket = await h.create(client, caller)
    found = await h.assess(client, caller, ticket, h.content(dataCategories=["account_financial"]))
    assert found.content.data_categories == ["account_financial"], "never applied"
    caller.use("rkeller")
    as_reader = await client.get(f"/breaches/{ticket}/assessment")
    assert as_reader.status_code == 200, as_reader.text
    hints = BreachAssessment.model_validate(as_reader.json()).suggested_data_categories
    assert "credentials" in hints


async def test_the_dpo_gets_the_parents_hints_and_none_of_its_cid(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """AN-058: the DPO reads the parent incident (``breach_parent``), so the assessment
    carries the parent's hints for them too. A ``cid`` entity of the parent's graph never
    reaches them: not through the hints, not through the parent's page, not through the
    entity page (the graph is read under their entity visibility)."""
    await apply_system_scope(session)
    session.add(
        Entity(
            id=CID_ENTITY,
            kind=EntityKind.USER,
            display_name="Example Muster",
            attributes={"classification": "cid", "accountNumber": "0000-0000-77"},
            sources=["mail-gateway"],
        )
    )
    await session.flush()
    session.add(
        ActivityEntry(
            ticket_id=INCIDENT,
            kind=ActivityKind.SYSTEM,
            text_md="The mail gateway linked a client",
            entity_ref=CID_ENTITY,
            classification=Classification.CID,
            contains_cid=True,
            created_at=DISCOVERED,
        )
    )
    await session.flush()
    ticket = await h.create(client, caller)
    await h.assess(client, caller, ticket, h.content(dataCategories=["account_financial"]))
    caller.use("dpo-ch-1")
    parent = await client.get(f"/tickets/{INCIDENT}")
    assert parent.status_code == 200, parent.text
    read = await client.get(f"/breaches/{ticket}/assessment")
    assert read.status_code == 200, read.text
    hints = BreachAssessment.model_validate(read.json()).suggested_data_categories
    assert "credentials" in hints
    for response in (parent, read, await client.get(f"/tickets/{INCIDENT}/activity")):
        for value in ("Example Muster", "client-muster", "0000-0000-77"):
            assert value not in response.text, value
    assert (await client.get(f"/entities/{CID_ENTITY}")).status_code == 404


async def test_the_dpo_opens_a_further_breach_from_the_parent_they_read(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """AN-058: once the DPO reads the parent of their team's breach, they may record a
    further breach from it (ADR 0028: the DPO records breaches), for their own team only."""
    await h.create(client, caller)
    further = await h.create(client, caller, by="dpo-ch-1")
    caller.use("dpo-ch-1")
    assert (await client.get(f"/tickets/{further}")).json()["parentId"] == INCIDENT
    caller.use("dpo-eu-1")
    refused = await client.post(
        "/breaches",
        json={
            "controllerId": "eu-subsidiary",
            "parentId": INCIDENT,
            "title": "Mailbox reachable with stolen session cookies",
            "discoveredAt": h.AWARE.isoformat(),
            "discoveredRationale": "The analyst confirmed mailbox access with the stolen cookies.",
        },
    )
    assert refused.status_code == 404, "the other DPO team does not read this parent"


async def test_an_entry_outside_the_vocabularies_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await h.create(client, caller)
    caller.use("dpo-ch-1")
    response = await client.put(
        f"/breaches/{ticket}/assessment",
        json={"baseRevision": 0, "content": h.content(dataCategories=["shoe_size"])},
    )
    assert response.status_code == 422
    assert response.json()["details"]["entries"] == ["shoe_size"]


async def test_an_account_number_in_the_assessment_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await h.create(client, caller)
    caller.use("dpo-ch-1")
    response = await client.put(
        f"/breaches/{ticket}/assessment",
        json={
            "baseRevision": 0,
            "content": h.content(rationaleMd="Account CH93 0076 2011 6238 5295 7 was readable."),
        },
    )
    assert response.status_code == 422
    assert response.json()["details"]["reason"] == "cid_pattern_remains"


async def test_client_identifying_data_makes_the_breach_cid(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await h.create(client, caller)
    cid_categories = h.content(dataCategories=["contact", "client_identifying"])
    caller.use("dpo-ch-1")
    refused = await client.put(
        f"/breaches/{ticket}/assessment", json={"baseRevision": 0, "content": cid_categories}
    )
    assert refused.status_code == 403
    assert refused.json()["details"]["reason"] == "classification_above_clearance"
    caller.principal = make_principal(
        "dpo-ch-1", Role.APPROVER, groups=("dpo-ch",), clearance=Classification.CID
    )
    saved = await client.put(
        f"/breaches/{ticket}/assessment", json={"baseRevision": 0, "content": cid_categories}
    )
    assert saved.status_code == 200, saved.text
    assert (await client.get(f"/tickets/{ticket}")).json()["classification"] == "cid"
