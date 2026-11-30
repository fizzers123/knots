"""getEntity, getEntityNeighbourhood and getEntityProvenance over HTTP."""

from datetime import UTC, datetime
from typing import Protocol

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import get_principal
from vibesoar_contracts.entities import Entity, Neighbourhood, Provenance
from vibesoar_contracts.enums import (
    ActivityKind,
    ApprovalDecision,
    ApprovalSubjectType,
    Classification,
    EntityKind,
    Priority,
    TicketType,
)
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_db.models import ActivityEntry, Approval, Ticket, User
from vibesoar_db.models import Entity as EntityRow
from vibesoar_db.models import Provenance as ProvenanceRow

pytestmark = pytest.mark.usefixtures("demo")

RULE_88 = "firewall_rule:fw-zh-01-88"


class UsePrincipal(Protocol):
    def __call__(
        self,
        *,
        max_classification: Classification = Classification.INTERNAL,
        grants: frozenset[str] = frozenset(),
        group_ids: frozenset[str] = frozenset(),
    ) -> None: ...


def url(path: str) -> str:
    return API_PREFIX + path


async def _rkeller_works_an_incident_on_rule_88(
    session: AsyncSession, use_principal: UsePrincipal
) -> None:
    """SEC-INC-48213 (SOC L2) references rule #88; rkeller works in SOC L2 (bug 3)."""
    session.add(
        ActivityEntry(
            ticket_id="SEC-INC-48213",
            kind=ActivityKind.COMMENT,
            actor_id="rkeller",
            text_md="Rule #88 is wider than FW-REQ-31402 asked for.",
            entity_ref=RULE_88,
        )
    )
    await session.flush()
    use_principal(max_classification=Classification.CONFIDENTIAL, group_ids=frozenset({"soc-l2"}))


async def test_rule_88_provenance_points_to_fw_req_31402(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal
) -> None:
    await _rkeller_works_an_incident_on_rule_88(session, use_principal)
    response = await client.get(url(f"/entities/{RULE_88}/provenance"))

    assert response.status_code == 200
    provenance = Provenance.model_validate(response.json())
    assert provenance.object_id == RULE_88
    assert provenance.request_ticket_id == "FW-REQ-31402"
    assert provenance.business_owner_id == "rhuber"
    assert provenance.technical_owner_group_id == "network-security"
    assert "until FSSO" in provenance.reason
    assert provenance.next_review_at == datetime(2026, 12, 31, tzinfo=UTC)
    assert [(a.step, a.approver_id) for a in provenance.approvals] == [
        (1, "msteiner"),
        (2, "pfrei"),
    ]
    assert {a.subject_id for a in provenance.approvals} == {"FW-REQ-31402"}
    assert response.json()["requestTicketId"] == "FW-REQ-31402"


async def test_provenance_of_entity_without_record_is_404(client: httpx.AsyncClient) -> None:
    response = await client.get(url("/entities/zone:srv-finance/provenance"))

    assert response.status_code == 404
    assert response.json()["code"] == "not_found"


async def test_provenance_of_unknown_entity_is_404(client: httpx.AsyncClient) -> None:
    response = await client.get(url("/entities/firewall_rule:nope/provenance"))

    assert response.status_code == 404


async def test_orphaned_rule_has_provenance_without_request(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    session.add(
        EntityRow(
            id="firewall_rule:fw-zh-01-90",
            kind=EntityKind.FIREWALL_RULE,
            display_name="Rule #90",
            sources=["fortigate"],
        )
    )
    await session.flush()
    session.add(ProvenanceRow(object_id="firewall_rule:fw-zh-01-90", reason=""))
    await session.flush()

    response = await client.get(url("/entities/firewall_rule:fw-zh-01-90/provenance"))

    assert response.status_code == 200
    body = response.json()
    assert body["requestTicketId"] is None
    assert body["approvals"] == []


async def test_provenance_hides_approvals_of_a_request_the_caller_may_not_see(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal
) -> None:
    """A caller cleared for the request but out of its scope: the approvals follow
    getTicket's decision (bug 3). The reason of a request that is not ``cid`` stays for
    every reader the request loads for (AN-109); this database runs without row level
    security, so ``tests/firewall/test_masked_provenance_reason.py`` proves the reader it
    hides the request from."""
    session.add(User(id="aschmid", display_name="A. Schmid"))
    session.add(
        EntityRow(
            id="group:payroll-admins",
            kind=EntityKind.GROUP,
            display_name="Payroll admins",
            sources=["active-directory"],
        )
    )
    session.add(
        Ticket(
            id="ACC-REQ-30001",
            type=TicketType.ACCESS_REQUEST,
            title="Payroll admin rights",
            state="closed",
            priority=Priority.LOW,
            classification=Classification.CONFIDENTIAL,
            assignment_group_id="network-security",
        )
    )
    await session.flush()
    session.add(
        ProvenanceRow(
            object_id="group:payroll-admins",
            request_ticket_id="ACC-REQ-30001",
            reason="Payroll run",
        )
    )
    session.add(
        Approval(
            subject_type=ApprovalSubjectType.TICKET,
            subject_id="ACC-REQ-30001",
            step=1,
            requested_by="aschmid",
            approver_id="msteiner",
            decision=ApprovalDecision.APPROVE,
            note="Confidential note",
            decided_at=datetime(2025, 1, 1, tzinfo=UTC),
        )
    )
    await session.flush()

    hidden = await client.get(url("/entities/group:payroll-admins/provenance"))

    use_principal(max_classification=Classification.CONFIDENTIAL)
    out_of_scope = await client.get(url("/entities/group:payroll-admins/provenance"))
    use_principal(
        max_classification=Classification.CONFIDENTIAL, group_ids=frozenset({"network-security"})
    )
    shown = await client.get(url("/entities/group:payroll-admins/provenance"))
    assert out_of_scope.json()["approvals"] == []

    assert hidden.status_code == 200
    assert hidden.json()["approvals"] == []
    assert "Confidential note" not in hidden.text
    assert [a["note"] for a in shown.json()["approvals"]] == ["Confidential note"]
    assert (out_of_scope.json()["reason"], out_of_scope.json()["maskedFields"]) == (
        "Payroll run",
        [],
    )
    assert (shown.json()["reason"], shown.json()["maskedFields"]) == ("Payroll run", [])


async def test_provenance_of_a_hidden_entity_is_404(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    session.add(ProvenanceRow(object_id="share:srv-finance-payroll", reason="Payroll"))
    await session.flush()

    response = await client.get(url("/entities/share:srv-finance-payroll/provenance"))

    assert response.status_code == 404
    assert "Payroll" not in response.text


async def test_get_entity(client: httpx.AsyncClient) -> None:
    response = await client.get(url(f"/entities/{RULE_88}"))

    assert response.status_code == 200
    entity = Entity.model_validate(response.json())
    assert entity.kind is EntityKind.FIREWALL_RULE
    assert entity.sources == ["fortigate"]
    assert response.json()["displayName"].startswith("Rule #88")


async def test_get_entity_by_alias_returns_the_canonical_node(client: httpx.AsyncClient) -> None:
    response = await client.get(url("/entities/user:JMeier@corp.example"))

    assert response.status_code == 200
    assert response.json()["id"] == "user:jmeier"


async def test_unknown_entity_is_404(client: httpx.AsyncClient) -> None:
    response = await client.get(url("/entities/device:missing"))

    assert response.status_code == 404
    assert response.json()["code"] == "not_found"


async def test_invalid_entity_id_is_422(client: httpx.AsyncClient) -> None:
    response = await client.get(url("/entities/NoColon"))

    assert response.status_code == 422
    assert response.json()["code"] == "validation_failed"


@pytest.mark.parametrize(
    ("entity_id", "classification"),
    [
        ("share:srv-finance-payroll", Classification.CONFIDENTIAL),
        ("mail:msg-47702-statement", Classification.CID),
    ],
)
async def test_hidden_entity_is_404_until_classification_allows_it(
    client: httpx.AsyncClient,
    use_principal: UsePrincipal,
    entity_id: str,
    classification: Classification,
) -> None:
    hidden = await client.get(url(f"/entities/{entity_id}"))
    use_principal(max_classification=classification)
    shown = await client.get(url(f"/entities/{entity_id}"))

    assert hidden.status_code == 404
    assert shown.status_code == 200


async def test_grant_reveals_one_hidden_entity(
    client: httpx.AsyncClient, use_principal: UsePrincipal
) -> None:
    use_principal(grants=frozenset({"mail:msg-47702-statement"}))

    granted = await client.get(url("/entities/mail:msg-47702-statement"))
    other = await client.get(url("/entities/share:srv-finance-payroll"))

    assert granted.status_code == 200
    assert other.status_code == 404


async def test_entity_with_unknown_classification_is_hidden_from_everyone(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal
) -> None:
    session.add(
        EntityRow(
            id="file:strange",
            kind=EntityKind.FILE,
            display_name="strange.bin",
            attributes={"classification": "top-secret"},
        )
    )
    await session.flush()
    use_principal(max_classification=Classification.CID)

    response = await client.get(url("/entities/file:strange"))

    assert response.status_code == 404


async def test_without_principal_is_401(app: FastAPI, client: httpx.AsyncClient) -> None:
    del app.dependency_overrides[get_principal]

    response = await client.get(url(f"/entities/{RULE_88}"))

    assert response.status_code == 401
    assert response.json()["code"] == "unauthenticated"


async def neighbourhood(client: httpx.AsyncClient, entity_id: str, query: str) -> Neighbourhood:
    response = await client.get(url(f"/entities/{entity_id}/neighbourhood{query}"))
    assert response.status_code == 200, response.text
    return Neighbourhood.model_validate(response.json())


async def test_neighbourhood_depth_one(client: httpx.AsyncClient) -> None:
    result = await neighbourhood(client, RULE_88, "")

    assert result.root == RULE_88
    assert result.depth == 1
    assert [e.id for e in result.entities] == [
        RULE_88,
        "zone:office-clients",
        "zone:srv-finance",
    ]
    assert {(e.from_, e.to, e.kind.value) for e in result.edges} == {
        (RULE_88, "zone:office-clients", "allowed_by"),
        (RULE_88, "zone:srv-finance", "allowed_by"),
    }


async def test_neighbourhood_depth_limit(client: httpx.AsyncClient) -> None:
    two = await neighbourhood(client, RULE_88, "?depth=2")
    three = await neighbourhood(client, RULE_88, "?depth=3")

    assert {e.id for e in two.entities} == {
        RULE_88,
        "zone:office-clients",
        "zone:srv-finance",
        "device:laptop-zh-0412",
    }
    assert "user:jmeier" in {e.id for e in three.entities}
    assert "group:finance-staff" not in {e.id for e in three.entities}
    returned = {e.id for e in three.entities}
    assert all(e.from_ in returned and e.to in returned for e in three.edges)


async def test_neighbourhood_follows_edges_in_both_directions(client: httpx.AsyncClient) -> None:
    result = await neighbourhood(client, "zone:office-clients", "")

    assert {e.id for e in result.entities} == {
        "zone:office-clients",
        RULE_88,
        "device:laptop-zh-0412",
    }


async def test_neighbourhood_kind_filter(client: httpx.AsyncClient) -> None:
    devices = await neighbourhood(client, "user:jmeier", "?kinds=device")
    groups_and_shares = await neighbourhood(
        client, "user:jmeier", "?depth=2&kinds=group&kinds=share"
    )

    assert [e.id for e in devices.entities] == ["user:jmeier", "device:laptop-zh-0412"]
    assert [e.kind.value for e in devices.entities[1:]] == ["device"]
    assert [e.id for e in groups_and_shares.entities] == ["user:jmeier", "group:finance-staff"]


async def test_neighbourhood_never_shows_or_traverses_hidden_entities(
    client: httpx.AsyncClient, use_principal: UsePrincipal
) -> None:
    internal = await neighbourhood(client, "user:jmeier", "?depth=3")
    use_principal(max_classification=Classification.CID)
    cid = await neighbourhood(client, "user:jmeier", "?depth=3")

    internal_ids = {e.id for e in internal.entities}
    assert "mail:msg-47702-statement" not in internal_ids
    assert "share:srv-finance-payroll" not in internal_ids
    assert all("mail:" not in e.from_ + e.to for e in internal.edges)
    assert {"mail:msg-47702-statement", "share:srv-finance-payroll"} <= {e.id for e in cid.entities}


@pytest.mark.parametrize("query", ["?depth=0", "?depth=4", "?kinds=spaceship", "?bogus=1"])
async def test_neighbourhood_invalid_query_is_422(client: httpx.AsyncClient, query: str) -> None:
    response = await client.get(url(f"/entities/{RULE_88}/neighbourhood{query}"))

    assert response.status_code == 422


async def test_neighbourhood_of_hidden_root_is_404(client: httpx.AsyncClient) -> None:
    response = await client.get(url("/entities/mail:msg-47702-statement/neighbourhood"))

    assert response.status_code == 404


async def test_provenance_approvals_follow_the_ticket_read_decision(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal
) -> None:
    """The approvals are shown exactly when ``getTicket`` reads FW-REQ-31402. GP-009 (a
    decided rule change): every SOC role reads every firewall ticket, so rkeller sees them
    without an incident on rule #88; above his clearance he sees neither. The provenance
    trail case is ``test_provenance_hides_approvals_of_a_request_the_caller_may_not_see``."""
    use_principal(max_classification=Classification.CONFIDENTIAL, group_ids=frozenset({"soc-l2"}))
    shown = await client.get(url(f"/entities/{RULE_88}/provenance"))
    assert shown.status_code == 200
    assert shown.json()["requestTicketId"] == "FW-REQ-31402"
    assert [a["approverId"] for a in shown.json()["approvals"]] == ["msteiner", "pfrei"]
    assert (await client.get(url("/tickets/FW-REQ-31402"))).status_code == 200

    request = await session.get(Ticket, "FW-REQ-31402")
    assert request is not None
    request.classification = Classification.CONFIDENTIAL
    await session.flush()
    use_principal(max_classification=Classification.INTERNAL, group_ids=frozenset({"soc-l2"}))
    hidden = await client.get(url(f"/entities/{RULE_88}/provenance"))
    assert hidden.json()["requestTicketId"] == "FW-REQ-31402"
    assert hidden.json()["approvals"] == []
    assert (await client.get(url("/tickets/FW-REQ-31402"))).status_code == 404
