"""Inventory routes: services, the host context, a ticket's affected hosts, access, outages."""

from datetime import timedelta

import httpx
import pytest
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.common import Page
from vibesoar_contracts.inventory import HostContext, Service, ServiceDetail, TicketServices
from vibesoar_db.models import OutboxEvent
from vibesoar_db.models import Service as ServiceRow

from .conftest import (
    CID_INCIDENT,
    CID_SERVER,
    FILE_SERVER,
    INCIDENT,
    LAPTOP,
    NOW,
    PROBLEM,
    PROXY,
    SYNCED,
    VULNERABILITY,
    Caller,
)


async def test_laptop_resolves_to_the_client_workplace(client: httpx.AsyncClient) -> None:
    response = await client.get(f"/inventory/hosts/{LAPTOP}")

    assert response.status_code == 200
    context = HostContext.model_validate(response.json())
    assert context.status == "ok"
    assert context.host_name == "LAPTOP-ZH-0412"
    assert context.source == "servicenow-cmdb"
    assert context.fetched_at == SYNCED
    assert context.service_instance is not None
    assert context.service_instance.id == "AT-1043"
    assert context.service_instance.environment == "PROD"
    assert context.service is not None
    assert context.service.id == "AA-1042"
    assert context.service.name == "Client Workplace"
    assert context.service.criticality == "tier2"
    assert context.owner is not None
    assert (context.owner.id, context.owner.display_name) == ("nammann", "Nadia Ammann")


async def test_file_server_resolves_to_finance_file_services_prod_and_its_owner(
    client: httpx.AsyncClient,
) -> None:
    response = await client.get("/inventory/hosts/device:fs-zh01.corp.privatbank.example")

    assert response.status_code == 200
    context = HostContext.model_validate(response.json())
    assert context.host_entity_id == FILE_SERVER
    assert context.service_instance is not None
    assert context.service_instance.id == "AT-1108"
    assert context.service_instance.environment == "PROD"
    assert context.service is not None
    assert context.service.name == "Finance File Services"
    assert context.service.entity_id == "service:aa-1107"
    assert context.owner is not None
    assert (context.owner.id, context.owner.display_name) == ("rhuber", "R. Huber")


async def test_a_host_outside_the_cmdb_is_not_in_inventory(client: httpx.AsyncClient) -> None:
    context = HostContext.model_validate((await client.get(f"/inventory/hosts/{PROXY}")).json())
    assert context.status == "ok"
    assert context.message is not None
    assert context.message.startswith("Not in inventory")
    assert context.service is None
    assert context.owner is None


@pytest.mark.parametrize(
    "entity_id", ["device:unknown-01", "firewall_rule:fw-zh-01-88", CID_SERVER]
)
async def test_unknown_other_kinds_and_hidden_hosts_are_404(
    client: httpx.AsyncClient, entity_id: str
) -> None:
    """``SRV-CID-01`` is a ``cid`` entity: hidden from a confidential-cleared analyst."""
    assert (await client.get(f"/inventory/hosts/{entity_id}")).status_code == 404


async def test_a_ticket_lists_its_affected_hosts_with_their_services(
    client: httpx.AsyncClient,
) -> None:
    """The laptop from the alert, and FS-ZH01 because rule #88 names it as its /32
    destination."""
    response = await client.get(f"/tickets/{INCIDENT}/services")

    assert response.status_code == 200
    body = TicketServices.model_validate(response.json())
    assert body.status == "ok"
    assert [h.host_entity_id for h in body.hosts] == [LAPTOP, FILE_SERVER]
    owners = {h.host_name: h.owner.id if h.owner else None for h in body.hosts}
    assert owners == {"LAPTOP-ZH-0412": "nammann", "FS-ZH01": "rhuber"}
    assert [s.id for s in body.services] == ["AA-1042", "AA-1107"]


async def test_rule_88_work_items_show_fs_zh01_and_their_recorded_services(
    client: httpx.AsyncClient,
) -> None:
    body = TicketServices.model_validate((await client.get(f"/tickets/{PROBLEM}/services")).json())
    assert [h.host_name for h in body.hosts] == ["FS-ZH01"]
    assert [s.id for s in body.services] == ["AA-1107", "AA-1301"], "plus ticket_services"

    vulnerable = TicketServices.model_validate(
        (await client.get(f"/tickets/{VULNERABILITY}/services")).json()
    )
    assert [h.host_name for h in vulnerable.hosts] == ["FS-ZH01"]


async def test_a_stale_inventory_is_degraded_but_still_shown(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """NFR-12: a CMDB outage degrades only the inventory answer; the rest of the work item
    is unaffected."""
    three_hours_without_a_cmdb_sync = NOW + timedelta(hours=3)
    caller.now = three_hours_without_a_cmdb_sync

    context = HostContext.model_validate((await client.get(f"/inventory/hosts/{LAPTOP}")).json())
    assert context.status == "degraded"
    assert context.message is not None
    assert "CMDB not synced since" in context.message
    assert context.fetched_at == SYNCED
    assert context.service is not None
    assert context.service.id == "AA-1042", "the last synced data stays visible"

    services = TicketServices.model_validate(
        (await client.get(f"/tickets/{INCIDENT}/services")).json()
    )
    assert services.status == "degraded"
    assert len(services.hosts) == 2

    assert (await client.get(f"/tickets/{INCIDENT}")).status_code == 200
    assert (await client.get(f"/tickets/{INCIDENT}/context")).status_code == 200
    assert (await client.get(f"/tickets/{INCIDENT}/activity")).status_code == 200


async def test_without_any_synced_inventory_the_answer_is_unavailable(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await session.execute(text("SET LOCAL ROLE NONE"))
    await session.execute(text("DELETE FROM ticket_services"))
    await session.execute(delete(ServiceRow))
    await session.execute(text("SET LOCAL ROLE app_rw"))

    context = HostContext.model_validate((await client.get(f"/inventory/hosts/{LAPTOP}")).json())
    assert context.status == "unavailable"
    assert context.service is None
    services = TicketServices.model_validate(
        (await client.get(f"/tickets/{INCIDENT}/services")).json()
    )
    assert services.status == "unavailable"
    assert services.services == []
    assert (await client.get(f"/tickets/{INCIDENT}")).status_code == 200


async def test_a_host_naming_an_unsynced_instance_is_degraded(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await session.execute(
        text(
            'UPDATE entities SET attributes = attributes || \'{"serviceInstanceId": "AT-9999"}\''
            " WHERE id = :id"
        ),
        {"id": PROXY},
    )
    context = HostContext.model_validate((await client.get(f"/inventory/hosts/{PROXY}")).json())
    assert context.status == "degraded"
    assert context.message == "Service instance AT-9999 is not in the synced inventory."


async def test_list_services_filters_and_pages(client: httpx.AsyncClient) -> None:
    everything = Page[Service].model_validate((await client.get("/inventory/services")).json())
    assert [s.id for s in everything.items] == ["AA-1042", "AA-1107", "AA-1301"]
    assert everything.total == 3
    assert everything.next_cursor is None

    first = Page[Service].model_validate(
        (await client.get("/inventory/services", params={"limit": 2})).json()
    )
    assert [s.id for s in first.items] == ["AA-1042", "AA-1107"]
    assert first.next_cursor is not None
    rest = Page[Service].model_validate(
        (
            await client.get(
                "/inventory/services", params={"limit": 2, "cursor": first.next_cursor}
            )
        ).json()
    )
    assert [s.id for s in rest.items] == ["AA-1301"]

    finance = await client.get("/inventory/services", params={"q": "finance"})
    assert [s["id"] for s in finance.json()["items"]] == ["AA-1107"]
    critical = await client.get("/inventory/services", params={"criticality": ["tier0", "tier1"]})
    assert [s["id"] for s in critical.json()["items"]] == ["AA-1107", "AA-1301"]
    owned = await client.get("/inventory/services", params={"ownerId": "nammann"})
    assert [s["id"] for s in owned.json()["items"]] == ["AA-1042"]
    wildcard = await client.get("/inventory/services", params={"q": "%_"})
    assert wildcard.json()["items"] == []

    assert (await client.get("/inventory/services", params={"cursor": "bm9wZQ"})).status_code == 422
    assert (await client.get("/inventory/services", params={"criticality": "x"})).status_code == 422


async def test_get_service_with_owner_and_instances(client: httpx.AsyncClient) -> None:
    detail = ServiceDetail.model_validate((await client.get("/inventory/services/AA-1042")).json())
    assert detail.service.name == "Client Workplace"
    assert detail.owner.display_name == "Nadia Ammann"
    assert [(i.id, i.environment) for i in detail.instances] == [
        ("AT-1043", "PROD"),
        ("AT-1044", "TEST"),
    ]
    assert (await client.get("/inventory/services/AA-9999")).status_code == 404
    assert (await client.get("/inventory/services/not-an-id")).status_code == 422


@pytest.mark.parametrize("who", ["jmeier", "admin1"])
async def test_employees_and_platform_admins_get_no_inventory(
    client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    """Deny by default: inventory reads need a business role (no rule for these roles)."""
    caller.use(who)
    listed = await client.get("/inventory/services")
    assert listed.status_code == 403
    assert listed.json()["details"] == {"reason": "no_rule"}
    assert (await client.get("/inventory/services/AA-1042")).status_code == 404
    assert (await client.get(f"/inventory/hosts/{LAPTOP}")).status_code == 404
    assert (await client.get(f"/tickets/{INCIDENT}/services")).status_code == 404


async def test_a_requester_never_sees_the_hosts_of_her_own_case(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    raiser_of_the_problem_ticket = "jmeier"
    caller.use(raiser_of_the_problem_ticket)
    assert (await client.get(f"/tickets/{PROBLEM}")).status_code == 200, "requester view"
    assert (await client.get(f"/tickets/{PROBLEM}/services")).status_code == 404


async def test_the_auditor_reads_the_inventory(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("auditor1")
    assert (await client.get("/inventory/services")).status_code == 200
    assert (await client.get(f"/tickets/{INCIDENT}/services")).status_code == 200


async def test_hidden_and_masked_tickets_answer_404(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """rkeller works soc-l2 but is cleared to confidential: the cid case is a masked read.
    avogel is of another team: the confidential incident is out of her scope."""
    assert (await client.get(f"/tickets/{CID_INCIDENT}/services")).status_code == 404
    caller.use("avogel")
    assert (await client.get(f"/tickets/{INCIDENT}/services")).status_code == 404
    assert (await client.get("/tickets/SEC-INC-99999/services")).status_code == 404


async def test_a_cid_case_is_shown_to_need_to_know_and_the_read_is_audited(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("skaufmann")
    before = await _read_events(session, CID_INCIDENT)

    response = await client.get(f"/tickets/{CID_INCIDENT}/services")

    assert response.status_code == 200
    body = TicketServices.model_validate(response.json())
    assert [h.host_name for h in body.hosts] == ["SRV-CID-01"]
    assert [s.id for s in body.services] == ["AA-1301"]
    assert await _read_events(session, CID_INCIDENT) == before + 1


async def _read_events(session: AsyncSession, ticket_id: str) -> int:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        count = await session.scalar(
            select(func.count())
            .select_from(OutboxEvent)
            .where(OutboxEvent.aggregate_id == ticket_id)
        )
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    return int(count or 0)
