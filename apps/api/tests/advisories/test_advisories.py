"""Advisory applicability against the inventory, and child hunts and vulnerabilities."""

from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.advisories import matching
from vibesoar_contracts.ticket_details import AdvisoryApplicability
from vibesoar_contracts.tickets import Ticket
from vibesoar_db.models import AdvisoryApplicabilityRow, Service, ServiceInstance, TicketService

from .conftest import (
    ADVISORY,
    FILE_SERVER,
    HIDDEN_HOST,
    LAPTOP,
    Caller,
    _system,
    assert_one_entry_and_record_each,
    outbox_count,
    outbox_since,
    system_ticket,
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("CVE-2025-0411", "CVE-2025-0411"),
        ("cve-2025-0411", "CVE-2025-0411"),
        ("service:aa-1042", "service:AA-1042"),
        ("tag:VPN-Gateway", "tag:vpn-gateway"),
        ("product:7-Zip<24.09", "product:7-zip < 24.09"),
        ("product:fortios >= 7.0", "product:fortios >= 7.0"),
        ("product:openssl", "product:openssl"),
    ],
)
def test_parse(text: str, expected: str) -> None:
    criterion = matching.parse(text)
    assert criterion is not None
    assert criterion.text == expected


@pytest.mark.parametrize("text", ["", "AA-1042", "product:", "tag:", "version < 3", "CVE-26-1"])
def test_parse_rejects(text: str) -> None:
    assert matching.parse(text) is None


def test_extract_from_text_without_repeats() -> None:
    found = matching.extract("Patch product:7-zip < 24.09 (CVE-2025-0411)", "cve-2025-0411 again")
    assert [c.text for c in found] == ["product:7-zip < 24.09", "CVE-2025-0411"]


@pytest.mark.parametrize(
    ("actual", "op", "wanted", "result"),
    [
        ("23.01", "<", "24.09", True),
        ("24.09", "<", "24.09", False),
        ("24.9", "=", "24.09", True),
        ("10.0.22631", ">=", "10.0.20348", True),
        ("7.4.2", "<=", "7.4.1", False),
        (None, "<", "1.0", False),
        (None, None, None, True),
    ],
)
def test_version_matches(
    actual: str | None, op: str | None, wanted: str | None, result: bool
) -> None:
    assert matching.version_matches(actual, op, wanted) is result


def test_match_hosts_and_services() -> None:
    hosts = [
        matching.Host("device:a", {"os": "Windows Server 2022", "osVersion": "10.0.20348"}, "AA-1"),
        matching.Host("device:b", {"software": {"OpenSSL": "3.0.1"}}, None),
        matching.Host("device:c", {"tags": ["VPN"]}, "AA-2"),
    ]
    services = [matching.ServiceFacts("AA-1"), matching.ServiceFacts("AA-2", frozenset({"edge"}))]
    criteria = [
        c
        for c in (
            matching.parse("product:windows-server-2022 < 10.0.30000"),
            matching.parse("product:openssl < 3.0.2"),
            matching.parse("tag:edge"),
        )
        if c is not None
    ]
    result = matching.match(criteria, hosts, services)
    assert result.host_ids == ["device:a", "device:b"]
    assert result.service_ids == ["AA-1", "AA-2"]


async def test_check_matches_inventory_and_stores_the_result(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """FS-ZH01 runs 7-Zip 23.01 and the laptop has the CVE edge; HR-ZH-01 matches too but
    is above rkeller's clearance."""
    caller.use("rkeller")
    before = await outbox_count(session)
    response = await client.post(f"/advisories/{ADVISORY}/applicability")
    assert response.status_code == 200, response.text
    result = AdvisoryApplicability.model_validate(response.json())
    assert result.status.value == "applicable"
    assert result.criteria == ["product:7-zip < 24.09", "CVE-2025-0411"]
    assert result.matched_host_ids == [FILE_SERVER, LAPTOP]
    assert result.matched_service_ids == ["AA-1042", "AA-1100"]
    assert (await system_ticket(session, ADVISORY)).state == "assessing"
    [event] = await outbox_since(session, before)
    assert (event.event_type, event.payload["hostCount"]) == ("threat_advisory.checked", 2)
    await assert_one_entry_and_record_each(session, [event])

    stored = await client.get(f"/advisories/{ADVISORY}/applicability")
    assert stored.status_code == 200
    assert stored.json() == response.json()


async def test_a_cleared_checker_sees_more_and_readers_only_what_they_may(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    cleared_for_cid = "skaufmann"
    caller.use(cleared_for_cid)
    checked = AdvisoryApplicability.model_validate(
        (await client.post(f"/advisories/{ADVISORY}/applicability")).json()
    )
    assert HIDDEN_HOST in checked.matched_host_ids
    not_on_the_advisorys_team = "lmeier"
    caller.use(not_on_the_advisorys_team)
    assert (await client.get(f"/advisories/{ADVISORY}/applicability")).status_code == 404
    cleared_for_confidential = "rkeller"
    caller.use(cleared_for_confidential)
    shown = AdvisoryApplicability.model_validate(
        (await client.get(f"/advisories/{ADVISORY}/applicability")).json()
    )
    assert shown.matched_host_ids == [FILE_SERVER, LAPTOP]


async def test_stored_criteria_take_precedence(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("rkeller")
    session.add(
        AdvisoryApplicabilityRow(
            ticket_id=ADVISORY,
            status="unknown",
            checked_at=datetime(2026, 10, 29, tzinfo=UTC),
            criteria=["product:openssl < 3.0.2", "nonsense"],
        )
    )
    await session.flush()
    response = await client.post(f"/advisories/{ADVISORY}/applicability")
    result = AdvisoryApplicability.model_validate(response.json())
    assert result.status.value == "not_applicable"
    assert result.criteria == ["product:openssl < 3.0.2"]
    assert result.message is not None
    assert "not understood" in result.message


async def test_without_inventory_nothing_is_concluded(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("rkeller")
    await session.execute(text("RESET ROLE"))
    await session.execute(delete(ServiceInstance))
    await session.execute(delete(TicketService))
    await session.execute(delete(Service))
    await session.execute(text("SET LOCAL ROLE app_rw"))
    result = AdvisoryApplicability.model_validate(
        (await client.post(f"/advisories/{ADVISORY}/applicability")).json()
    )
    assert result.status.value == "unknown"
    assert result.matched_host_ids == []


async def test_get_before_a_check_is_404(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("rkeller")
    assert (await client.get(f"/advisories/{ADVISORY}/applicability")).status_code == 404


async def test_children_need_an_applicable_advisory(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("rkeller")
    body = {
        "items": [
            {
                "type": "threat_hunt",
                "title": "Hunt for 7-Zip exploitation",
                "priority": "high",
                "assignmentGroupId": "soc-l2",
            },
            {
                "type": "vulnerability",
                "title": "Update 7-Zip on FS-ZH01",
                "priority": "high",
                "assignmentGroupId": "vuln-mgmt",
                "serviceIds": ["AA-1042"],
                "dueAt": "2026-11-06T17:00:00Z",
            },
        ]
    }
    early = await client.post(f"/advisories/{ADVISORY}/children", json=body)
    assert early.status_code == 409
    moved = await client.post(f"/tickets/{ADVISORY}/transitions", json={"toState": "applicable"})
    assert moved.status_code == 200, moved.text

    before = await outbox_count(session)
    response = await client.post(f"/advisories/{ADVISORY}/children", json=body)
    assert response.status_code == 201, response.text
    children = [Ticket.model_validate(t) for t in response.json()]
    assert [c.type.value for c in children] == ["threat_hunt", "vulnerability"]
    assert {c.parent_id for c in children} == {ADVISORY}
    vuln = await system_ticket(session, children[1].id)
    assert vuln.due_at == datetime(2026, 11, 6, 17, tzinfo=UTC)
    services = await _system(
        session, select(TicketService.service_id).where(TicketService.ticket_id == children[1].id)
    )
    assert services == ["AA-1042"]
    emitted = await outbox_since(session, before)
    assert [e.event_type for e in emitted] == ["ticket.created", "ticket.created"]
    await assert_one_entry_and_record_each(session, emitted)


async def test_children_are_only_hunts_and_vulnerabilities(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("rkeller")
    body = {
        "items": [
            {"type": "incident", "title": "x", "priority": "low", "assignmentGroupId": "soc-l2"}
        ]
    }
    assert (await client.post(f"/advisories/{ADVISORY}/children", json=body)).status_code == 422


async def test_other_teams_cannot_check(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("agrc")
    assert (await client.post(f"/advisories/{ADVISORY}/applicability")).status_code in {403, 404}
