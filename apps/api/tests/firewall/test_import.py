"""Rulebase import, provenance, orphans and path analysis over HTTP."""

from datetime import UTC, datetime

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connectors_mock import FailureMode
from vibesoar_connectors_mock.fortigate import FortiGateMock
from vibesoar_db.models import Edge, Provenance, Ticket

from .conftest import FW_REQ, RULE_88, Caller, imported, outbox_count, outbox_since, strings

ORPHANS = [
    "firewall_rule:fw-zh-01-2",
    "firewall_rule:fw-zh-01-12",
    "firewall_rule:fw-zh-01-40",
]


async def test_import_reads_rules_hit_counts_and_provenance(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    result = await imported(client, caller)
    assert result["firewall"] == "fw-zh-01"
    assert sorted(strings(result["rules"])) == sorted([RULE_88, *ORPHANS])
    assert "zone:srv-finance" in strings(result["zones"])

    rule = (await client.get(f"/firewall/rules/{RULE_88}")).json()
    assert rule["firewall"] == "fw-zh-01"
    assert rule["hitCount"] == 48_917 + 3
    assert rule["hits90d"] == 2
    assert rule["orphaned"] is False
    assert rule["provenance"] == {
        "requestTicketId": FW_REQ,
        "businessOwnerId": "rhuber",
        "technicalOwnerGroupId": "network-security",
        "reason": rule["provenance"]["reason"],
        "nextReviewAt": "2023-03-14T09:12:00Z",
        "maskedFields": [],
    }
    assert "FSSO" in rule["provenance"]["reason"]
    snapshot = rule["rule"]
    assert snapshot["sourceZoneId"] == "zone:office-clients"
    assert snapshot["destinationZoneId"] == "zone:srv-finance"
    assert snapshot["sourceAddresses"] == [
        {"name": "Office-Clients-Net", "network": "192.0.2.0/24"}
    ]
    assert snapshot["ports"] == [445]
    edges = set(
        (await session.execute(select(Edge.to_id, Edge.kind).where(Edge.from_id == RULE_88))).all()
    )
    assert {(e[0], e[1].value) for e in edges} == {
        ("zone:office-clients", "located_in"),
        ("zone:srv-finance", "allowed_by"),
    }


async def test_orphaned_rules_are_flagged_and_get_one_recertification_ticket(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    result = await imported(client, caller)
    assert sorted(strings(result["orphaned"])) == sorted(ORPHANS)
    tickets = result["recertificationTicketIds"]
    assert isinstance(tickets, list)
    assert len(tickets) == 3
    rows = list(await session.scalars(select(Ticket).where(Ticket.id.in_(tickets))))
    assert {r.type.value for r in rows} == {"rule_recertification"}
    assert {r.assignment_group_id for r in rows} == {"network-security"}
    assert all(r.id.startswith("FW-RCT-") for r in rows)
    rules = (await client.get("/firewall/rules")).json()
    flagged = {r["id"]: r for r in rules}
    for orphan in ORPHANS:
        assert flagged[orphan]["orphaned"] is True
        assert len(flagged[orphan]["openTicketIds"]) == 1
    assert flagged[RULE_88]["orphaned"] is False

    second_import = await imported(client, caller)
    assert second_import["recertificationTicketIds"] == [], "no further tickets"
    assert sorted(strings(second_import["orphaned"])) == sorted(ORPHANS)


async def test_unknown_request_ticket_counts_as_orphaned(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    fortigate: FortiGateMock,
) -> None:
    raw = fortigate.policies[RULE_88]["provenance"]
    assert isinstance(raw, dict)
    provenance = dict(raw)
    provenance["requestTicketId"] = "FW-REQ-99999"
    fortigate.policies[RULE_88] = {**fortigate.policies[RULE_88], "provenance": provenance}
    result = await imported(client, caller)
    assert RULE_88 in strings(result["orphaned"])
    row = await session.scalar(select(Provenance).where(Provenance.object_id == RULE_88))
    assert row is not None
    assert row.request_ticket_id is None


async def test_import_emits_one_summary_event_besides_graph_and_ticket_events(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    await imported(client, caller)
    events = await outbox_since(session, before)
    summary = [e for e in events if e.event_type == "firewall.rulebase_imported"]
    assert len(summary) == 1
    assert summary[0].payload["rules"] == 4
    created = [e for e in events if e.event_type == "ticket.created"]
    assert len(created) == 3
    assert {e.event_type for e in events} <= {
        "firewall.rulebase_imported",
        "ticket.created",
        "entity.upserted",
        "entity.edge_upserted",
    }


async def test_only_the_firewall_team_imports(client: httpx.AsyncClient, caller: Caller) -> None:
    for who, reason in (("rkeller", "out_of_scope"), ("pfrei", "no_rule"), ("tadmin", "no_rule")):
        caller.use(who)
        response = await client.post("/firewall/rulebase/import")
        assert response.status_code == 403, who
        assert response.json()["details"]["reason"] == reason


async def test_import_with_firewall_down_answers_503(
    client: httpx.AsyncClient, caller: Caller, fortigate: FortiGateMock
) -> None:
    fortigate.inject_failure(FailureMode.UNREACHABLE)
    caller.use("lmeier")
    response = await client.post("/firewall/rulebase/import")
    assert response.status_code == 503
    assert response.json()["code"] == "connector_unavailable"


async def test_platform_admin_sees_no_rules(client: httpx.AsyncClient, caller: Caller) -> None:
    await imported(client, caller)
    caller.use("tadmin")
    assert (await client.get("/firewall/rules")).status_code == 403
    caller.use("aweber")
    assert (await client.get("/firewall/rules")).status_code == 200
    assert (await client.get("/firewall/rules/firewall_rule:fw-zh-01-777")).status_code == 404


async def test_path_analysis_names_the_deciding_rule(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await imported(client, caller)
    caller.use("rkeller")

    async def path(src: str, dst: str, port: int, **ips: str) -> dict[str, object]:
        params: dict[str, str | int] = {"sourceZoneId": src, "destinationZoneId": dst, "port": port}
        params.update(ips)
        response = await client.get("/firewall/paths", params=params)
        assert response.status_code == 200, response.text
        body: dict[str, object] = response.json()
        return body

    smb = await path("zone:office-clients", "zone:srv-finance", 445)
    assert smb == {
        "reachable": True,
        "ruleId": RULE_88,
        "action": "accept",
        "matchingRuleIds": [RULE_88],
    }
    proxy = await path("zone:office-clients", "zone:dmz-proxy", 8080)
    assert proxy["ruleId"] == "firewall_rule:fw-zh-01-12"
    rdp = await path("zone:office-clients", "zone:srv-finance", 3389)
    assert rdp == {"reachable": False, "ruleId": None, "action": None, "matchingRuleIds": []}
    outside = await path("zone:office-clients", "zone:srv-finance", 445, sourceIp="198.51.100.99")
    assert outside["reachable"] is False
    bad = await client.get(
        "/firewall/paths",
        params={"sourceZoneId": "office", "destinationZoneId": "zone:x", "port": 0},
    )
    assert bad.status_code == 422


def test_next_review_is_a_year_after_creation() -> None:
    from vibesoar_api.firewall.importer import REVIEW_INTERVAL

    assert datetime(2022, 3, 14, tzinfo=UTC) + REVIEW_INTERVAL == datetime(2023, 3, 14, tzinfo=UTC)
