"""FT-010: the preview of a proposed change, and the ``modify`` kind.

The preview answers what a proposal would do (the rule as proposed, the reference risk
check, paths before and after, the rules it touches with their provenance) and creates,
queues and writes nothing. A modification may widen a rule; the risk check says so.
Since FT-090, a known name never carries another network (FT-R5).
"""

from datetime import timedelta

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.firewall.changes import proposed_rule, renamed_objects
from vibesoar_api.firewall.risk import assess
from vibesoar_api.firewall.rulebase import Rule
from vibesoar_api.kernel.errors import ApiError
from vibesoar_connectors_mock import FailureMode
from vibesoar_connectors_mock.fortigate import FortiGateMock
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.firewall import (
    AddressObject,
    FirewallChangeCreate,
    FirewallChangeKind,
    RiskFindingKind,
    RuleAction,
    RuleSnapshot,
)
from vibesoar_db.models import Decision, Ticket

from .conftest import (
    FINANCE_CLIENTS,
    FW_REQ,
    INCIDENT,
    NOW,
    RULE_88,
    Caller,
    imported,
    narrow_88,
    outbox_count,
    outbox_since,
    set_next_ticket_number,
)

PREVIEW = "/firewall/changes/preview"
OFFICE_PROBE = "192.0.2.1"
FINANCE_PROBE = "192.0.2.129"


async def _tickets(session: AsyncSession) -> int:
    return int(await session.scalar(select(func.count()).select_from(Ticket)) or 0)


async def _decisions(session: AsyncSession) -> int:
    return int(await session.scalar(select(func.count()).select_from(Decision)) or 0)


def _paths(body: dict[str, JsonValue]) -> dict[str, dict[str, JsonValue]]:
    paths = body["paths"]
    assert isinstance(paths, list)
    found: dict[str, dict[str, JsonValue]] = {}
    for path in paths:
        assert isinstance(path, dict)
        found[str(path["sourceIp"])] = path
    return found


def _after(path: dict[str, JsonValue]) -> dict[str, JsonValue]:
    after = path["after"]
    assert isinstance(after, dict)
    return after


def _before(path: dict[str, JsonValue]) -> dict[str, JsonValue]:
    before = path["before"]
    assert isinstance(before, dict)
    return before


async def test_the_preview_of_narrowing_88_shows_paths_risk_and_provenance_and_creates_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The reference risk check: the laptop's SMB flow of the window would be denied.
    Paths: an office client loses rule #88, a Finance client keeps it. The rule it touches
    shows with the request that created it. Nothing is created, queued or written: no
    ticket, no decision, no event."""
    await imported(client, caller)
    caller.use("rkeller")
    events, tickets, decisions = (
        await outbox_count(session),
        await _tickets(session),
        await _decisions(session),
    )

    response = await client.post(PREVIEW, json=narrow_88())

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ruleId"] == RULE_88
    assert body["kind"] == "narrow"
    assert body["proposed"]["sourceAddresses"] == [FINANCE_CLIENTS]
    assert [a["name"] for a in body["current"]["sourceAddresses"]] == ["Office-Clients-Net"]
    risk = body["risk"]
    assert [f["kind"] for f in risk["findings"]] == ["blocks_traffic"]
    assert risk["riskClass"] == "medium"
    assert risk["usage"]["affectedSources"] == ["192.0.2.45"]
    paths = _paths(body)
    assert set(paths) == {OFFICE_PROBE, FINANCE_PROBE}
    office, finance = paths[OFFICE_PROBE], paths[FINANCE_PROBE]
    assert (office["kept"], finance["kept"]) == (False, True)
    assert _before(office)["ruleId"] == _before(finance)["ruleId"] == RULE_88
    assert _after(office)["ruleId"] != RULE_88
    assert RULE_88 not in strings_of(_after(office)["matchingRuleIds"])
    assert _after(finance)["ruleId"] == RULE_88
    assert office["port"] == 445
    touched = body["touchedRules"]
    assert touched[0]["ruleId"] == RULE_88
    assert touched[0]["policyId"] == 88
    assert touched[0]["orphaned"] is False
    assert touched[0]["provenance"]["requestTicketId"] == FW_REQ
    assert touched[0]["provenance"]["businessOwnerId"] == "rhuber"
    assert touched[0]["provenance"]["technicalOwnerGroupId"] == "network-security"

    assert await outbox_count(session) == events
    assert await _tickets(session) == tickets
    assert await _decisions(session) == decisions


def strings_of(value: JsonValue) -> list[str]:
    assert isinstance(value, list)
    return [str(v) for v in value]


async def test_the_preview_follows_the_proposal_rules(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await imported(client, caller)
    caller.use("rkeller")
    wider = narrow_88(sourceAddresses=[{"name": "All-Net", "network": "192.0.0.0/16"}])
    response = await client.post(PREVIEW, json=wider)
    assert response.status_code == 422
    assert response.json()["details"]["reason"] == "not_narrowing"

    unknown = narrow_88(ruleId="firewall_rule:fw-zh-01-9999")
    response = await client.post(PREVIEW, json=unknown)
    assert response.status_code == 422
    assert response.json()["details"]["field"] == "ruleId"

    response = await client.post(PREVIEW, json=narrow_88(kind="modify", sourceAddresses=[]))
    assert response.status_code == 422, "a modification names something new"


async def test_only_who_may_propose_may_preview(client: httpx.AsyncClient, caller: Caller) -> None:
    await imported(client, caller)
    for name in ("lmeier", "aweber", "tadmin"):
        caller.use(name)
        response = await client.post(PREVIEW, json=narrow_88())
        assert response.status_code in (403, 404), (name, response.text)


async def test_a_traffic_log_outage_never_fails_the_preview(
    client: httpx.AsyncClient, caller: Caller, fortigate: FortiGateMock
) -> None:
    await imported(client, caller)
    fortigate.inject_failure(FailureMode.SERVER_ERROR, operations=frozenset({"query"}))
    caller.use("rkeller")
    response = await client.post(PREVIEW, json=narrow_88())
    assert response.status_code == 200, response.text
    risk = response.json()["risk"]
    assert risk["usage"]["complete"] is False
    assert risk["riskClass"] == "high"
    assert "usage_unknown" in [f["kind"] for f in risk["findings"]]


def modify_88(**overrides: JsonValue) -> dict[str, JsonValue]:
    body = narrow_88(kind="modify", sourceAddresses=[], services=["SMB", "HTTPS"])
    body.update(overrides)
    return body


async def test_a_modification_that_widens_is_high_and_says_so(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await imported(client, caller)
    caller.use("rkeller")
    response = await client.post(PREVIEW, json=modify_88())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["proposed"]["services"] == ["SMB", "HTTPS"]
    assert sorted(body["proposed"]["ports"]) == [443, 445]
    risk = body["risk"]
    assert risk["riskClass"] == "high"
    widens = [f for f in risk["findings"] if f["kind"] == "widens"]
    assert [f["message"] for f in widens] == ["The change widens the rule: more services."]


async def test_a_modification_names_known_services_and_changes_something(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await imported(client, caller)
    caller.use("rkeller")
    response = await client.post(PREVIEW, json=modify_88(services=["SMB", "GOPHER"]))
    assert response.status_code == 422
    assert response.json()["details"]["reason"] == "unknown_service"
    response = await client.post("/firewall/changes", json=modify_88(services=["SMB"]))
    assert response.status_code == 422
    assert response.json()["details"]["reason"] == "no_change"


async def test_proposing_a_modification_creates_one_fw_chg_with_one_event(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The flow's assessment is requested: pending, and the risk counts as high meanwhile.
    One mutation, one event: the activity entry and the audit record come from it."""
    await imported(client, caller)
    await set_next_ticket_number(session, 48240)
    caller.use("rkeller")
    before = await outbox_count(session)

    response = await client.post("/firewall/changes", json=modify_88())

    assert response.status_code == 201, response.text
    change = response.json()
    assert change["ticketId"] == "FW-CHG-48240"
    assert change["kind"] == "modify"
    assert change["requestTicketId"] == FW_REQ
    assert change["sourceTicketId"] == INCIDENT
    assert change["assessment"]["status"] == "pending"
    assert change["risk"]["riskClass"] == "high"
    ticket = (await client.get("/tickets/FW-CHG-48240")).json()
    assert ticket["title"].startswith("Modify rule #88")
    assert [e.event_type for e in await outbox_since(session, before)] == ["ticket.created"]


async def test_a_rule_carries_its_recertification_selection_field(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await imported(client, caller)
    caller.use("rkeller")
    rule = (await client.get(f"/firewall/rules/{RULE_88}")).json()
    assert "recertification" in rule, "None until the worker's selection has run"


def _snapshot(**changes: object) -> RuleSnapshot:
    base = RuleSnapshot(
        policy_id=88,
        name="r88",
        source_zone_id="zone:office-clients",
        destination_zone_id="zone:srv-finance",
        source_addresses=[AddressObject(name="Office-Clients-Net", network="192.0.2.0/24")],
        destination_addresses=[AddressObject(name="FS-ZH01", network="198.51.100.20/32")],
        services=["SMB"],
        ports=[445],
        action=RuleAction.ACCEPT,
        enabled=True,
    )
    return base.model_copy(update=changes)


def test_modify_is_high_and_names_each_widened_dimension() -> None:
    current = _snapshot()
    proposed = _snapshot(
        source_zone_id=None,
        source_addresses=[AddressObject(name="All", network="0.0.0.0/0")],
        ports=None,
        services=["ALL"],
    )
    result = assess(
        FirewallChangeKind.MODIFY,
        Rule.of(RULE_88, current),
        Rule.of(RULE_88, proposed),
        [],
        [],
        NOW,
    )
    assert result.risk_class is RiskClass.HIGH
    widened = [f.message for f in result.findings if f.kind is RiskFindingKind.WIDENS]
    assert widened == [
        "The change widens the rule: more source zones.",
        "The change widens the rule: more sources.",
        "The change widens the rule: more services.",
    ]


def test_a_narrowing_never_widens() -> None:
    narrowed = _snapshot(
        source_addresses=[AddressObject(name="Finance-Clients-Net", network="192.0.2.128/28")]
    )
    result = assess(
        FirewallChangeKind.NARROW,
        Rule.of(RULE_88, _snapshot()),
        Rule.of(RULE_88, narrowed),
        [],
        [],
        NOW - timedelta(days=1),
    )
    assert RiskFindingKind.WIDENS not in [f.kind for f in result.findings]


def _narrow(*addresses: AddressObject) -> FirewallChangeCreate:
    return FirewallChangeCreate(
        source_ticket_id=INCIDENT,
        rule_id=RULE_88,
        kind=FirewallChangeKind.NARROW,
        reason_md="Finance only, as FW-REQ-31402 asked.",
        source_addresses=list(addresses),
    )


def test_a_known_name_with_another_network_is_refused() -> None:
    """The push sends objects by name and never re-pushes one the rule has: the firewall
    would keep 192.0.2.0/24 while the approvers saw 192.0.2.128/28."""
    renamed = AddressObject(name="Office-Clients-Net", network="192.0.2.128/28")
    with pytest.raises(ApiError) as error:
        proposed_rule(_snapshot(), _narrow(renamed))
    assert error.value.status == 422
    assert error.value.details == {
        "field": "sourceAddresses",
        "reason": "address_object_renamed",
    }
    assert renamed_objects(_snapshot(), _snapshot(source_addresses=[renamed])) == [
        "Office-Clients-Net"
    ]


def test_a_new_name_or_the_same_network_narrows_as_before() -> None:
    finance = AddressObject(name="Finance-Clients-Net", network="192.0.2.128/28")
    narrowed = proposed_rule(_snapshot(), _narrow(finance))
    assert narrowed.source_addresses == [finance]
    assert renamed_objects(_snapshot(), narrowed) == []
    same = AddressObject(name="Office-Clients-Net", network="192.0.2.0/24")
    assert renamed_objects(_snapshot(), _snapshot(source_addresses=[same])) == []
