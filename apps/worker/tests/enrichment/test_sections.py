"""Section adapters against the replayed SEC-INC-48213 mocks, without a database."""

from collections.abc import Mapping
from datetime import UTC, datetime

import pytest

from vibesoar_connector_sdk import ConnectorRunner, fetch_context_section
from vibesoar_connector_sdk.runner import SectionFetch
from vibesoar_connectors_mock import FailureMode, demo
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.context import ContextSection
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus
from vibesoar_worker.enrichment import SECTIONS, Subjects, combine
from vibesoar_worker.enrichment.sections import Item, Part, SectionSpec, ticket_link

from .conftest import World

K = ContextSectionKind
SPECS = {spec.kind: spec for spec in SECTIONS}
AT = datetime(2026, 10, 27, 8, 0, tzinfo=UTC)


def bound(part: Part, subjects: Subjects) -> SectionFetch:
    async def fetch(runner: ConnectorRunner) -> Item:
        return await part.fetch(runner, subjects)

    return fetch


async def build(world: World, spec: SectionSpec, subjects: Subjects) -> ContextSection:
    """What the pipeline does for one section, without waiting or budget."""
    parts = [
        await fetch_context_section(
            spec.kind,
            world.registry.runner(part.connector_id),
            bound(part, subjects),
            now=lambda: AT,
        )
        for part in spec.parts
    ]
    return combine(spec.kind, parts)


def as_dicts(value: JsonValue) -> list[dict[str, JsonValue]]:
    assert isinstance(value, list)
    return [item for item in value if isinstance(item, dict)]


def test_there_is_one_spec_per_section_kind_in_display_order() -> None:
    assert [spec.kind for spec in SECTIONS] == list(ContextSectionKind)


async def test_endpoint_discovers_user_mail_and_files_from_the_alert(world: World) -> None:
    subjects = Subjects([demo.LAPTOP])
    section = await build(world, SPECS[K.ENDPOINT], subjects)

    assert section.status is ContextStatus.OK
    assert section.source == "defender-endpoint"
    device = as_dicts(section.data["devices"])[0]
    assert device["isolated"] is True
    assert as_dicts(device["alerts"])[0]["id"] == "da638662145103912345_1827364591"
    assert "user:jmeier" in subjects.all_ids()
    assert demo.MAIL_ID in subjects.all_ids()
    assert demo.FILE_ZIP in subjects.all_ids()
    assert subjects.device_ips[demo.LAPTOP] == demo.LAPTOP_IP


async def test_network_has_nac_zone_rules_on_the_device_paths_hits_and_provenance(
    world: World,
) -> None:
    section = await build(world, SPECS[K.NETWORK], Subjects([demo.LAPTOP]))

    assert section.status is ContextStatus.OK
    assert section.fetched_at == AT
    nac = as_dicts(section.data["nac"])[0]
    assert nac["zoneId"] == demo.ZONE_OFFICE
    assert nac["ipAddress"] == demo.LAPTOP_IP

    paths = as_dicts(section.data["paths"])
    smb = next(p for p in paths if p["dstIp"] == demo.FILE_SERVER_IP)
    assert (smb["dstPort"], smb["ruleId"], smb["sessions"]) == (445, demo.RULE_88, 1)

    rules = {r["entityId"]: r for r in as_dicts(section.data["rules"])}
    rule_88 = rules[demo.RULE_88]
    assert rule_88["hitCount"] == 48_918, "baseline 48 917 plus the SMB session of the scenario"
    assert rule_88["provenanceLink"] == {
        "objectId": demo.RULE_88,
        "requestTicketId": demo.FIREWALL_REQUEST_ID,
    }
    assert rule_88["orphaned"] is False
    assert rule_88["srcZones"] == ["Office-Clients"]
    assert rule_88["dstZones"] == ["Srv-Finance"]
    assert rules[demo.RULE_12]["orphaned"] is True, "baseline rule without a request ticket"
    assert demo.RULE_40 not in rules, "proxy to internet is not a path of the device"
    sources = as_dicts(section.data["sources"])
    assert [s["connectorId"] for s in sources] == ["fortinac", "fortigate"]
    assert all(s["status"] == "ok" for s in sources)


async def test_network_lists_the_connections_to_the_ticket_ip_indicators(world: World) -> None:
    """The C2 is reached through the proxy, so it is not a path of the laptop; the network
    section still shows who talked to it (found by the e2e demo walk)."""
    c2 = "ip:203.0.113.47"
    section = await build(world, SPECS[K.NETWORK], Subjects([demo.LAPTOP, c2]))

    assert section.status is ContextStatus.OK
    [relay] = as_dicts(section.data["indicatorTraffic"])
    assert (relay["srcIp"], relay["dstIp"], relay["dstPort"]) == (
        demo.PROXY_IP,
        "203.0.113.47",
        443,
    )
    assert (relay["policyId"], relay["indicatorId"], relay["srcDeviceId"]) == (40, c2, None)
    rules = {r["entityId"] for r in as_dicts(section.data["rules"])}
    assert demo.RULE_40 not in rules, "still not a path of the device"


async def test_network_without_ip_indicators_has_no_indicator_traffic(world: World) -> None:
    section = await build(world, SPECS[K.NETWORK], Subjects([demo.LAPTOP]))
    assert section.data["indicatorTraffic"] == []


async def test_network_without_nac_is_degraded_but_keeps_firewall_rules(world: World) -> None:
    world.suite.fortinac.inject_failure(FailureMode.UNREACHABLE)
    subjects = Subjects([demo.LAPTOP])
    edr_supplies_the_ip_as_fallback = SPECS[K.ENDPOINT]
    await build(world, edr_supplies_the_ip_as_fallback, subjects)

    section = await build(world, SPECS[K.NETWORK], subjects)

    assert section.status is ContextStatus.DEGRADED
    assert section.source == "fortinac"
    assert section.message is not None
    assert "fortinac" in section.message
    assert "nac" not in section.data
    rules = {r["entityId"] for r in as_dicts(section.data["rules"])}
    assert demo.RULE_88 in rules


async def test_access_lists_groups_and_resources_with_the_granting_request(world: World) -> None:
    """Jana Meier (Finance ZH) writes to the finance share through ACC-REQ-30551 (VS-041
    seed)."""
    section = await build(world, SPECS[K.ACCESS], Subjects(["user:jmeier", "user:msteiner"]))

    assert section.status is ContextStatus.OK
    users = {u["userId"]: u for u in as_dicts(section.data["users"])}
    jmeier = {g["groupId"]: g for g in as_dicts(users["user:jmeier"]["groups"])}
    finance = jmeier["group:gg-zh-finance"]
    assert finance["grantedByRequestId"] == "ACC-REQ-29815"
    assert finance["provenanceLink"] == {
        "objectId": "group:gg-zh-finance",
        "requestTicketId": "ACC-REQ-29815",
    }
    resource = as_dicts(users["user:jmeier"]["resources"])[0]
    assert resource["resourceId"] == demo.SHARE_FINANCE
    assert resource["viaGroupId"] == "group:gg-fs-zh01-finance-rw"
    assert resource["grantedByRequestId"] == "ACC-REQ-30551"
    assert resource["rights"] == "Modify"
    assert users["user:msteiner"]["resources"] == [], "Network Security has no finance access"


async def test_email_sandbox_identity_and_vulnerabilities(world: World) -> None:
    subjects = Subjects([demo.MAIL_ID, "user:jmeier", demo.LAPTOP])
    email = await build(world, SPECS[K.EMAIL], subjects)
    sandbox = await build(world, SPECS[K.SANDBOX], subjects)
    identity = await build(world, SPECS[K.IDENTITY_RISK], subjects)
    vulns = await build(world, SPECS[K.VULNERABILITIES], subjects)

    assert email.status is ContextStatus.OK
    campaign = {c["recipient"] for c in as_dicts(email.data["campaign"])}
    assert campaign == {demo.upn("jmeier"), demo.upn("msteiner")}
    assert demo.FILE_ZIP in subjects.all_ids(), "attachment hash from the mail"

    assert sandbox.status is ContextStatus.OK
    assert sandbox.data["verdict"] == "malicious"

    assert identity.status is ContextStatus.OK
    assert identity.data["riskLevel"] == "high"
    assert as_dicts(identity.data["users"])[0]["riskySignIns"] == 1

    assert vulns.status is ContextStatus.OK
    assert vulns.data["summary"] == {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}
    assert vulns.data["exploitable"] == 1


async def test_unknown_subject_is_not_found_not_degraded(world: World) -> None:
    section = await build(world, SPECS[K.VULNERABILITIES], Subjects(["device:unknown-host"]))
    assert section.status is ContextStatus.OK
    assert section.data["notFound"] == ["device:unknown-host"]
    assert section.data["devices"] == []


async def test_a_malformed_product_answer_degrades_the_section(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(kind: str, params: Mapping[str, JsonValue]) -> object:
        return {"kind": kind, "items": "not a list"}

    monkeypatch.setattr(world.suite.tenable, "query", broken)
    section = await build(world, SPECS[K.VULNERABILITIES], Subjects([demo.LAPTOP]))
    assert section.status is ContextStatus.DEGRADED
    assert section.message is not None
    assert "invalid response" in section.message


def test_combine_rules() -> None:
    ok = ContextSection(kind=K.NETWORK, status=ContextStatus.OK, source="fortinac", data={"a": 1})
    down = ContextSection(
        kind=K.NETWORK, status=ContextStatus.DEGRADED, source="fortigate", message="fortigate: down"
    )
    missing = ContextSection(
        kind=K.NETWORK, status=ContextStatus.UNAVAILABLE, source="fortigate", message="not set up"
    )

    both_ok = combine(K.NETWORK, [ok, ok])
    assert (both_ok.status, both_ok.source, both_ok.message) == (ContextStatus.OK, "fortinac", None)

    partial = combine(K.NETWORK, [ok, down])
    assert (partial.status, partial.source) == (ContextStatus.DEGRADED, "fortigate")
    assert partial.data["a"] == 1, "data of the parts that answered is kept"

    half = combine(K.NETWORK, [ok, missing])
    assert half.status is ContextStatus.OK
    assert half.message == "not set up"

    none = combine(K.NETWORK, [missing])
    assert none.status is ContextStatus.UNAVAILABLE


def test_ticket_links_only_for_ticket_ids() -> None:
    assert ticket_link("group:g", "ACC-JNR-20871") == {
        "objectId": "group:g",
        "requestTicketId": "ACC-JNR-20871",
    }
    assert ticket_link("group:g", None) is None
    assert ticket_link("group:g", "<script>") is None
    assert ticket_link("group:g", "CHG0001234") is None
