"""The ServiceNow-style CMDB mock (KN-012): size, consistency, the demo hosts, paging."""

import ipaddress
import re

import pytest

from vibesoar_connector_sdk import (
    ConnectorRegistry,
    ConnectorUnavailableError,
    PermanentConnectorError,
)
from vibesoar_connectors_mock import FailureMode, ServiceNowCmdbMock, demo
from vibesoar_connectors_mock.servicenow_cmdb import (
    CLIENT_WORKPLACE_PROD,
    FINANCE_FILES_PROD,
    OWNERS,
    SERVICES,
)

DOC_CLIENTS = ipaddress.ip_network("192.0.2.0/24")
DOC_SERVERS = ipaddress.ip_network("198.51.100.0/24")


@pytest.fixture
def cmdb() -> ServiceNowCmdbMock:
    return ServiceNowCmdbMock()


def test_size_matches_the_backlog(cmdb: ServiceNowCmdbMock) -> None:
    assert 14 <= len(cmdb.services) <= 18
    assert 42 <= len(cmdb.instances) <= 50
    assert 110 <= len(cmdb.hosts) <= 130


def test_ids_follow_the_inventory_scheme(cmdb: ServiceNowCmdbMock) -> None:
    services = {str(s["number"]) for s in cmdb.services}
    assert all(re.fullmatch(r"AA-[0-9]{4}", s) for s in services)
    instances = {str(i["number"]): str(i["service"]) for i in cmdb.instances}
    assert all(re.fullmatch(r"AT-[0-9]{4}", i) for i in instances)
    assert set(instances.values()) <= services
    assert {h["u_service_instance"] for h in cmdb.hosts} <= set(instances)
    assert len(instances) == len(cmdb.instances), "instance numbers are unique"
    environments = {i["environment"] for i in cmdb.instances}
    assert environments == {"Production", "Test", "Development"}


def test_hosts_are_unique_and_fictional(cmdb: ServiceNowCmdbMock) -> None:
    names = [str(h["name"]) for h in cmdb.hosts]
    ips = [str(h["ip_address"]) for h in cmdb.hosts]
    assert len(set(names)) == len(names)
    assert len(set(ips)) == len(ips)
    for host in cmdb.hosts:
        address = ipaddress.ip_address(str(host["ip_address"]))
        assert address in DOC_CLIENTS or address in DOC_SERVERS, host["name"]
        assert str(host["fqdn"]).endswith(".example")
    assert {h["location"] for h in cmdb.hosts} == {"Zurich", "Geneva", "Luxembourg"}


def test_every_service_has_an_owner_criticality_classification_and_unit(
    cmdb: ServiceNowCmdbMock,
) -> None:
    for service in cmdb.services:
        owner = service["owned_by"]
        assert isinstance(owner, dict)
        assert owner["user_name"] in OWNERS
        assert str(owner["email"]).endswith("@privatbank.example")
        assert service["busines_criticality"]
        assert service["u_data_classification"]
        assert service["u_business_unit"]
    assert {s.criticality for s in SERVICES} == {"tier0", "tier1", "tier2", "tier3"}


def test_the_demo_hosts_belong_to_their_services(cmdb: ServiceNowCmdbMock) -> None:
    by_name = {h["name"]: h for h in cmdb.hosts}
    laptop = by_name[demo.LAPTOP_NAME]
    assert laptop["u_service_instance"] == CLIENT_WORKPLACE_PROD
    assert laptop["ip_address"] == demo.LAPTOP_IP
    assert laptop["fqdn"] == demo.LAPTOP_FQDN
    server = by_name[demo.FILE_SERVER_NAME]
    assert server["u_service_instance"] == FINANCE_FILES_PROD
    assert server["ip_address"] == demo.FILE_SERVER_IP
    assert by_name[demo.LAPTOP_2_NAME]["ip_address"] == demo.LAPTOP_2_IP
    assert by_name[demo.VDA_NAME]["ip_address"] == demo.VDA_IP
    assert by_name[demo.PROXY_NAME]["ip_address"] == demo.PROXY_IP
    services = {s["number"]: s for s in cmdb.services}
    instances = {i["number"]: i for i in cmdb.instances}
    assert services[instances[CLIENT_WORKPLACE_PROD]["service"]]["name"] == "Client Workplace"
    finance = services[instances[FINANCE_FILES_PROD]["service"]]
    assert finance["name"] == "Finance File Services"
    assert isinstance(finance["owned_by"], dict)
    assert finance["owned_by"]["user_name"] == "rhuber"
    assert instances[FINANCE_FILES_PROD]["environment"] == "Production"


async def test_queries_page_and_filter(cmdb: ServiceNowCmdbMock) -> None:
    first = await cmdb.query("hosts", {"offset": 0, "limit": 100})
    second = await cmdb.query("hosts", {"offset": 100, "limit": 100})
    assert len(first.items) == 100
    assert len(first.items) + len(second.items) == len(cmdb.hosts)
    one = await cmdb.query("hosts", {"name": "laptop-zh-0412"})
    assert [h["name"] for h in one.items] == [demo.LAPTOP_NAME]
    workplace = await cmdb.query("service_instances", {"service": "AA-1042"})
    assert {i["environment"] for i in workplace.items} == {"Production", "Test", "Development"}
    with pytest.raises(PermanentConnectorError, match="404"):
        await cmdb.query("services", {"number": "AA-9999"})
    with pytest.raises(PermanentConnectorError, match="400"):
        await cmdb.query("hosts", {"limit": 1000})


async def test_outage_is_injectable_and_read_only(cmdb: ServiceNowCmdbMock) -> None:
    registry = ConnectorRegistry()
    await registry.register(cmdb)
    runner = registry.runner("servicenow-cmdb")
    assert runner.description.actions == []
    cmdb.inject_failure(FailureMode.UNREACHABLE)
    with pytest.raises(ConnectorUnavailableError):
        await runner.query("services", {})


def test_editing_the_cmdb(cmdb: ServiceNowCmdbMock) -> None:
    before = cmdb.snapshot()
    cmdb.move_host(demo.LAPTOP_NAME, "AT-1044")
    cmdb.set_owner("AA-1107", "nammann", "Nadia Ammann")
    after = cmdb.snapshot()
    assert before != after
    with pytest.raises(KeyError):
        cmdb.move_host(demo.LAPTOP_NAME, "AT-9999")
    assert ServiceNowCmdbMock().snapshot() == before, "every mock starts from the baseline"
