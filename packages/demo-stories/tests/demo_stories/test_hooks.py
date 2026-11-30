"""The mocks' story hooks only add, are idempotent and keep state per suite."""

import pytest

from vibesoar_connectors_mock import MockSuite, build_suite
from vibesoar_connectors_mock.base import Payload
from vibesoar_connectors_mock.tenable import ASSETS

from .support import NOW, START


def test_hooks_are_idempotent_and_per_suite(suite: MockSuite) -> None:
    other = build_suite(now=lambda: NOW)
    ad, entra = suite.active_directory, suite.entra_id
    assert ad.add_user("u10001", "Staff ZH (u10001)", "Finance ZH", "Accountant")
    assert not ad.add_user("u10001", "Staff ZH (u10001)", "Finance ZH", "Accountant")
    assert not ad.add_user("jmeier", "Jana Meier", "Finance ZH", "Accountant"), "baseline kept"
    assert entra.add_user("u10001", "Staff ZH (u10001)", "Finance ZH", "Accountant")
    assert not entra.add_user("u10001", "Staff ZH (u10001)", "Finance ZH", "Accountant")
    assert "u10001" not in other.active_directory.users
    assert "u10001" not in other.entra_id.users

    assert ad.add_group("gg-x", "GG-X", "test group")
    assert not ad.add_group("gg-x", "GG-X", "test group")
    assert ad.add_membership("u10001", "gg-x", None)
    assert not ad.add_membership("u10001", "gg-x", "ACC-REQ-1234")
    assert ad.members[("u10001", "gg-x")] is None

    device = "device:pay-zh-t-app01"
    assert suite.tenable.add_asset(device, {"uuid": "x", "fqdn": "a.example"})
    assert not suite.tenable.add_asset(device, {"uuid": "y", "fqdn": "b.example"})
    finding: Payload = {"pluginId": 1, "severity": "low"}
    assert suite.tenable.add_finding(device, finding)
    assert not suite.tenable.add_finding(device, finding)
    assert device not in ASSETS, "the module baseline never changes"
    assert device not in other.tenable.assets


def test_hooks_refuse_conflicts(suite: MockSuite) -> None:
    gate = suite.fortigate
    assert gate.add_address("X-Net", "198.51.100.0/28", "x")
    with pytest.raises(ValueError, match="another subnet"):
        gate.add_address("X-Net", "198.51.100.16/28", "x")

    def policy(name: str) -> bool:
        return gate.add_policy(
            500,
            name=name,
            src_zone="a",
            dst_zone="b",
            sources=["X-Net"],
            destinations=["all"],
            services=["HTTPS"],
            action="accept",
            comments="x",
            provenance={"requestTicketId": None, "reason": "test"},
        )

    assert policy("P500")
    assert not policy("P500")
    with pytest.raises(ValueError, match="already exists"):
        policy("Other")
    nac = suite.fortinac
    with pytest.raises(ValueError, match="already belongs"):
        nac.add_host(
            "device:x-zh-01",
            name="X-ZH-01",
            ip="198.51.100.5",
            mac="00:00:5E:00:53:F0",
            switch="s",
            port="p",
            vlan=120,
            zone_id="zone:elsewhere",
        )
    with pytest.raises(ValueError, match="required"):
        suite.defender_office.add_message("e1", "mail:x", START, {"subject": "s"})
    with pytest.raises(ValueError, match="sha256"):
        suite.anyrun.add_report("e1", "nothex", START, {}, [])


async def test_an_unpublished_alert_is_queried_but_not_fetched(suite: MockSuite) -> None:
    mde = suite.defender_endpoint
    assert mde.add_machine(
        "device:pay-zh-t-app01",
        machine_id="a" * 40,
        name="PAY-ZH-T-APP01",
        ip="198.51.100.203",
        os_platform="WindowsServer2022",
        group="ZH-Servers-Test",
    )
    assert not mde.add_machine(
        "device:laptop-zh-0412",
        machine_id="b" * 40,
        name="LAPTOP-ZH-0412",
        ip="192.0.2.45",
        os_platform="Windows11",
        group="ZH-Clients",
    ), "the baseline machine is kept"
    mde.raise_alert("e1", "device:pay-zh-t-app01", START, [], {"id": "a1"}, publish=False)
    assert [a["id"] for a in mde.alerts] == ["a1"]
    assert [e for e in await mde.fetch_events(START) if e.kind == "alert"] == []
    assert mde.machines["device:laptop-zh-0412"]["id"] != "b" * 40
