"""Everything the mocks hand out is fictional: documentation IPs, .example domains."""

import ipaddress
import re
from datetime import UTC, datetime

import pytest

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import MockSuite, run_scenario
from vibesoar_connectors_mock.examples import EXAMPLE_QUERIES
from vibesoar_contracts.base import JsonValue

DOC_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?![\d.])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+)")
URL = re.compile(r"https?://([^/\s:]+)")
FQDN_KEYS = {"computerDnsName", "fqdn", "address", "remoteMachine", "psmAddress"}
MAC = re.compile(r"\b(?:[0-9A-F]{2}:){5}[0-9A-F]{2}\b", re.IGNORECASE)
REAL_TLDS = re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:com|net|org|ch|de|eu|io|ru|cn)\b")


def strings(value: JsonValue, key: str = "") -> list[tuple[str, str]]:
    if isinstance(value, str):
        return [(key, value)]
    if isinstance(value, list):
        return [pair for item in value for pair in strings(item, key)]
    if isinstance(value, dict):
        return [pair for k, v in value.items() for pair in strings(v, k)]
    return []


def assert_fictional(pairs: list[tuple[str, str]]) -> None:
    for key, text in pairs:
        for found in IPV4.findall(text):
            address = ipaddress.ip_address(found)
            assert address == ipaddress.ip_address("0.0.0.0") or any(  # noqa: S104 an address compared in text, not a bind
                address in network for network in DOC_NETWORKS
            ), f"{key}: {text}"
        for domain in EMAIL.findall(text) + URL.findall(text):
            assert domain.lower().endswith(".example"), f"{key}: {text}"
        if key in FQDN_KEYS:
            assert text.endswith(".example"), f"{key}: {text}"
        for mac in MAC.findall(text):
            assert mac.upper().startswith("00:00:5E:00:53:"), f"{key}: {text}"
        assert not REAL_TLDS.search(text), f"{key}: {text}"


async def test_scenario_output_is_fictional() -> None:
    result = await run_scenario("sec-inc-48213", start=datetime(2026, 10, 27, 7, 31, tzinfo=UTC))
    payload: JsonValue = result.model_dump(mode="json")
    pairs = strings(payload)
    assert len(pairs) > 500
    assert_fictional(pairs)


async def test_query_answers_are_fictional(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    for (connector_id, kind), params in EXAMPLE_QUERIES.items():
        result = await registry.runner(connector_id).query(kind, params)
        assert_fictional(strings(result.model_dump(mode="json")))
    assert replayed is not None


@pytest.mark.parametrize(
    "bad",
    [
        ("ip", "8.8.8.8"),
        ("x", "a@example.com"),
        ("fqdn", "srv.corp.local"),
        ("x", "https://evil.com/x"),
        ("mac", "3C:22:FB:01:02:03"),
    ],
)
def test_checker_rejects_real_data(bad: tuple[str, str]) -> None:
    with pytest.raises(AssertionError):
        assert_fictional([bad])
