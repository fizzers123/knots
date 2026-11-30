"""Egress (CG2): the allowlist, the denied ranges, the resolved-address check and the
pinned connection. The pinning tests run a real HTTP server on loopback and a resolver
that maps a name no DNS knows to it, so a passing request proves the connection went to
the checked address."""

import asyncio
import ipaddress
import json
from collections.abc import AsyncIterator, Iterable
from pathlib import Path

import httpcore
import pytest

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    EgressConfigError,
    EgressPolicy,
    Inputs,
    RequestBroker,
)
from vibesoar_connector_sdk.http import (
    EgressDeniedError,
    HttpPolicy,
    HttpTransport,
    PinnedNetworkBackend,
    Resolver,
)

from .conftest import TOKEN, XDR_BASE, instance, xdr_definition

PRODUCT = frozenset({"product"})
REF = "product/api-token"
UNSPECIFIED = "0.0.0.0"  # noqa: S104 - an address under test, nothing binds


def test_the_allowlist_takes_names_suffixes_and_networks() -> None:
    policy = EgressPolicy(["edr.bank.example", ".graph.bank.example", "192.0.2.0/24"])
    assert policy.host_allowed("edr.bank.example")
    assert policy.host_allowed("EDR.Bank.Example")
    assert policy.host_allowed("eu.graph.bank.example")
    the_name_a_suffix_is_below = "graph.bank.example"
    with_a_trailing_dot = "edr.bank.example."
    assert not policy.host_allowed(the_name_a_suffix_is_below)
    assert not policy.host_allowed("edr.bank.example.evil.example")
    assert not policy.host_allowed(with_a_trailing_dot)
    assert policy.host_allowed("192.0.2.10")
    assert not policy.host_allowed("198.51.100.1")
    a_number_the_resolver_reads_as_an_ip = "134744072"
    assert not policy.host_allowed(a_number_the_resolver_reads_as_an_ip)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "169.254.169.254",
        UNSPECIFIED,
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "224.0.0.1",
    ],
)
def test_denied_ranges_are_refused_unless_listed(address: str) -> None:
    ip = ipaddress.ip_address(address)
    assert not EgressPolicy(["edr.bank.example"]).address_allowed(ip)
    network = "::/0" if ip.version == 6 and address != "::ffff:127.0.0.1" else "0.0.0.0/0"
    assert EgressPolicy(["edr.bank.example", network]).address_allowed(ip)


def test_the_knots_service_networks_are_denied() -> None:
    policy = EgressPolicy(["edr.bank.example"], denied=["10.20.0.0/16"])
    assert not policy.address_allowed(ipaddress.ip_address("10.20.1.5"))
    assert policy.address_allowed(ipaddress.ip_address("10.30.1.5"))
    assert policy.address_allowed(ipaddress.ip_address("203.0.113.47"))


def test_a_broad_listed_network_never_lifts_a_knots_service_network() -> None:
    """CN-040 security review: the bank lists its product range, which contains the
    KNOTS service network; the denied network wins for names and literals alike.

    A built-in range still gives way to a network that names it (the demo's loopback).
    """
    policy = EgressPolicy(["edr.bank.example", "10.0.0.0/8"], denied=["10.20.0.0/16"])
    assert not policy.address_allowed(ipaddress.ip_address("10.20.1.5"))
    assert not policy.address_allowed(ipaddress.ip_address("::ffff:10.20.1.5"))
    assert not policy.host_allowed("10.20.1.5")
    assert policy.address_allowed(ipaddress.ip_address("10.30.1.5"))
    assert policy.host_allowed("10.30.1.5")
    assert EgressPolicy(["127.0.0.0/8"]).address_allowed(ipaddress.ip_address("127.0.0.1"))


def test_from_env_requires_an_allowlist_in_production() -> None:
    unset_is_production: dict[str, str] = {}
    with pytest.raises(EgressConfigError, match="required"):
        EgressPolicy.from_env(unset_is_production)
    with pytest.raises(EgressConfigError, match="required"):
        EgressPolicy.from_env({"VIBESOAR_ENVIRONMENT": "production"})
    demo = EgressPolicy.from_env({"VIBESOAR_ENVIRONMENT": "local"})
    assert demo.host_allowed("mock-world")
    assert demo.host_allowed("localhost")
    assert demo.address_allowed(ipaddress.ip_address("127.0.0.1"))
    assert not demo.host_allowed("edr.bank.example")
    configured = EgressPolicy.from_env(
        {
            "VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST": "edr.bank.example, 192.0.2.0/24",
            "VIBESOAR_CONNECTOR_EGRESS_DENIED": "10.20.0.0/16",
        }
    )
    assert configured.host_allowed("edr.bank.example")
    assert not configured.host_allowed("mock-world")
    assert not configured.address_allowed(ipaddress.ip_address("10.20.0.9"))


def test_a_bad_entry_names_its_position_not_its_value() -> None:
    """A network with host bits set is a typo and refused, and so is a whole top-level domain."""
    with pytest.raises(EgressConfigError) as caught:
        EgressPolicy(["edr.bank.example", "bad_entry!"])
    assert "entry 2" in str(caught.value)
    assert "bad_entry" not in str(caught.value)
    with pytest.raises(EgressConfigError):
        EgressPolicy(["10.0.0.1/8"])
    with pytest.raises(EgressConfigError):
        EgressPolicy([".example"])
    with pytest.raises(EgressConfigError):
        EgressPolicy([])


def test_repr_carries_counts_only() -> None:
    policy = EgressPolicy(["edr.bank.example", "192.0.2.0/24"])
    assert "bank" not in repr(policy)
    assert "192" not in repr(policy)


def test_a_transport_with_a_guard_refuses_a_base_url_off_the_allowlist(tmp_path: Path) -> None:
    secrets = DevFileSecretsProvider(tmp_path / "none.json")
    with pytest.raises(EgressDeniedError) as caught:
        HttpTransport("https://evil.example", secrets, egress=EgressPolicy(["edr.bank.example"]))
    assert caught.value.code == "egress_denied"
    assert "evil" not in str(caught.value)


def test_the_broker_refuses_a_transport_without_a_guard(tmp_path: Path) -> None:
    secrets = DevFileSecretsProvider(tmp_path / "none.json")
    plain = HttpTransport("http://mock-world", secrets)
    with pytest.raises(BrokerRefusedError) as caught:
        RequestBroker(instance("defender-xdr"), xdr_definition(), secrets, plain)
    assert caught.value.code is BrokerRefusal.EGRESS_DENIED
    for_another_base_url = HttpTransport(
        "http://localhost", secrets, egress=EgressPolicy(["localhost"])
    )
    with pytest.raises(BrokerRefusedError) as caught:
        RequestBroker(instance("defender-xdr"), xdr_definition(), secrets, for_another_base_url)
    assert caught.value.code is BrokerRefusal.EGRESS_DENIED


class Server:
    def __init__(self) -> None:
        self.hosts: list[str] = []
        self.port = 0
        self._server: asyncio.Server | None = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        for line in head.decode("latin-1").split("\r\n"):
            if line.lower().startswith("host:"):
                self.hosts.append(line.split(":", 1)[1].strip())
        body = json.dumps({"state": "up"}).encode()
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()

    async def __aenter__(self) -> "Server":
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc: object) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


@pytest.fixture
async def server() -> AsyncIterator[Server]:
    async with Server() as running:
        yield running


def resolver(answers: dict[str, list[str]], calls: list[str] | None = None) -> Resolver:
    async def resolve(host: str, _port: int) -> list[str]:
        if calls is not None:
            calls.append(host)
        return list(answers.get(host, []))

    return resolve


@pytest.fixture
def secrets(tmp_path: Path) -> DevFileSecretsProvider:
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps({"product/api-token": TOKEN}))
    return DevFileSecretsProvider(path)


def pinned(
    secrets: DevFileSecretsProvider,
    port: int,
    allow: Iterable[str],
    answers: dict[str, list[str]],
    calls: list[str] | None = None,
) -> HttpTransport:
    return HttpTransport(
        f"http://product:{port}",
        secrets,
        service="product",
        policy=HttpPolicy(max_retries=0, plain_http_hosts=PRODUCT),
        egress=EgressPolicy(list(allow)),
        resolver=resolver(answers, calls),
    )


async def test_the_connection_is_pinned_to_the_checked_address(
    server: Server, secrets: DevFileSecretsProvider
) -> None:
    calls: list[str] = []
    http = pinned(
        secrets, server.port, ["product", "127.0.0.1/32"], {"product": ["127.0.0.1"]}, calls
    )
    assert await http.request("GET", "/health", token_ref=REF) == {"state": "up"}
    resolved_once_by_the_guards_resolver_never_by_the_os = ["product"]
    assert calls == resolved_once_by_the_guards_resolver_never_by_the_os
    the_name_stays_the_requests_host = [f"product:{server.port}"]
    assert server.hosts == the_name_stays_the_requests_host
    await http.aclose()


@pytest.mark.parametrize(
    "answer", [["127.0.0.1"], ["169.254.169.254"], ["203.0.113.10", "127.0.0.1"]]
)
async def test_a_dns_answer_in_a_denied_range_is_refused(
    server: Server, secrets: DevFileSecretsProvider, answer: list[str]
) -> None:
    http = pinned(secrets, server.port, ["product"], {"product": answer})
    with pytest.raises(EgressDeniedError) as caught:
        await http.request("GET", "/health", token_ref=REF)
    assert caught.value.code == "egress_denied"
    assert "127.0.0.1" not in str(caught.value)
    nothing_was_connected: list[str] = []
    assert server.hosts == nothing_was_connected
    await http.aclose()


async def test_the_broker_reports_egress_denied(provider: DevFileSecretsProvider) -> None:
    http = HttpTransport(
        "http://mock-world",
        provider,
        service="mock-world",
        policy=HttpPolicy(max_retries=0),
        egress=EgressPolicy(["mock-world"]),
        resolver=resolver({"mock-world": ["169.254.169.254"]}),
    )
    broker = RequestBroker(instance("defender-xdr"), xdr_definition(), provider, http)
    with pytest.raises(BrokerRefusedError) as caught:
        await broker.reader().send("health", Inputs(), base_path=XDR_BASE)
    assert caught.value.code is BrokerRefusal.EGRESS_DENIED
    await http.aclose()


class _Stream(httpcore.AsyncNetworkStream):
    def __init__(self, peer: str) -> None:
        self.peer = peer
        self.closed = False

    async def read(
        self,
        max_bytes: int,
        timeout: float | None = None,  # noqa: ASYNC109 httpcore's stream interface
    ) -> bytes:
        return b""

    async def write(
        self,
        buffer: bytes,
        timeout: float | None = None,  # noqa: ASYNC109 httpcore's stream interface
    ) -> None:
        return None

    async def aclose(self) -> None:
        self.closed = True

    def get_extra_info(self, info: str) -> tuple[str, int] | None:
        return (self.peer, 443) if info == "server_addr" else None


class _Backend(httpcore.AsyncNetworkBackend):
    def __init__(self, peer: str) -> None:
        self.peer = peer
        self.connected: list[str] = []
        self.stream: _Stream | None = None

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 httpcore's backend interface
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self.connected.append(host)
        self.stream = _Stream(self.peer)
        return self.stream


async def test_the_peer_address_is_checked_after_the_connect() -> None:
    policy = EgressPolicy(["edr.bank.example"])
    the_socket_ended_up_somewhere_else = "198.51.100.9"
    inner = _Backend(peer=the_socket_ended_up_somewhere_else)
    backend = PinnedNetworkBackend(
        policy, resolver=resolver({"edr.bank.example": ["203.0.113.10"]}), inner=inner
    )
    with pytest.raises(EgressDeniedError):
        await backend.connect_tcp("edr.bank.example", 443)
    the_checked_address_never_the_name = ["203.0.113.10"]
    assert inner.connected == the_checked_address_never_the_name
    assert inner.stream is not None
    assert inner.stream.closed
    good = _Backend(peer="203.0.113.10")
    backend = PinnedNetworkBackend(
        policy, resolver=resolver({"edr.bank.example": ["203.0.113.10"]}), inner=good
    )
    assert await backend.connect_tcp("edr.bank.example", 443) is good.stream


async def test_a_host_off_the_allowlist_is_never_resolved() -> None:
    calls: list[str] = []
    backend = PinnedNetworkBackend(
        EgressPolicy(["edr.bank.example"]), resolver=resolver({}, calls), inner=_Backend("x")
    )
    with pytest.raises(EgressDeniedError):
        await backend.connect_tcp("evil.example", 443)
    with pytest.raises(EgressDeniedError):
        await backend.connect_unix_socket("/run/postgresql/.s.PGSQL.5432")
    assert calls == []
