"""No mock opens a network socket outside localhost (NFR-01, NFR-02)."""

import socket
from collections.abc import Iterator

import pytest

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import build_suite, run_scenario
from vibesoar_connectors_mock.cli import main
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS, EXAMPLE_QUERIES

LOCAL = {"localhost", "127.0.0.1", "::1"}


class Guard:
    def __init__(self) -> None:
        self.attempts: list[str] = []

    def check(self, host: object) -> None:
        name = host.decode() if isinstance(host, bytes) else str(host)
        if name not in LOCAL:
            self.attempts.append(name)
            msg = f"network access to {name} attempted"
            raise OSError(msg)


@pytest.fixture
def guard(monkeypatch: pytest.MonkeyPatch) -> Iterator[Guard]:
    guard = Guard()
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_getaddrinfo = socket.getaddrinfo

    def _host(address: tuple[object, ...] | str | bytes) -> object:
        return address[0] if isinstance(address, tuple) else address

    def connect(self: socket.socket, address: tuple[object, ...] | str | bytes) -> None:
        if self.family != socket.AF_UNIX:
            guard.check(_host(address))
        real_connect(self, address)

    def connect_ex(self: socket.socket, address: tuple[object, ...] | str | bytes) -> int:
        if self.family != socket.AF_UNIX:
            guard.check(_host(address))
        return real_connect_ex(self, address)

    def getaddrinfo(
        host: bytes | str | None,
        port: bytes | str | int | None,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> object:
        guard.check(host)
        return real_getaddrinfo(host, port, family, type, proto, flags)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    yield guard
    assert guard.attempts == []


def test_guard_catches_outbound_connections(guard: Guard) -> None:
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock,
        pytest.raises(OSError, match="network access"),
    ):
        sock.connect(("203.0.113.47", 443))
    assert guard.attempts == ["203.0.113.47"]
    guard.attempts.clear()


async def test_full_scenario_and_catalog_stay_offline(guard: Guard) -> None:
    suite = build_suite()
    result = await run_scenario("sec-inc-48213", suite=suite)
    assert result.alert is not None
    registry = ConnectorRegistry()
    await suite.register(registry)
    for runner in registry.runners():
        await runner.health()
        await runner.fetch_inventory()
    for (connector_id, kind), params in EXAMPLE_QUERIES.items():
        await registry.runner(connector_id).query(kind, params)
    for index, (action_id, raw) in enumerate(EXAMPLE_ACTION_PARAMS.items()):
        spec, runner = registry.runner_for_action(action_id)
        parsed = spec.parse_params(raw)
        await runner.execute(spec, parsed, dry_run=True, idempotency_key=f"dry-{index}")
        await runner.execute(spec, parsed, dry_run=False, idempotency_key=f"run-{index}")
    assert guard.attempts == []


def test_cli_stays_offline(guard: Guard, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scenario", "sec-inc-48213", "--quiet"]) == 0
    capsys.readouterr()
    assert guard.attempts == []
