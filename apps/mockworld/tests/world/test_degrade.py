"""Acceptance (LV-010, NFR-12): killing the mock world degrades the context sections and
source reads, and nothing else. A real server on 127.0.0.1, stopped and started again."""

import asyncio
import socket
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

import uvicorn

from vibesoar_connector_sdk import (
    ConnectorRegistry,
    ConnectorRunner,
    DevFileSecretsProvider,
    fetch_context_section,
)
from vibesoar_connector_sdk.http import HttpPolicy
from vibesoar_connectors_mock import build_demo_suite, demo
from vibesoar_connectors_mock.remote import connect_sources, connect_suite, world_transport
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ConnectorState, ContextSectionKind, ContextStatus
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds

from .conftest import WorldProviders

K = ContextSectionKind
SectionFetch = Callable[[ConnectorRunner], Awaitable[dict[str, JsonValue]]]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


@asynccontextmanager
async def running(
    worlds: Worlds, provider: DevFileSecretsProvider, port: int
) -> AsyncIterator[None]:
    admin = provider.admin if isinstance(provider, WorldProviders) else provider
    app = create_app(
        MockWorldSettings(), secrets_provider=provider, admin_secrets=admin, worlds=worlds
    )
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False)
    )
    task = asyncio.create_task(server.serve())
    while not server.started:  # noqa: ASYNC110 - uvicorn exposes a flag, no event
        await asyncio.sleep(0.01)
    try:
        yield
    finally:
        server.should_exit = True
        await task


def _query(kind: str, params: dict[str, JsonValue]) -> SectionFetch:
    async def fetch(runner: ConnectorRunner) -> dict[str, JsonValue]:
        result = await runner.query(kind, params)
        items: list[JsonValue] = list(result.items)
        return {"items": items}

    return fetch


SECTIONS: dict[ContextSectionKind, tuple[str, SectionFetch]] = {
    K.ENDPOINT: ("defender-endpoint", _query("device", {"deviceId": demo.LAPTOP})),
    K.VULNERABILITIES: (
        "tenable",
        _query("asset_vulnerabilities", {"deviceId": demo.LAPTOP}),
    ),
    K.NETWORK: ("fortinac", _query("host", {"deviceId": demo.LAPTOP})),
    K.ACCESS: ("active-directory", _query("user_groups", {"userId": "jmeier"})),
}


async def _sections(registry: ConnectorRegistry) -> dict[ContextSectionKind, ContextStatus]:
    found = await asyncio.gather(
        *(
            fetch_context_section(kind, registry.runner(connector), fetch)
            for kind, (connector, fetch) in SECTIONS.items()
        )
    )
    return {section.kind: section.status for section in found}


async def test_killing_the_world_degrades_sections_and_sources_only(
    provider: DevFileSecretsProvider,
) -> None:
    """While the world is down, every section degrades with a message, nothing raises, and
    the host breaker keeps the calls fast instead of hanging. Registering works without the
    world (descriptions are local), so a worker or API that starts while the world is down
    still starts. When the world comes back, one trial call after the breaker's reset closes
    it again (half-open lets one call through at a time), and the sections are filled again.
    """
    port = _free_port()
    worlds = Worlds(World("prod", build_demo_suite(), build_sources(), "demo", "live"))
    policy = HttpPolicy(timeout_seconds=2, breaker_failure_threshold=3, breaker_reset_seconds=0.5)
    transport = world_transport(f"http://127.0.0.1:{port}", provider, policy=policy)
    registry = ConnectorRegistry()
    await connect_suite(transport).register(registry)
    sources = ConnectorRegistry()
    await connect_sources(transport).register(sources)
    since = time.time()

    async with running(worlds, provider, port):
        assert set((await _sections(registry)).values()) == {ContextStatus.OK}
        assert (await sources.runner("defender-xdr").health()).state is ConnectorState.OK

    started = time.monotonic()
    states = await _sections(registry)
    assert set(states.values()) == {ContextStatus.DEGRADED}
    section = await fetch_context_section(
        K.ENDPOINT, registry.runner("defender-endpoint"), SECTIONS[K.ENDPOINT][1]
    )
    assert section.message is not None
    assert "mock-world" in section.message
    assert (await sources.runner("defender-xdr").health()).state is ConnectorState.DOWN
    assert time.monotonic() - started < 5
    assert transport.breaker.state.value == "open"

    late = ConnectorRegistry()
    await connect_suite(transport).register(late)
    assert len(late.runners()) == 13

    async with running(worlds, provider, port):
        await asyncio.sleep(0.6)
        assert (await late.runner("tenable").health()).state is ConnectorState.OK
        assert set((await _sections(late)).values()) == {ContextStatus.OK}
    assert since <= time.time()
