"""The mocks enforce the declared rate limits as a real tenant does (NB-094): ``429`` with
``Retry-After`` beyond a window, the refused call not counted, only when the mock world
asks for it (``VIBESOAR_MOCK_WORLD_RATE_LIMITS=declared``)."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import httpx
import pytest

from vibesoar_connector_sdk import DevFileSecretsProvider, RateLimitedError
from vibesoar_connector_sdk.http import HttpPolicy
from vibesoar_connectors_mock import build_suite, demo, ensure_dev_secrets
from vibesoar_connectors_mock.rate_limits import (
    ENV,
    RateLimiter,
    declared_limits,
    enforce_declared_limits,
)
from vibesoar_connectors_mock.remote import PROD_TENANT, connect_suite, world_transport
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds

ROOT: Final = Path(__file__).resolve().parents[3]
CAPABILITIES: Final = ROOT / "capabilities"
CONNECTORS: Final = ROOT / "connectors"
MDE: Final = "defender-endpoint"
SINCE: Final = datetime(2026, 11, 11, 6, 0, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.at = 0.0

    def __call__(self) -> float:
        return self.at


def test_the_shipped_declarations_name_the_mocks_reads() -> None:
    """Tenable publishes no limit, so none is declared."""
    limits = declared_limits(CAPABILITIES, CONNECTORS)
    mde = limits[MDE]
    assert mde.budget_of("connector", "fetch_events") == "list-alerts"
    assert mde.budget_of("connector", "query:alerts") == "list-alerts"
    assert mde.budget_of("connector", "fetch_inventory") == "list-machines"
    assert mde.budget_of("connector", "query:device") is None
    assert limits["entra-id"].budget_of("connector", "query:sign_ins") == "sign-in-logs"
    assert limits["defender-xdr"].budget_of("source", "fetch_events") == "security-alerts"
    assert "tenable" not in limits


async def test_a_read_over_the_window_is_refused_with_retry_after_and_not_counted() -> None:
    """Microsoft allows 100 calls a minute. ``query:alerts`` is the same API as
    ``fetch_events``, ``query:device`` another one that is not limited. Retry-After counts
    until the first call leaves the minute; then a read passes, as the refused one was not
    counted."""
    clock = Clock()
    suite = build_suite()
    mde = suite.defender_endpoint
    limited = enforce_declared_limits(
        [mde], role="connector", limits=declared_limits(CAPABILITIES, CONNECTORS), clock=clock
    )
    assert limited == [MDE]
    for _ in range(100):
        await mde.fetch_events(SINCE)
        clock.at += 0.1
    with pytest.raises(RateLimitedError) as raised:
        await mde.query("alerts", {"deviceId": demo.LAPTOP})
    assert raised.value.retry_after_seconds == 51.0
    await mde.query("device", {"deviceId": demo.LAPTOP})
    clock.at = 60.0
    await mde.fetch_events(SINCE)


async def test_the_hour_window_holds_after_the_minutes_pass() -> None:
    """Sixty calls a minute stay inside the minute window; the first call leaves the hour
    window at 3,600 s."""
    clock = Clock()
    suite = build_suite()
    mde = suite.defender_endpoint
    enforce_declared_limits(
        [mde], role="connector", limits=declared_limits(CAPABILITIES, CONNECTORS), clock=clock
    )
    for _ in range(1500):
        await mde.fetch_events(SINCE)
        clock.at += 1.0
    with pytest.raises(RateLimitedError) as raised:
        await mde.fetch_events(SINCE)
    assert raised.value.retry_after_seconds == 2100.0


async def test_the_mock_world_answers_429_with_retry_after(tmp_path: Path) -> None:
    """The client reads Retry-After from the header, as the product sends it."""
    path = tmp_path / "secrets.json"
    ensure_dev_secrets(path)
    provider = DevFileSecretsProvider(path)
    clock = Clock()
    suite = build_suite()
    enforce_declared_limits(
        suite.all(), role="connector", limits=declared_limits(CAPABILITIES, CONNECTORS), clock=clock
    )
    sources = build_sources(generate=False, scheduled_outages=False)
    app = create_app(
        MockWorldSettings(),
        secrets_provider=provider,
        admin_secrets=DevFileSecretsProvider(tmp_path / "admin.json"),
        worlds=Worlds(World(PROD_TENANT, suite, sources, "inventory", "off")),
        load_planters=False,
    )
    transport = world_transport(
        "http://mock-world",
        provider,
        policy=HttpPolicy(max_retries=0),
        transport=httpx.ASGITransport(app=app),
    )
    remote = connect_suite(transport)
    mde = next(c for c in remote.all() if c.connector_id == MDE)
    for _ in range(100):
        await mde.fetch_events(SINCE)
    with pytest.raises(RateLimitedError) as raised:
        await mde.fetch_events(SINCE)
    assert raised.value.retry_after_seconds == 60.0


def test_the_suites_enforce_only_when_the_world_asks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV, raising=False)
    assert build_suite().defender_endpoint._rate_limiter is None
    monkeypatch.setenv(ENV, "declared")
    monkeypatch.setenv("VIBESOAR_NOTEBOOKS_BASELINE_DIR", str(CAPABILITIES))
    monkeypatch.setenv("VIBESOAR_CONNECTOR_BASELINE_DIR", str(CONNECTORS))
    limiter = build_suite().defender_endpoint._rate_limiter
    assert isinstance(limiter, RateLimiter)
    source = build_sources(generate=False).entra_protection
    assert isinstance(source._rate_limiter, RateLimiter)
