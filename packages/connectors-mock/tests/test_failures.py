from collections.abc import Callable
from datetime import UTC, datetime

import pytest

from vibesoar_connector_sdk import (
    CircuitOpenError,
    ConnectorRegistry,
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    RateLimitedError,
    fetch_context_section,
)
from vibesoar_connector_sdk.runner import ConnectorRunner
from vibesoar_connectors_mock import FailureInjection, FailureMode, MockSuite, demo
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ConnectorState, ContextSectionKind, ContextStatus


async def _vulns(runner: ConnectorRunner) -> dict[str, JsonValue]:
    result = await runner.query("asset_vulnerabilities", {"deviceId": demo.LAPTOP})
    items: list[JsonValue] = list(result.items)
    return {"findings": items}


async def _endpoint(runner: ConnectorRunner) -> dict[str, JsonValue]:
    result = await runner.query("device", {"deviceId": demo.LAPTOP})
    return dict(result.items[0])


async def test_timeout_is_enforced_by_the_runner(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    replayed.tenable.inject_failure(FailureMode.TIMEOUT, hang_seconds=30)
    with pytest.raises(ConnectorTimeoutError):
        await registry.runner("tenable").fetch_inventory()


async def test_timeout_raises_after_hanging(replayed: MockSuite) -> None:
    replayed.tenable.inject_failure(FailureMode.TIMEOUT, hang_seconds=0.01)
    with pytest.raises(ConnectorTimeoutError, match="did not answer"):
        await replayed.tenable.fetch_inventory()


async def test_server_error_is_unavailable(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    replayed.fortigate.inject_failure(FailureMode.SERVER_ERROR)
    with pytest.raises(ConnectorUnavailableError, match="HTTP 500"):
        await registry.runner("fortigate").query("address_objects", {})


async def test_rate_limit_carries_retry_after(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    replayed.entra_id.inject_failure(FailureMode.RATE_LIMIT, retry_after_seconds=12)
    spec, runner = registry.runner_for_action("entra.revoke_sessions")
    params = spec.parse_params(EXAMPLE_ACTION_PARAMS["entra.revoke_sessions"])
    with pytest.raises(RateLimitedError) as caught:
        await runner.execute(spec, params, dry_run=False, idempotency_key="rl-1")
    assert caught.value.retry_after_seconds == 12
    assert replayed.entra_id.sessions_valid_from["jmeier"] is None


async def test_unreachable_reports_down(replayed: MockSuite, registry: ConnectorRegistry) -> None:
    replayed.cyberark.inject_failure(FailureMode.UNREACHABLE)
    report = await registry.runner("cyberark").health()
    assert report.state is ConnectorState.DOWN
    assert "connection refused" in (report.message or "")


async def test_failure_for_n_calls_then_recovers(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    replayed.anyrun.inject_failure(FailureMode.SERVER_ERROR, times=2)
    runner = registry.runner("anyrun")
    for _ in range(2):
        with pytest.raises(ConnectorUnavailableError):
            await runner.fetch_inventory()
    assert await runner.fetch_inventory()


async def test_failure_limited_to_one_operation(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    replayed.defender_endpoint.inject_failure(
        FailureMode.SERVER_ERROR, operations=frozenset({"execute"})
    )
    runner = registry.runner("defender-endpoint")
    assert (await runner.health()).state is ConnectorState.OK
    assert await runner.fetch_events(replayed_epoch())
    spec = registry.catalog.get("endpoint.isolate")
    with pytest.raises(ConnectorUnavailableError):
        await runner.execute(
            spec,
            spec.parse_params(EXAMPLE_ACTION_PARAMS["endpoint.isolate"]),
            dry_run=False,
            idempotency_key="iso-fail",
        )
    replayed.defender_endpoint.clear_failure()
    result = await runner.execute(
        spec,
        spec.parse_params(EXAMPLE_ACTION_PARAMS["endpoint.isolate"]),
        dry_run=False,
        idempotency_key="iso-fail",
    )
    assert result.targets == ["device:laptop-zh-0388"]


async def test_repeated_failures_open_the_circuit(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    replayed.tenable.inject_failure(FailureMode.SERVER_ERROR)
    runner = registry.runner("tenable")
    for _ in range(3):
        with pytest.raises(ConnectorUnavailableError):
            await runner.fetch_inventory()
    calls = len(replayed.tenable.operations)
    with pytest.raises(CircuitOpenError):
        await runner.fetch_inventory()
    assert len(replayed.tenable.operations) == calls
    assert runner.status().state is ConnectorState.CIRCUIT_OPEN


async def test_tenable_outage_degrades_only_its_section(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    replayed.tenable.inject_failure(FailureMode.UNREACHABLE)
    vulns = await fetch_context_section(
        ContextSectionKind.VULNERABILITIES, registry.runner("tenable"), _vulns
    )
    endpoint = await fetch_context_section(
        ContextSectionKind.ENDPOINT, registry.runner("defender-endpoint"), _endpoint
    )
    assert vulns.status is ContextStatus.DEGRADED
    assert endpoint.status is ContextStatus.OK
    assert endpoint.data["isolationState"] == "Isolated"


INVALID_INJECTIONS: list[Callable[[], FailureInjection]] = [
    lambda: FailureInjection(FailureMode.TIMEOUT, times=0),
    lambda: FailureInjection(FailureMode.TIMEOUT, operations=frozenset({"describe"})),
    lambda: FailureInjection(FailureMode.TIMEOUT, operations=frozenset()),
    lambda: FailureInjection(FailureMode.TIMEOUT, hang_seconds=0),
    lambda: FailureInjection(FailureMode.RATE_LIMIT, retry_after_seconds=-1),
]


@pytest.mark.parametrize("build", INVALID_INJECTIONS)
def test_invalid_injection_is_refused(build: Callable[[], FailureInjection]) -> None:
    with pytest.raises(ValueError, match="must"):
        build()


async def test_describe_never_fails(replayed: MockSuite) -> None:
    replayed.citrix.inject_failure(FailureMode.UNREACHABLE)
    assert (await replayed.citrix.describe()).id == "citrix"


def replayed_epoch() -> datetime:
    return datetime(2000, 1, 1, tzinfo=UTC)
