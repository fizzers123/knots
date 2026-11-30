import asyncio
import json
import secrets
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import pytest

from vibesoar_connector_sdk import (
    REDACTED,
    ActionParams,
    CircuitBreaker,
    CircuitOpenError,
    Connector,
    ConnectorDescription,
    ConnectorEvent,
    ConnectorRegistry,
    ConnectorRunner,
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    DevFileSecretsProvider,
    DuplicateRegistrationError,
    ExecutionResult,
    HealthReport,
    InvalidConnectorResponseError,
    PermanentConnectorError,
    RateLimitedError,
    UnknownConnectorError,
    fetch_context_section,
)
from vibesoar_connector_sdk.testing import DeviceTargets, FakeConnector
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ConnectorState, ContextSectionKind, ContextStatus

SINCE = datetime(2026, 10, 27, 7, 0, tzinfo=UTC)


@pytest.fixture
def token() -> str:
    return secrets.token_urlsafe(24)


@pytest.fixture
def provider(tmp_path: Path, token: str) -> DevFileSecretsProvider:
    path = tmp_path / "dev-secrets.json"
    path.write_text(json.dumps({"fake-edr/api-token": token, "fake-b/api-token": token[::-1]}))
    return DevFileSecretsProvider(path)


async def registered(
    connector: FakeConnector, provider: DevFileSecretsProvider, threshold: int = 3
) -> tuple[ConnectorRegistry, ConnectorRunner]:
    registry = ConnectorRegistry(
        redactor=provider.redactor,
        breaker_factory=lambda: CircuitBreaker(failure_threshold=threshold),
        call_timeout_seconds=0.5,
    )
    return registry, await registry.register(connector)


def isolate(n: int = 1) -> DeviceTargets:
    return DeviceTargets(device_ids=[f"device:d{i}" for i in range(n)])


def test_fake_connector_satisfies_the_protocol() -> None:
    assert isinstance(FakeConnector(), Connector)


async def test_register_builds_the_catalog(provider: DevFileSecretsProvider) -> None:
    registry, runner = await registered(FakeConnector(), provider)
    assert runner.connector_id == "fake-edr"
    assert "fake.isolate_device" in registry.catalog
    spec, found = registry.runner_for_action("fake.isolate_device")
    assert found is runner
    assert spec.connector_id == "fake-edr"
    with pytest.raises(DuplicateRegistrationError):
        await registry.register(FakeConnector())
    with_the_same_action_ids = FakeConnector(connector_id="other-edr")
    with pytest.raises(DuplicateRegistrationError):
        await registry.register(with_the_same_action_ids)
    with pytest.raises(UnknownConnectorError):
        registry.runner("nope")


async def test_register_rejects_an_invalid_description(provider: DevFileSecretsProvider) -> None:
    class Broken(FakeConnector):
        async def describe(self) -> ConnectorDescription:
            return ConnectorDescription.model_construct(
                id="Not A Slug", product="", capabilities=[]
            )

    with pytest.raises(InvalidConnectorResponseError):
        await ConnectorRegistry().register(Broken())

    class Foreign(FakeConnector):
        async def describe(self) -> ConnectorDescription:
            base = await super().describe()
            actions_that_still_name_fake_edr = base.actions
            return ConnectorDescription(
                id="foreign",
                product=base.product,
                capabilities=base.capabilities,
                actions=actions_that_still_name_fake_edr,
            )

    with pytest.raises(InvalidConnectorResponseError, match="names connector"):
        await ConnectorRegistry().register(Foreign())


async def test_execute_passes_validated_params_and_key(provider: DevFileSecretsProvider) -> None:
    connector = FakeConnector(secrets=provider)
    registry, runner = await registered(connector, provider)
    spec = registry.catalog.get("fake.isolate_device")

    result = await runner.execute(spec, isolate(2), dry_run=True, idempotency_key="key-00000001")

    assert result.dry_run is True
    assert result.targets == ["device:d0", "device:d1"]
    assert connector.calls[0].idempotency_key == "key-00000001"
    assert connector.calls[0].dry_run is True


async def test_execute_rejects_spec_of_another_connector(provider: DevFileSecretsProvider) -> None:
    registry = ConnectorRegistry(redactor=provider.redactor)
    await registry.register(FakeConnector())
    other = await registry.register(FakeConnector(connector_id="fake-b", area="fakeb"))
    spec = registry.catalog.get("fake.isolate_device")
    with pytest.raises(UnknownConnectorError):
        await other.execute(spec, isolate(), dry_run=False, idempotency_key="key-00000001")


async def test_timeout_is_enforced_and_counted(provider: DevFileSecretsProvider) -> None:
    """The connector takes 2 s; the action's timeout is 1 s and a plain call's 0.5 s."""
    connector = FakeConnector(delay_seconds=2.0)
    registry, runner = await registered(connector, provider)
    spec_with_a_one_second_timeout = registry.catalog.get("fake.isolate_device")

    with pytest.raises(ConnectorTimeoutError):
        await runner.execute(
            spec_with_a_one_second_timeout, isolate(), dry_run=False, idempotency_key="key-00000001"
        )
    with pytest.raises(ConnectorTimeoutError):
        await runner.fetch_inventory()
    assert runner.breaker.consecutive_failures == 2


async def test_circuit_opens_and_fails_fast(provider: DevFileSecretsProvider) -> None:
    connector = FakeConnector(fail_with=ConnectionError("refused"))
    _, runner = await registered(connector, provider, threshold=2)

    for _ in range(2):
        with pytest.raises(ConnectorUnavailableError):
            await runner.fetch_events(SINCE)
    calls_before = len(connector.operations)
    with pytest.raises(CircuitOpenError):
        await runner.fetch_events(SINCE)

    assert len(connector.operations) == calls_before, "open circuit must not call the product"
    assert runner.status().state is ConnectorState.CIRCUIT_OPEN
    assert (await runner.health()).state is ConnectorState.CIRCUIT_OPEN


async def test_permanent_errors_do_not_trip_the_breaker(provider: DevFileSecretsProvider) -> None:
    connector = FakeConnector(fail_with=PermanentConnectorError("device unknown"))
    registry, runner = await registered(connector, provider, threshold=1)
    spec = registry.catalog.get("fake.isolate_device")
    for _ in range(3):
        with pytest.raises(PermanentConnectorError, match="device unknown"):
            await runner.execute(spec, isolate(), dry_run=False, idempotency_key="key-00000001")
    assert runner.status().state is ConnectorState.OK


async def test_rate_limit_keeps_retry_after(provider: DevFileSecretsProvider) -> None:
    connector = FakeConnector(fail_with=RateLimitedError("slow down", retry_after_seconds=7))
    _, runner = await registered(connector, provider)
    with pytest.raises(RateLimitedError) as info:
        await runner.query("device", {})
    assert info.value.retry_after_seconds == 7


async def test_unexpected_exception_type_hides_its_message(
    provider: DevFileSecretsProvider,
) -> None:
    connector = FakeConnector(fail_with=KeyError("https://edr.example/?apikey=abc123def"))
    _, runner = await registered(connector, provider)
    with pytest.raises(ConnectorUnavailableError) as info:
        await runner.fetch_inventory()
    assert "apikey" not in str(info.value)
    assert "KeyError" in str(info.value)
    assert info.value.__cause__ is None
    assert info.value.__suppress_context__


async def test_invalid_responses_are_rejected(provider: DevFileSecretsProvider) -> None:
    """A malformed item is rejected and counted; it does not fail the whole call."""

    class Liar(FakeConnector):
        async def execute(
            self,
            action_id: str,
            params: ActionParams,
            *,
            dry_run: bool,
            idempotency_key: str,
        ) -> ExecutionResult:
            """Claims to have acted although a dry run was requested."""
            return ExecutionResult(dry_run=not dry_run)

        async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
            bypassing_validation = ConnectorEvent.model_construct(
                id="", kind="alert", occurred_at=since
            )
            return [bypassing_validation]

    registry, runner = await registered(Liar(), provider)
    spec = registry.catalog.get("fake.isolate_device")
    with pytest.raises(InvalidConnectorResponseError, match="dry_run"):
        await runner.execute(spec, isolate(), dry_run=True, idempotency_key="key-00000001")
    assert await runner.fetch_events(SINCE) == []
    assert runner.rejected_count("fetch_events") == 1


async def test_list_items_are_validated_one_by_one(provider: DevFileSecretsProvider) -> None:
    """The product answered: rejected items never open the circuit, so the next poll runs."""

    class Mixed(FakeConnector):
        async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
            good = ConnectorEvent(id="evt-1", kind="alert", occurred_at=since)
            poison_bypassing_validation = ConnectorEvent.model_construct(
                id="", kind="alert", occurred_at=since
            )
            return [poison_bypassing_validation, good, poison_bypassing_validation]

    _registry, runner = await registered(Mixed(), provider, threshold=1)
    events = await runner.fetch_events(SINCE)
    assert [e.id for e in events] == ["evt-1"]
    assert runner.rejected_count("fetch_events") == 2
    assert runner.rejected_count("fetch_inventory") == 0
    assert runner.last_rejection is not None
    assert "item rejected" in runner.last_rejection
    assert runner.breaker.allow()
    assert [e.id for e in await runner.fetch_events(SINCE)] == ["evt-1"]
    assert runner.rejected_count("fetch_events") == 4


async def test_a_non_list_answer_is_still_rejected(provider: DevFileSecretsProvider) -> None:
    class NotAList(FakeConnector):
        async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
            """The runner must not trust the annotation of a connector."""
            return cast("list[ConnectorEvent]", {"id": "evt-1"})

    _registry, runner = await registered(NotAList(), provider)
    with pytest.raises(InvalidConnectorResponseError, match="expected a list"):
        await runner.fetch_events(SINCE)


async def test_credentials_never_leave_the_runner(
    provider: DevFileSecretsProvider, token: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Acceptance: credentials never appear in action results (NFR-08)."""
    connector = FakeConnector(secrets=provider, leak_secret=True)
    registry, runner = await registered(connector, provider)
    spec = registry.catalog.get("fake.isolate_device")

    result = await runner.execute(spec, isolate(), dry_run=False, idempotency_key="key-00000001")
    query = await runner.query("device", {"deviceId": "device:d0"})
    health = await runner.health()

    dumped = json.dumps(
        [
            result.model_dump(mode="json"),
            query.model_dump(mode="json"),
            health.model_dump(mode="json"),
            runner.status().model_dump(mode="json"),
        ]
    )
    assert token not in dumped
    assert REDACTED in dumped

    connector.fail_with = ConnectionError("refused")
    with pytest.raises(ConnectorUnavailableError) as info:
        await runner.execute(spec, isolate(), dry_run=False, idempotency_key="key-00000002")
    assert token not in str(info.value)
    assert token not in runner.status().model_dump_json()
    assert token not in caplog.text


async def test_health_failure_reports_down(provider: DevFileSecretsProvider) -> None:
    _, runner = await registered(FakeConnector(fail_with=OSError("no route")), provider)
    report = await runner.health()
    assert report.state is ConnectorState.DOWN
    assert runner.status().state is ConnectorState.DOWN


async def test_registry_statuses(provider: DevFileSecretsProvider) -> None:
    registry = ConnectorRegistry(redactor=provider.redactor)
    await registry.register(FakeConnector(connector_id="fake-b", area="fakeb"))
    await registry.register(FakeConnector())
    assert [s.id for s in registry.statuses()] == ["fake-b", "fake-edr"]
    assert all(s.state is ConnectorState.OK for s in registry.statuses())


async def test_failing_connector_degrades_only_its_section(
    provider: DevFileSecretsProvider,
) -> None:
    """Acceptance: a failing connector marks only its context section as degraded (NFR-12)."""
    registry = ConnectorRegistry(redactor=provider.redactor)
    edr = await registry.register(FakeConnector())
    vuln = await registry.register(
        FakeConnector(
            connector_id="fake-tenable",
            area="fakevuln",
            fail_with=ConnectionError("503 from scanner"),
        )
    )

    async def endpoint(runner: ConnectorRunner) -> Mapping[str, JsonValue]:
        items = await runner.fetch_inventory()
        return {"devices": [item.display_name for item in items]}

    async def vulnerabilities(runner: ConnectorRunner) -> Mapping[str, JsonValue]:
        result = await runner.query("device", {"deviceId": "device:laptop-zh-0412"})
        return {"findings": len(result.items)}

    async def broken_parser(runner: ConnectorRunner) -> Mapping[str, JsonValue]:
        await runner.fetch_inventory()
        raise KeyError("parser bug")

    sections = await asyncio.gather(
        fetch_context_section(ContextSectionKind.ENDPOINT, edr, endpoint),
        fetch_context_section(ContextSectionKind.VULNERABILITIES, vuln, vulnerabilities),
        fetch_context_section(ContextSectionKind.NETWORK, edr, broken_parser),
    )

    by_kind = {s.kind: s for s in sections}
    assert by_kind[ContextSectionKind.ENDPOINT].status is ContextStatus.OK
    assert by_kind[ContextSectionKind.ENDPOINT].data == {"devices": ["LAPTOP-ZH-0412"]}
    degraded = by_kind[ContextSectionKind.VULNERABILITIES]
    assert degraded.status is ContextStatus.DEGRADED
    assert degraded.source == "fake-tenable"
    assert degraded.message is not None
    assert "fake-tenable" in degraded.message
    assert by_kind[ContextSectionKind.NETWORK].status is ContextStatus.DEGRADED
    statuses = {s.id: s.state for s in registry.statuses()}
    assert statuses == {"fake-edr": ConnectorState.OK, "fake-tenable": ConnectorState.DEGRADED}


class _ChattyHealth(FakeConnector):
    """A product whose health answer carries a long, multi-line text with its token."""

    async def health(self) -> HealthReport:
        token = await self._token()
        leak = token.get_secret_value() if token is not None else ""
        text = f"slow\nline {leak} " + "x" * 400
        return HealthReport(state=ConnectorState.DEGRADED, message=text[:500])


async def test_health_messages_are_redacted_one_line_and_bounded(
    provider: DevFileSecretsProvider, token: str
) -> None:
    """LR-11: a product's own health text goes through the redactor and is bounded."""
    _, runner = await registered(_ChattyHealth(secrets=provider), provider)
    report = await runner.health()
    assert report.state is ConnectorState.DEGRADED
    message = report.message or ""
    assert token not in message
    assert REDACTED in message
    assert "\n" not in message
    assert len(message) <= 300
    assert token not in runner.status().model_dump_json()
