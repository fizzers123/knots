"""The action engine's hook for the plan shadow of a script-form Act notebook (NB-050, ND9):
after a PROD run, ``shadow.after_action`` gets the run's redacted result and returns at
once; a shadow that raises or takes long never changes or delays the run's result."""

import asyncio
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from uuid import UUID

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ActionParams, ConnectorRegistry, DevFileSecretsProvider
from vibesoar_connector_sdk.testing import FakeConnector
from vibesoar_contracts.actions import ActionRunCreate
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ActionRunStatus
from vibesoar_worker.actions import ActionService
from vibesoar_worker.connectors import shadow

TICKET = "SEC-INC-0001"
REQUESTER = "smoke-analyst"


class Recording(shadow.ShadowRecorder):
    """Keeps what the hook got; optionally raises, or starts a long background task."""

    def __init__(self, *, fail: bool = False, slow: bool = False) -> None:
        super().__init__()
        self.fail = fail
        self.slow = slow
        self.seen: list[tuple[str, str, bool, JsonValue]] = []
        self.started: list[asyncio.Task[None]] = []

    def after_action(
        self,
        connector_id: str,
        action_id: str,
        params: ActionParams,
        *,
        dry_run: bool,
        answers: Mapping[str, Sequence[JsonValue]] | None = None,
        result: JsonValue = None,
    ) -> bool:
        self.seen.append((connector_id, action_id, dry_run, result))
        if self.fail:
            msg = "a broken shadow"
            raise RuntimeError(msg)
        if self.slow:
            self.started.append(asyncio.get_running_loop().create_task(asyncio.sleep(30)))
        return True


@pytest.fixture
def installed() -> Iterator[None]:
    yield
    shadow.install(None)


async def _service(
    sessions: async_sessionmaker[AsyncSession], provider: DevFileSecretsProvider
) -> tuple[ActionService, FakeConnector]:
    connector = FakeConnector(secrets=provider, leak_secret=True)
    registry = ConnectorRegistry(redactor=provider.redactor)
    await registry.register(connector)

    async def defer(_run_id: UUID) -> None:
        return None

    return ActionService(sessions, registry, defer=defer), connector


async def _run(service: ActionService) -> tuple[ActionRunStatus, JsonValue]:
    outcome = await service.request_run(
        TICKET,
        ActionRunCreate(
            action_id="fake.isolate_device",
            params={"deviceIds": ["device:laptop-zh-0412"]},
            dry_run=False,
            idempotency_key=f"nb050-{uuid.uuid4()}",
        ),
        requested_by=REQUESTER,
    )
    status = await service.execute_run(UUID(outcome.run.id), final_attempt=True)
    done = await service.get_run(UUID(outcome.run.id))
    return status, done.result


async def test_the_hook_gets_the_redacted_result_only(
    sessions: async_sessionmaker[AsyncSession],
    provider: DevFileSecretsProvider,
    token: str,
    installed: None,
) -> None:
    """The fake product leaks its token into the result: the hook never sees it."""
    service, _connector = await _service(sessions, provider)
    recorder = Recording()
    shadow.install(recorder)
    status, stored = await _run(service)
    assert status is ActionRunStatus.SUCCEEDED
    ((connector_id, action_id, dry_run, result),) = recorder.seen
    assert (connector_id, action_id, dry_run) == ("fake-edr", "fake.isolate_device", False)
    assert token not in repr(result)
    assert result == stored


async def test_a_failing_or_slow_shadow_never_changes_or_delays_the_run(
    sessions: async_sessionmaker[AsyncSession],
    provider: DevFileSecretsProvider,
    installed: None,
) -> None:
    service, _connector = await _service(sessions, provider)
    shadow.install(None)
    status, without = await _run(service)
    assert status is ActionRunStatus.SUCCEEDED
    for recorder in (Recording(fail=True), Recording(slow=True)):
        shadow.install(recorder)
        started = time.monotonic()
        status, found = await _run(service)
        assert time.monotonic() - started < 10
        assert status is ActionRunStatus.SUCCEEDED
        assert recorder.seen
        assert _comparable(found) == _comparable(without)
        for still_running_in_the_background in recorder.started:
            assert not still_running_in_the_background.done()
            still_running_in_the_background.cancel()


def _comparable(result: JsonValue) -> JsonValue:
    """The result without the run's own idempotency key."""
    assert isinstance(result, dict)
    data = result.get("data")
    assert isinstance(data, dict)
    return {**result, "data": {k: v for k, v in data.items() if k != "idempotencyKey"}}
