"""``DeclarativeConnector`` hands a script action to the process's ``ScriptRunner`` with the
run's session (CG15, K4, CN-023); without a runner the script is refused."""

from dataclasses import dataclass, field

import pytest

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    BrokerSession,
    DeclarativeConnector,
    ScriptRunner,
    run_marks,
)
from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_connector_sdk.models import ExecutionResult
from vibesoar_connector_sdk.plan import ScriptImplementation

from .conftest import MDE_BASE, Product, broker, endpoint_definition

SCRIPT = ScriptImplementation(
    script="connectors/defender-endpoint/actions/endpoint_isolate.py",
    script_sha256="0" * 64,
    uses=("machines_by_name", "machine_isolate"),
)
PARAMS = IsolateParams(device_ids=["device:laptop-zh-0412"], comment="contain")


@dataclass
class Recorder:
    """A runner that records what it was handed."""

    calls: list[tuple[bool, bool, bool, int, str, float]] = field(default_factory=list)

    async def run_script(
        self,
        session: BrokerSession,
        implementation: ScriptImplementation,
        params: ActionParams,
        *,
        base_path: str,
        timeout_seconds: float,
    ) -> ExecutionResult:
        assert implementation.uses == SCRIPT.uses
        assert params is PARAMS
        self.calls.append(
            (
                session.read_mode,
                session.dry_run,
                session.testing,
                session.budget,
                base_path,
                timeout_seconds,
            )
        )
        return ExecutionResult(dry_run=session.dry_run, targets=list(params.targets()))


def connector(
    provider: DevFileSecretsProvider,
    runner: ScriptRunner | None,
    implementation: ScriptImplementation = SCRIPT,
) -> tuple[DeclarativeConnector, Product]:
    definition = endpoint_definition(actions={"endpoint.isolate": implementation})
    product = Product()
    return DeclarativeConnector(
        definition, broker(definition, provider, product), scripts=runner
    ), product


async def test_without_a_runner_a_script_is_refused(provider: DevFileSecretsProvider) -> None:
    content, product = connector(provider, None)
    with pytest.raises(BrokerRefusedError) as refused:
        await content.execute("endpoint.isolate", PARAMS, dry_run=False, idempotency_key="k")
    assert refused.value.code is BrokerRefusal.DEFINITION_UNSUPPORTED
    assert product.requests == []


async def test_the_runner_gets_the_runs_session(provider: DevFileSecretsProvider) -> None:
    runner = Recorder()
    content, product = connector(provider, runner)
    result = await content.execute("endpoint.isolate", PARAMS, dry_run=False, idempotency_key="k")
    assert result.targets == ["device:laptop-zh-0412"]
    dry = await content.execute("endpoint.isolate", PARAMS, dry_run=True, idempotency_key="k")
    assert dry.dry_run is True
    with run_marks(testing=True):
        await content.execute("endpoint.isolate", PARAMS, dry_run=False, idempotency_key="k")
    assert runner.calls == [
        (False, False, False, 1, MDE_BASE, 30.0),
        (True, True, False, 1, MDE_BASE, 30.0),
        (True, False, True, 1, MDE_BASE, 30.0),
    ]
    assert product.requests == []


async def test_the_timeout_is_the_implementations(provider: DevFileSecretsProvider) -> None:
    runner = Recorder()
    content, _ = connector(provider, runner, SCRIPT.model_copy(update={"timeout_seconds": 12}))
    await content.execute("endpoint.isolate", PARAMS, dry_run=False, idempotency_key="k")
    assert runner.calls[0][-1] == 12.0
