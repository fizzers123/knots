"""A script action through ``DeclarativeConnector`` and the worker's sandbox, end to end
(CN-023): the connector hands the run's session to ``SandboxScriptRunner``."""

from pathlib import Path

import pytest

from vibesoar_connector_sdk.broker import BrokerRefusal, BrokerRefusedError, DeclarativeConnector
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_worker.connectors.scripts import SandboxScriptRunner

from .script_support import LAPTOP, MACHINE, Product, broker, definition, sandbox_available

pytestmark = pytest.mark.skipif(
    not sandbox_available(), reason="the script sandbox needs Linux x86-64 with Landlock ABI 6"
)
PARAMS = IsolateParams(device_ids=[LAPTOP], comment="Contain SEC-INC-48213")


async def test_the_connector_runs_the_script_in_the_sandbox(tmp_path: Path) -> None:
    folder, compiled = definition()
    product = Product()
    content = DeclarativeConnector(
        compiled,
        broker(compiled, product, tmp_path),
        scripts=SandboxScriptRunner.for_folder(folder),
    )
    result = await content.execute("endpoint.isolate", PARAMS, dry_run=False, idempotency_key="k")
    assert (result.targets, result.message) == ([LAPTOP], "isolated")
    assert [r.url.path for r in product.requests] == [
        "/mde/api/machines",
        f"/mde/api/machines/{MACHINE}/isolate",
    ]


async def test_without_the_runner_the_script_never_runs(tmp_path: Path) -> None:
    _, compiled = definition()
    product = Product()
    content = DeclarativeConnector(compiled, broker(compiled, product, tmp_path))
    with pytest.raises(BrokerRefusedError) as refused:
        await content.execute("endpoint.isolate", PARAMS, dry_run=False, idempotency_key="k")
    assert refused.value.code is BrokerRefusal.DEFINITION_UNSUPPORTED
    assert product.requests == []
