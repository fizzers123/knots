"""Admin → Layers marks an external backend degraded after a failed canary step
``bronze_shipped`` (LY-031), and clears it after a later pass; never the built-in one."""

import httpx
import pytest

from vibesoar_api.layers.service import degraded_from
from vibesoar_contracts.layers import LayerBackend, LayerBackendSummary

from .conftest import Caller
from .test_activation import BASE, activate, activation, ready


def step(name: str, status: str) -> dict[str, object]:
    return {"name": name, "status": status}


def test_the_newest_decided_step_decides() -> None:
    failed = [step("bronze_recorded", "passed"), step("bronze_shipped", "failed")]
    passed = [step("bronze_shipped", "passed")]
    pending = [step("bronze_shipped", "pending")]
    skipped = [step("bronze_shipped", "skipped")]
    assert degraded_from([failed]) is True
    assert degraded_from([passed, failed]) is False
    assert degraded_from([pending, skipped, failed]) is True
    assert degraded_from([]) is False


def test_the_builtin_backend_is_never_degraded() -> None:
    with pytest.raises(ValueError, match="ships nothing"):
        LayerBackendSummary(id="builtin", active=True, builtin=True, degraded=True)


async def test_an_active_backend_without_canaries_is_not_degraded(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    report_id, approval_id = await ready(client, caller)
    response = await activate(client, caller, activation(report_id, approval_id))
    assert response.status_code == 200, response.text
    assert LayerBackend.model_validate(response.json()).backend.degraded is False
    caller.use("aweber")
    detail = await client.get(BASE)
    assert detail.json()["backend"]["degraded"] is False
