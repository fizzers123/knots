"""LR-11 over HTTP: refusals keep their status and the product's code, never its text.

The ``http`` variants of six reused connector tests are skipped (``test_connector_suite``)
because they match the product's wording. These check the same refusals over HTTP by
family, status and code, and that the product's words and values stay behind.
"""

from datetime import datetime

import pytest

from vibesoar_connector_sdk import (
    CircuitBreaker,
    ConnectorError,
    ConnectorRegistry,
    ConnectorTimeoutError,
    DevFileSecretsProvider,
    PermanentConnectorError,
)
from vibesoar_connectors_mock import FailureMode, MockSuite, ScenarioEngine, build_suite
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS
from vibesoar_connectors_mock.scenario import SEC_INC_48213
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ConnectorState

from .conftest import over_http

PRODUCT_WORDS = (
    "idempotency",
    "at most",
    "not for that target",
    "time zone",
    "did not answer",
    "connection refused",
    "laptop-zh-0412",
    "avogel",
)


async def _served(provider: DevFileSecretsProvider) -> tuple[MockSuite, ConnectorRegistry]:
    local = build_suite()
    await ScenarioEngine(local).replay(SEC_INC_48213)
    suite = over_http(local, provider)
    registry = ConnectorRegistry(
        breaker_factory=lambda: CircuitBreaker(failure_threshold=3), call_timeout_seconds=2.0
    )
    await suite.register(registry)
    return suite, registry


def _clean(error: BaseException | str | None, status: str) -> None:
    text = str(error or "")
    assert f"HTTP {status}" in text, text
    for word in PRODUCT_WORDS:
        assert word not in text.lower(), (word, text)


async def _refused(
    registry: ConnectorRegistry, action_id: str, raw: dict[str, JsonValue], key: str = "k-1"
) -> PermanentConnectorError:
    spec, runner = registry.runner_for_action(action_id)
    with pytest.raises(PermanentConnectorError) as caught:
        await runner.execute(spec, spec.parse_params(raw), dry_run=False, idempotency_key=key)
    return caught.value


async def test_action_refusals_carry_status_and_code_only(
    provider: DevFileSecretsProvider,
) -> None:
    _, registry = await _served(provider)
    blank = await _refused(
        registry, "vuln.start_scan", EXAMPLE_ACTION_PARAMS["vuln.start_scan"], key=" "
    )
    _clean(blank, "400 (refused)")
    pim = await _refused(
        registry,
        "pim.activate_role",
        {
            "ticketId": "SEC-INC-48213",
            "justification": "Live response on LAPTOP-ZH-0412",
            "userId": "avogel",
            "role": "security-administrator",
            "durationMinutes": 240,
        },
    )
    _clean(pim, "4")
    wrong_target: dict[str, JsonValue] = {
        **EXAMPLE_ACTION_PARAMS["pam.start_recorded_session"],
        "targetDeviceId": "device:laptop-zh-0412",
    }
    _clean(await _refused(registry, "pam.start_recorded_session", wrong_target), "4")


async def test_a_naive_time_is_refused_without_the_products_words(
    provider: DevFileSecretsProvider,
) -> None:
    suite, _ = await _served(provider)
    with pytest.raises(PermanentConnectorError) as caught:
        await suite.defender_endpoint.fetch_events(datetime(2026, 10, 27))
    _clean(caught.value, "400")


async def test_a_hanging_product_is_a_timeout_with_its_code(
    provider: DevFileSecretsProvider,
) -> None:
    suite, _ = await _served(provider)
    suite.tenable.inject_failure(FailureMode.TIMEOUT, hang_seconds=0.01)
    with pytest.raises(ConnectorTimeoutError) as caught:
        await suite.tenable.fetch_inventory()
    _clean(caught.value, "504 (gateway_timeout)")


async def test_an_unreachable_product_reports_down_by_status(
    provider: DevFileSecretsProvider,
) -> None:
    suite, registry = await _served(provider)
    suite.cyberark.inject_failure(FailureMode.UNREACHABLE)
    report = await registry.runner("cyberark").health()
    assert report.state is ConnectorState.DOWN
    _clean(report.message, "503 (unavailable)")
    status = registry.runner("cyberark").status()
    assert "connection refused" not in status.model_dump_json().lower()


def test_connector_errors_are_the_sdk_families() -> None:
    assert issubclass(PermanentConnectorError, ConnectorError)
