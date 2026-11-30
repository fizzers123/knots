"""Acceptance (LV-010): every existing connector test passes against the HTTP clients.

The test functions of ``packages/connectors-mock/tests`` are loaded from their files and
collected here, where the fixtures ``suite``, ``replayed`` and ``registry`` are
parametrized over ``inprocess`` and ``http`` (``conftest.py``). Nothing is copied or
rewritten, so the two variants run the very same assertions.

Left out, because they test the in-process classes themselves rather than a connector's
behaviour: the class identity of the suite members (``type(mock) in MOCK_CLASSES``), the
mocks' own reading of the secrets file (the mock world authenticates instead; its tests
are in ``test_auth.py``), the offline guard and the CLI, the generators and the scenario
engine. Their own suites still run in ``packages/connectors-mock/tests``.

Six tests check the wording of a product's error or health text (``match="time zone"``).
Over HTTP that text no longer reaches KNOTS (LR-11: only the service, the status and the
product's error code), so their ``http`` variant is skipped, and ``test_errors.py`` checks
the same refusals over HTTP by status and code. Their ``inprocess`` variant runs here and in
their own package unchanged.
"""

import importlib.util
from pathlib import Path
from types import FunctionType

import pytest

CONNECTOR_TESTS = Path(__file__).resolve().parents[4] / "packages" / "connectors-mock" / "tests"

REUSED = {
    "test_actions": frozenset(),
    "test_queries": frozenset(),
    "test_failures": frozenset(),
    "test_protocol": frozenset(
        {"test_suite_has_all_products", "test_mocks_authenticate_through_the_secrets_provider"}
    ),
    "test_servicenow_cmdb": frozenset(),
    "test_fictional_data": frozenset(),
}


def _reuse(name: str, excluded: frozenset[str]) -> list[str]:
    spec = importlib.util.spec_from_file_location(f"reused_{name}", CONNECTOR_TESTS / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    taken: list[str] = []
    for attribute, value in vars(module).items():
        if (
            attribute.startswith("test_")
            and isinstance(value, FunctionType)
            and value.__module__ == module.__name__
            and attribute not in excluded
        ):
            globals()[attribute] = value
            taken.append(attribute)
    return taken


COLLECTED = {name: _reuse(name, excluded) for name, excluded in REUSED.items()}

PRODUCT_TEXT = frozenset(
    {
        "test_empty_idempotency_key_is_refused",
        "test_pim_activation_checks_eligibility_and_duration",
        "test_recorded_session_has_recording_reference",
        "test_fetch_events_requires_a_time_zone",
        "test_timeout_raises_after_hanging",
        "test_unreachable_reports_down",
    }
)
"""Tests that match the product's own error text; over HTTP see ``test_errors.py``."""


@pytest.fixture(autouse=True)
def _no_product_text_over_http(request: pytest.FixtureRequest) -> None:
    callspec = getattr(request.node, "callspec", None)
    mode = callspec.params.get("mode") if callspec is not None else None
    if mode == "http" and request.node.originalname in PRODUCT_TEXT:
        pytest.skip("LR-11: product error text does not cross HTTP; see test_errors.py")


def test_the_skipped_tests_exist() -> None:
    taken = {name for names in COLLECTED.values() for name in names}
    assert taken >= PRODUCT_TEXT


def test_the_reused_modules_contribute_tests() -> None:
    for name, taken in COLLECTED.items():
        assert taken, name
    assert sum(len(t) for t in COLLECTED.values()) >= 50
