"""Paced calls fit the product's own window despite send-to-arrival skew (NB-094).

The slot-9 proof saw Entra ID Protection answer 429 to two calls that arrived 986 ms apart
against its one call a second: the budget paced them exactly 1 s apart on its clock, and
the first one arrived later than the second. Each case here sends through the process's
budgets (as declared in the shipped ``capability.yaml``) and lets every call arrive at the
product a varying latency later; the product is the mock's own ``RateLimiter``, the window
logic the mock world answers 429 with. With the budget's headroom
(``VIBESOAR_CONNECTOR_RATE_MARGIN_SECONDS``, 0.25 s) no call is refused; without it
(``margin_seconds=0``, the budget before the fix) the same calls are.
"""

from pathlib import Path
from typing import Final

import pytest

from vibesoar_connector_sdk import RateLimitedError
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_connectors_mock.rate_limits import RateLimiter, Role, declared_limits
from vibesoar_contracts.notebooks import CapabilityManifest
from vibesoar_worker.connectors.budgets import RateBudgets, RateBudgetSettings

ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
CONNECTORS: Final = ROOT / "connectors"
LATENCIES: Final = (0.030, 0.0, 0.012, 0.0, 0.021, 0.001)
"""Send-to-arrival latencies, in turn: a late call followed by a prompt one."""


class Clock:
    def __init__(self) -> None:
        self.at = 100.0

    def __call__(self) -> float:
        return self.at

    async def sleep(self, seconds: float) -> None:
        self.at += seconds


CASES: Final = [
    ("entra-id-protection", "detection", "source", "fetch_events", "risk_detections", None),
    ("entra-id", "identity", "connector", "query:sign_ins", "query", "sign_ins"),
]
"""Each case: the source, its home capability, its role, the mock's operation, the request
and the query kind."""
CALLS_OWN_TIME_ON_THE_WIRE: Final = 0.001


async def refused(case: tuple[str, str, Role, str, str, str | None], margin: float) -> int:
    source, capability, role, operation, request, kind = case
    raw = load_yaml((CAPABILITIES / capability / "capability.yaml").read_bytes())
    manifest = CapabilityManifest.model_validate(raw)
    sent = Clock()
    budgets = RateBudgets(RateBudgetSettings(margin_seconds=margin), clock=sent, sleep=sent.sleep)
    budgets.configure(source, manifest.sources[source].rate_limits)
    arrived = Clock()
    product = RateLimiter(
        source, role, declared_limits(CAPABILITIES, CONNECTORS)[source], clock=arrived
    )
    count = 0
    for number in range(60):
        await budgets.slot(source, request, kind)
        arrived.at = sent.at + LATENCIES[number % len(LATENCIES)]
        try:
            product.check(operation)
        except RateLimitedError:
            count += 1
        sent.at += CALLS_OWN_TIME_ON_THE_WIRE
    return count


@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
async def test_paced_calls_fit_the_products_window_with_headroom(
    case: tuple[str, str, Role, str, str, str | None],
) -> None:
    assert await refused(case, RateBudgetSettings().margin_seconds) == 0


@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
async def test_paced_exactly_at_the_limit_the_product_refuses_some(
    case: tuple[str, str, Role, str, str, str | None],
) -> None:
    """The budget before the fix: no headroom."""
    assert await refused(case, 0.0) > 0


def test_the_default_headroom_is_a_quarter_second() -> None:
    assert RateBudgetSettings().margin_seconds == 0.25
