"""The kernel benchmark's smoke test (NB-003): three long-lived sandboxed kernels on this
machine, short series, the thresholds of NB-003 that one kernel can show, and nothing left
behind. A wall-clock benchmark: it runs only in ``make py-bench`` (marker ``benchmark``).

The full measurement (35 kernels, the one-hour growth) runs inside the backend image with
``run.sh``; see ``README.md`` and ``docs/notebooks/kernel-measurements.md``. A timing
threshold crossed on a machine busy with other work is measured again, at most
``ATTEMPTS`` times in all; the memory threshold and the leftover check hold on every
attempt.
"""

import argparse
import importlib.util
import platform
import sys
from pathlib import Path
from types import ModuleType
from typing import Final

import pytest
from knots.sandbox import MIN_RUN_LANDLOCK_ABI, landlock_abi

pytestmark = [
    pytest.mark.benchmark,
    pytest.mark.skipif(
        sys.platform != "linux"
        or platform.machine() not in ("x86_64", "AMD64")
        or landlock_abi() < MIN_RUN_LANDLOCK_ABI,
        reason="the flow sandbox needs Linux x86-64 with Landlock ABI 6 or later",
    ),
]

ATTEMPTS: Final = 3
KERNEL_MIB: Final = 100.0
EMPTY_TICK_P95_MS: Final = 50.0
PAGE_TICK_ABOVE_FETCH_MS: Final = 300.0
COLD_START_P95_MS: Final = 2000.0


def _load() -> ModuleType:
    path = Path(__file__).resolve().parents[1] / "kernel_bench.py"
    spec = importlib.util.spec_from_file_location("kernel_bench", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["kernel_bench"] = module
    spec.loader.exec_module(module)
    return module


bench = _load()


def _number(result: dict[str, object], *path: str) -> float:
    value: object = result
    for key in path:
        assert isinstance(value, dict), path
        value = value[key]
    assert isinstance(value, int | float), path
    return float(value)


def _slow(result: dict[str, object]) -> list[str]:
    """The timing thresholds this result crosses."""
    crossed = []
    if _number(result, "tickEmpty", "p95") > EMPTY_TICK_P95_MS:
        crossed.append("empty tick p95")
    page, fetch = _number(result, "tickPage", "p95"), _number(result, "fetch", "p95")
    if page > fetch + PAGE_TICK_ABOVE_FETCH_MS:
        crossed.append("500-item tick p95 against the fetch")
    if _number(result, "coldStart", "p95") > COLD_START_P95_MS:
        crossed.append("cold start p95")
    return crossed


async def test_three_kernels_stay_within_the_thresholds_and_leave_nothing_behind() -> None:
    crossed: list[str] = []
    for _attempt in range(ATTEMPTS):
        result = await bench.quick(argparse.Namespace())
        assert isinstance(result, dict)
        assert result["leftovers"] == []
        abis = result["landlockAbiOfKernels"]
        assert isinstance(abis, list)
        assert abis
        assert all(abi >= MIN_RUN_LANDLOCK_ABI for abi in abis)
        assert _number(result, "memoryIdle", "pssMiBMax") <= KERNEL_MIB
        assert _number(result, "memoryAfterTicks", "pssMiBMax") <= KERNEL_MIB
        ticks = result["ticksPerKernel"]
        assert isinstance(ticks, list)
        assert min(ticks) > 20
        crossed = _slow(result)
        if not crossed:
            return
    pytest.fail(f"crossed on every attempt: {', '.join(crossed)}")


def test_the_sealed_page_has_500_items_of_about_3_kib() -> None:
    items = bench.sealed_items()
    assert len(items) == bench.PAGE_ITEMS
    line = bench.page_line(items)
    per_item = len(line) / len(items)
    assert 0.9 * bench.ITEM_BYTES <= per_item <= 1.1 * bench.ITEM_BYTES
    wire = bench.wire_page()
    assert 0.9 * bench.ITEM_BYTES <= len(wire) / bench.PAGE_ITEMS <= 1.1 * bench.ITEM_BYTES


def test_percentiles_are_nearest_rank() -> None:
    values = [float(n) for n in range(1, 101)]
    assert bench.percentile(values, 0.50) == 50.0
    assert bench.percentile(values, 0.95) == 95.0
    assert bench.percentile(values, 0.99) == 99.0
    assert bench.percentile([7.0], 0.99) == 7.0
