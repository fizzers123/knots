"""A notebook runtime declares its rate budgets into its own budgets, never into the
process's, unless it is the process runtime (NB-094).

The merge check of 2026-11-12 failed 15 detection tests in one pytest worker: a runtime on
the shipped capabilities, built by an earlier test, had declared Defender for Endpoint's
budget into the process's budgets, and the detection service of the later tests (which
reads the process's by default) paced their polls on the real clock while they moved their
own: their second poll read nothing.
"""

from pathlib import Path
from typing import Final

from vibesoar_connector_sdk.broker.seal import SealSink
from vibesoar_worker.connectors import budgets as rate_budgets
from vibesoar_worker.connectors.notebooks import NotebookRuntime
from vibesoar_worker.kernels.host import KernelHost

ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
MDE: Final = "defender-endpoint"


def runtime(budgets: rate_budgets.RateBudgets | None = None) -> NotebookRuntime:
    def no_sink() -> SealSink:
        raise AssertionError("nothing is sealed here")

    async def no_host(_runtime: NotebookRuntime) -> KernelHost:
        raise AssertionError("no kernel runs here")

    return NotebookRuntime(
        mode="baseline",
        brokers=lambda _compiled: "not_used",
        sink=no_sink,
        host=no_host,
        notebooks_dir=CAPABILITIES,
        budgets=budgets,
    )


def test_a_runtime_declares_its_budgets_into_its_own() -> None:
    """The runtime holds the shipped declaration; the process's budgets stay untouched."""
    rate_budgets.install(None)
    try:
        found = runtime()
        assert found.budgets.events_budget(MDE) is not None
        assert rate_budgets.current().events_budget(MDE) is None
    finally:
        rate_budgets.install(None)


def test_the_process_runtime_declares_into_the_process_budgets() -> None:
    process = rate_budgets.RateBudgets()
    found = runtime(process)
    assert found.budgets is process
    assert process.events_budget(MDE) is not None
