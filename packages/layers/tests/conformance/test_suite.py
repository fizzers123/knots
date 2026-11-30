"""The suite passes for ``builtin`` (on a real database, as ``app_rw``) and for a correct
external test double; each deliberate fault of the double fails exactly its case."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_contracts.layers import ConformanceCase
from vibesoar_db.models import BronzeEvent, BronzeSeal, Signal
from vibesoar_layers.conformance import ORDER, run_suite
from vibesoar_layers.conformance.builtin import BuiltinHarness, rolled_back
from vibesoar_layers.conformance.suite import CaseFailed

from .conftest import Sessions
from .fakes import FAULT_CASES, Faults, MemoryHarness


def test_every_case_runs_once_and_logs_last() -> None:
    assert sorted(c.value for c in ORDER) == sorted(c.value for c in ConformanceCase)
    assert ORDER[-1] is ConformanceCase.NO_VALUES_IN_LOGS


async def test_builtin_passes_every_case_and_leaves_nothing(
    engine: AsyncEngine, owner: Sessions
) -> None:
    """The transaction was rolled back: no row, seal, signal or work item of the run is left."""
    async with rolled_back(engine) as sessions:
        harness = BuiltinHarness(sessions, run_id="t0b1")
        run = await run_suite(harness)
    failed = {r.case.value: r.message for r in run.results if not r.passed}
    assert failed == {}
    assert run.passed
    assert [r.case for r in run.results] == list(ConformanceCase)
    assert all(r.message is None for r in run.results)

    async with owner() as session:
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        for model, column in (
            (BronzeEvent, BronzeEvent.source_id),
            (BronzeSeal, BronzeSeal.source_id),
            (Signal, Signal.source_id),
        ):
            left = await session.scalar(
                select(func.count()).select_from(model).where(column.like("conformance-t0b1-%"))
            )
            assert left == 0, model.__name__


async def test_a_correct_external_double_passes_every_case() -> None:
    run = await run_suite(MemoryHarness())
    assert {r.case.value: r.message for r in run.results if not r.passed} == {}
    assert len(run.results) == len(ConformanceCase)


@pytest.mark.parametrize("fault", sorted(FAULT_CASES))
async def test_each_fault_fails_exactly_its_case(fault: str) -> None:
    run = await run_suite(MemoryHarness(Faults(**{fault: True})))
    assert run.failed() == [FAULT_CASES[fault]]
    failed = next(r for r in run.results if not r.passed)
    assert failed.message is not None
    assert "MARKER" not in failed.message
    assert "conformance.person" not in failed.message


async def test_a_double_that_keeps_purged_rows_and_ships_cid_fails_both() -> None:
    """The two faults the acceptance criterion names, together."""
    run = await run_suite(MemoryHarness(Faults(keeps_purged=True, ships_above_cap=True)))
    assert set(run.failed()) == {
        ConformanceCase.PURGE_EFFECTIVE,
        ConformanceCase.CLASSIFICATION_CAP,
    }


async def test_a_subset_of_cases_runs_only_those() -> None:
    run = await run_suite(
        MemoryHarness(Faults(keeps_purged=True)),
        cases={ConformanceCase.PURGE_EFFECTIVE, ConformanceCase.NO_VALUES_IN_LOGS},
        now=datetime.now(UTC),
    )
    assert [r.case for r in run.results] == [
        ConformanceCase.PURGE_EFFECTIVE,
        ConformanceCase.NO_VALUES_IN_LOGS,
    ]
    assert run.failed() == [ConformanceCase.PURGE_EFFECTIVE]


def test_a_failure_carries_codes_and_counts_only() -> None:
    failed = CaseFailed("not_held_once", missing=1, duplicated=2)
    assert str(failed) == "not_held_once (duplicated=2, missing=1)"
