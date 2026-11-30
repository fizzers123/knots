"""NB-025: a requests candidate answers a query a connector PROD answered with its records
(``CandidateRuntime.answer_records``), in its own sandboxed kernel on the mock world; the
recorder compares them with the connector's records and keeps counts only. Synthetic data
only."""

from dataclasses import replace
from pathlib import Path

import pytest
from pydantic import JsonValue

from vibesoar_worker.kernels.shadow import CandidateRuntime, SealingPort, ShadowTickError
from vibesoar_worker.kernels.tick import TickOutcome, TickRequest

from .conftest import HostFactory, needs_sandbox
from .shadow_support import REQUESTS_CODE, write_folder
from .test_bronze_shadows import ADDRESSES, FORTIGATE, Rig, requests_rig, rigs

pytestmark = needs_sandbox
__all__ = ["rigs"]
"""The fixture, imported from ``test_bronze_shadows``."""

KIND = "address_objects"


async def _candidate(rig: Rig, tmp_path: Path, limit: int) -> CandidateRuntime:
    notebook = write_folder(
        tmp_path / f"candidate-{limit}",
        FORTIGATE,
        requests_code=REQUESTS_CODE.format(request="query", limit=limit),
    )["bronze-fortigate-requests"]
    candidate = rig.candidate(notebook)
    await rig.shadows.set_candidates([candidate])
    runtime = rig.shadows.runtime(candidate.version_id)
    assert runtime is not None
    return runtime


async def _prod_records(rig: Rig) -> list[dict[str, JsonValue]]:
    outcome = await rig.tick(ADDRESSES)
    assert outcome.answer is not None
    return [dict(r) for r in outcome.answer.records]


async def test_a_real_candidate_kernel_answers_with_its_records(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory
) -> None:
    """An unchanged candidate answers as PROD does, and its fetches are sealed with step
    ``shadow``."""
    rig = await requests_rig(rigs, tmp_path, make_host)
    prod = await _prod_records(rig)
    runtime = await _candidate(rig, tmp_path, 64)
    before = rig.sink.steps().get("shadow", 0)
    records = await runtime.answer_records(KIND, {})
    assert records == prod
    assert rig.sink.steps()["shadow"] > before


async def test_the_recorder_compares_the_records_and_keeps_counts_only(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory
) -> None:
    """A candidate that cites 2 of 5 answers with another record. Counts and field names
    only: no record of either side is kept anywhere, and PROD's answer stays PROD's."""
    rig = await requests_rig(rigs, tmp_path, make_host)
    prod = await _prod_records(rig)
    cites_two_of_five = 2
    runtime = await _candidate(rig, tmp_path, cites_two_of_five)
    source = runtime.spec.source_id
    started = [rig.recorder.after_connector_query(source, KIND, {}, prod) for _ in range(4)]
    await rig.recorder.drain()
    assert started == [False, False, False, True]
    reads, plans = rig.recorder.pending()
    assert not plans
    [counts] = reads.values()
    assert (counts.polls, counts.same, counts.new, counts.missing, counts.errors) == (1, 0, 1, 1, 0)
    assert set(vars(counts)) <= {
        "polls",
        "same",
        "changed",
        "new",
        "missing",
        "errors",
        "changed_fields",
    }
    assert prod == await _prod_records(rig)


async def test_an_answer_missing_raises(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = await requests_rig(rigs, tmp_path, make_host)
    runtime = await _candidate(rig, tmp_path, 64)
    real = CandidateRuntime._tick

    async def without_answer(
        self: CandidateRuntime, request: TickRequest
    ) -> tuple[SealingPort, TickOutcome]:
        port, outcome = await real(self, request)
        return port, replace(outcome, answer=None)

    monkeypatch.setattr(CandidateRuntime, "_tick", without_answer)
    with pytest.raises(ShadowTickError, match="answer_missing"):
        await runtime.answer_records(KIND, {})
