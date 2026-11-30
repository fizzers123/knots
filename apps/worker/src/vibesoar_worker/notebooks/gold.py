"""Scenarios of a Gold notebook (NB-042, for every Gold notebook of wave J4): ``goldInputs``
in, ``expect.goldRecords`` checked.

A scenario's inputs are Silver records as the Silver store holds them, each named by its
Silver dataset and source as the notebook declares the input (its payload file next to the
scenario). The runner validates each against the Silver contract (``RecordWriter``'s own
``validate``: a record the store would never hold is ``ScenarioInvalid``), runs the notebook
as one ``schedule`` tick of a fresh sandboxed kernel (``kernels.process``, as the
equivalence candidate runs; no lease, no host, no database), serves its reads from those
records only and prepares what it emits with the capability's Gold ``RecordWriter`` (the
full contract, the record-level rules included). Nothing is written anywhere.

- ``goldRecords``: exactly ``count`` records of the dataset, the last one per key as the Gold
  commit keeps it, whose top-level fields have every expected value; fewer is ``missing``,
  more ``unexpected``;
- a read of an undeclared input is refused as in PROD (``input_undeclared``); a declared
  input without records in the scenario reads nothing; ``knots.gold_records`` finds nothing
  (a scenario starts without stored Gold);
- an expected string value comes from the scenario's own input or is a short token
  (``silver_records.scenarios.own_values``), checked before the run.

A tick that fails, or a record the contract refuses, is an ``error`` with the tick's summary
(type, cell, line and code, never a value). Failures name expectation ids only.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final

from knots.protocol import TickOperation
from knots.scenario import LoadedScenario
from pydantic import JsonValue

from vibesoar_contracts.content_tests import (
    ScenarioFailure,
    ScenarioFailureReason,
    ScenarioRunStatus,
)
from vibesoar_contracts.datasets import RecordLayer
from vibesoar_contracts.notebooks import NotebookMeta
from vibesoar_layers.datasets import (
    DatasetRefusedError,
    PreparedRecord,
    RecordWriter,
    resolve,
    validate,
)
from vibesoar_worker.flows.scenarios import ScenarioResult
from vibesoar_worker.kernels.tick import JsonObject, PortRefusedError, TickPort, TickRequest
from vibesoar_worker.silver_records.scenarios import TOKEN

TICK_TIMEOUT_SECONDS: Final = 30.0
SCENARIO_INVALID: Final = "ScenarioInvalid"


def _error(summary: str) -> ScenarioResult:
    return ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary=summary[:500])


@dataclass
class ScenarioPort(TickPort):
    """A Gold tick's port over a scenario's Silver records, kept in memory."""

    meta: NotebookMeta
    writer: RecordWriter
    records: Mapping[tuple[str, str], list[JsonObject]]
    prepared: list[PreparedRecord] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    """``<dataset>:<code>`` of the records the contract refused."""

    async def read(self, dataset: str, source: str | None) -> list[JsonObject]:
        declared = [i for i in self.meta.inputs if i.dataset == dataset]
        if not any(i.source is None or i.source == source for i in declared):
            raise PortRefusedError("input_undeclared")
        return [
            dict(r)
            for (name, of), found in sorted(self.records.items())
            if name == dataset and (source is None or of == source)
            for r in found
        ]

    async def emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        del item
        try:
            self.prepared.append(self.writer.prepare(dataset, record))
        except DatasetRefusedError as error:
            self.refused.append(f"{dataset}:{error.code.value}")
            return False
        return True

    async def gold_records(self, dataset: str, keys: list[JsonObject]) -> list[JsonObject | None]:
        if dataset not in self.meta.outputs:
            raise PortRefusedError("output_undeclared")
        return [None for _ in keys]

    def latest(self) -> list[PreparedRecord]:
        """One record per dataset and key, the last one emitted (as the Gold commit)."""
        by_key: dict[tuple[str, str], PreparedRecord] = {}
        for record in self.prepared:
            by_key[(record.target.ref, record.key)] = record
        return list(by_key.values())


def silver_inputs(loaded: LoadedScenario) -> dict[tuple[str, str], list[JsonObject]] | None:
    """The scenario's Silver records by ``(dataset, source)``, each valid for its dataset
    and of its source; ``None`` when one is not."""
    found: dict[tuple[str, str], list[JsonObject]] = {}
    for given in loaded.scenario.gold_inputs:
        try:
            target = resolve(given.dataset)
            if target.layer is not RecordLayer.SILVER:
                return None
            payload = loaded.payloads[given.payload_ref]
            valid = validate(target.dataset, given.dataset, payload)
        except (DatasetRefusedError, KeyError):
            return None
        document: JsonObject = dict(valid.document)
        if document.get("sourceId", given.source) != given.source:
            return None
        found.setdefault((given.dataset, given.source), []).append(document)
    return found


def _matches(document: Mapping[str, JsonValue], fields: Mapping[str, JsonValue]) -> bool:
    return all(document.get(name) == value for name, value in fields.items())


def check(loaded: LoadedScenario, records: list[PreparedRecord]) -> list[ScenarioFailure]:
    failures: list[ScenarioFailure] = []
    for expected in loaded.scenario.expect.gold_records:
        found = sum(
            1
            for r in records
            if r.target.ref == expected.dataset and _matches(r.valid.document, expected.fields)
        )
        if found != expected.count:
            reason = (
                ScenarioFailureReason.MISSING
                if found < expected.count
                else ScenarioFailureReason.UNEXPECTED
            )
            failures.append(ScenarioFailure(expectation_id=expected.id, reason=reason))
    return failures


def own_values(loaded: LoadedScenario) -> bool:
    """Every expected string value is a token or appears in the scenario's own input."""
    text = json.dumps(loaded.payloads, sort_keys=True, ensure_ascii=False).lower()
    for expected in loaded.scenario.expect.gold_records:
        for value in expected.fields.values():
            if isinstance(value, str) and not TOKEN.match(value) and value.lower() not in text:
                return False
    return True


@dataclass(frozen=True)
class GoldTick:
    """One tick of a Gold notebook over given Silver records: its port (what it emitted
    and what the contract refused), or why it did not run through (``error``)."""

    port: ScenarioPort | None = None
    error: str | None = None


async def run_gold_tick(
    notebook_id: str, data: bytes, records: Mapping[tuple[str, str], list[JsonObject]]
) -> GoldTick:
    """``data`` (``<capability>/gold``) as one ``schedule`` tick of a fresh sandboxed kernel
    whose reads see only ``records`` (by Silver dataset and source); its emits prepared by
    the capability's Gold ``RecordWriter``, nothing written (the scenarios here and the
    Gold TEST pipeline, ``gold_pipeline``)."""
    from vibesoar_worker.capability_data.catalog import CatalogError, GoldNotebook
    from vibesoar_worker.kernels.channel import ProtocolError
    from vibesoar_worker.kernels.process import KernelProcess, KernelStartError
    from vibesoar_worker.kernels.settings import KernelSettings

    try:
        notebook = GoldNotebook.load(notebook_id, 1, data)
    except CatalogError as error:
        return GoldTick(error=f"NotebookInvalid: {error.code}")
    writer = RecordWriter.for_notebook(notebook_id, 1, notebook.meta)
    port = ScenarioPort(notebook.meta, writer, records)
    process = KernelProcess(notebook.spec, KernelSettings())
    try:
        await process.start()
        done = await process.tick(TickRequest(TickOperation.SCHEDULE), port, TICK_TIMEOUT_SECONDS)
    except (KernelStartError, ProtocolError, TimeoutError, OSError) as error:
        return GoldTick(error=f"RunFailed: {type(error).__name__}")
    finally:
        await process.close()
    if done.error is not None:
        e = done.error
        return GoldTick(error=f"RunFailed: {e.type} cell {e.cell} line {e.line} {e.code}")
    return GoldTick(port=port)


async def run_gold_scenario(
    notebook_id: str, data: bytes, loaded: LoadedScenario
) -> ScenarioResult:
    """One scenario of the Gold notebook ``data`` (``<capability>/gold``)."""
    scenario = loaded.scenario
    if not scenario.gold_inputs or not scenario.expect.gold:
        return _error(f"{SCENARIO_INVALID}: not a Gold scenario")
    if not own_values(loaded):
        return _error(f"{SCENARIO_INVALID}: expected value outside its input")
    records = silver_inputs(loaded)
    if records is None:
        return _error(f"{SCENARIO_INVALID}: silver_record_invalid")
    tick = await run_gold_tick(notebook_id, data, records)
    if tick.port is None:
        return _error(tick.error or "RunFailed")
    port = tick.port
    if port.refused:
        return _error("RunFailed: contract_refused " + ", ".join(sorted(set(port.refused))))
    failures = check(loaded, port.latest())
    status = ScenarioRunStatus.FAILED if failures else ScenarioRunStatus.PASSED
    return ScenarioResult(status=status, failures=failures)


__all__ = [
    "GoldTick",
    "ScenarioPort",
    "check",
    "own_values",
    "run_gold_scenario",
    "run_gold_tick",
    "silver_inputs",
]
