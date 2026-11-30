"""One run of a record notebook on one batch, in the flow sandbox (NB-036, ND10).

A fresh sandboxed kernel per batch, as the moved flows run (``flows.sandbox``): Landlock,
seccomp, no network, an empty environment, the memory and time limits. The run channel
(``flows.channel.RecordPort``) serves the notebook's three calls:

- ``knots.read("bronze.<source>")``: the batch's sealed items (only its own source, only
  as declared; anything else is ``input_undeclared``);
- ``knots.emit("silver.<dataset>", record, item=...)``: the record is prepared by the
  source's ``RecordWriter`` (NB-013: strict validation against the contract, keyed,
  classified; a declared output of this source only) and kept in memory; a refused record
  is answered ``accepted: false``, counted by code and never stored, and its item is a
  rejected item with the reason ``contract`` and the field names (the batch goes on);
- ``knots.skip(item, reason, fields)``: a rejected item, kept for ``silver_outcomes``.

Nothing is written here: :mod:`vibesoar_worker.silver_records.store` commits a succeeded
run. The parameter ``observed_at`` is the batch's read time; ``read`` (only when the
notebook declares it) is the batch's operation. Results carry ids, counts,
dataset names, codes and field names, never a value.
"""

from collections import Counter
from dataclasses import dataclass, field
from typing import Final

import zmq
from knots.notebook import NotebookError, ParameterError
from knots.protocol import RecordKind

from vibesoar_contracts.flows import FlowRunStatus
from vibesoar_layers.datasets import DatasetRefusedError, PreparedRecord, RecordWriter
from vibesoar_worker.flows.sandbox import (
    RunStatus,
    SandboxSettings,
    error_summary,
    execute_notebook,
    resource_summary,
)
from vibesoar_worker.silver_records import parameters
from vibesoar_worker.silver_records.batch import JsonObject, SilverBatch
from vibesoar_worker.silver_records.catalog import RecordNotebook

OBSERVED_AT: Final = "observed_at"
READ: Final = "read"
"""The read a batch comes from, ``inventory`` or ``events`` (NB-042): passed only to a
notebook whose parameters declare it, so it can record a read that delivered nothing."""
CONTRACT_REJECTED: Final = "contract"
"""The reason of an item whose record the contract refused at ``knots.emit`` (NB-036): a
counted skip with the field names, never a failed batch (NFR-12)."""
MAX_SKIPS: Final = 10_000
MAX_FIELDS: Final = 50


@dataclass(frozen=True)
class Skip:
    """A rejected item: its sealed id, the reason code and field names (never values)."""

    item: str
    reason: str
    fields: tuple[str, ...] = ()


@dataclass
class RecordRun:
    """What one run produced; only a ``succeeded`` run is committed."""

    status: FlowRunStatus
    summary: str | None = None
    prepared: list[PreparedRecord] = field(default_factory=list)
    refused: Counter[str] = field(default_factory=Counter)
    """``<dataset>:<code>`` of the records the store refused (never stored)."""
    skips: list[Skip] = field(default_factory=list)
    reasons: Counter[str] = field(default_factory=Counter)
    """Every rejected item per reason, also past ``MAX_SKIPS`` (AN-050's ``cti.ingested``
    counts what a run counted, also when it failed part-way)."""
    ignored: int = 0
    parameters: JsonObject = field(default_factory=dict)
    """The parameters the run was given from the configuration in force (AN-038), empty
    without; a ``taxii-cti`` run's record names its instance and collection by them."""
    executed: bool = False
    writer: RecordWriter | None = field(default=None, repr=False)
    """The writer that prepared the records: only it may write them (NB-013)."""

    @property
    def succeeded(self) -> bool:
        return self.status is FlowRunStatus.SUCCEEDED

    @property
    def datasets(self) -> frozenset[str]:
        return frozenset(p.target.name for p in self.prepared)


class _Port:
    """The channel's record port and record sink (a flow's calls) of one run."""

    def __init__(
        self, notebook: RecordNotebook, batch: SilverBatch, writer: RecordWriter, limit: int
    ) -> None:
        meta = notebook.meta
        self._source = meta.source
        self._batch = batch
        self._writer = writer
        self._limit = limit
        self._declared_inputs = {(i.dataset, i.source) for i in meta.inputs}
        self.run = RecordRun(FlowRunStatus.FAILED, writer=writer)
        self._declared: JsonObject = {
            "kind": meta.kind.value,
            "requests": [],
            "inputs": [{"dataset": i.dataset, "source": i.source} for i in meta.inputs],
            "outputs": list(meta.outputs),
        }

    @property
    def declared(self) -> JsonObject:
        return dict(self._declared)

    def items(self, dataset: str, source: str | None) -> list[JsonObject] | None:
        own = f"bronze.{self._source}"
        if dataset != own or (dataset, source) not in self._declared_inputs:
            return None
        return [dict(i) for i in self._batch.items]

    @property
    def item_count(self) -> int:
        return len(self._batch.items)

    def accept_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        try:
            prepared = self._writer.prepare(dataset, record, observed_at=self._batch.observed_at)
        except DatasetRefusedError as error:
            self.run.refused[f"{dataset.removeprefix('silver.')}:{error.code.value}"] += 1
            if item is not None:
                self.run.reasons[CONTRACT_REJECTED] += 1
            if item is not None and len(self.run.skips) < MAX_SKIPS:
                fields = tuple(str(f) for f in error.fields)[:MAX_FIELDS]
                self.run.skips.append(Skip(item, CONTRACT_REJECTED, fields))
            return False
        self.run.prepared.append(prepared)
        return True

    @property
    def full(self) -> bool:
        return len(self.run.prepared) >= self._limit

    def accept(self, kind: RecordKind, record: JsonObject, item: str | None) -> bool:
        """``emit_signal`` and the other flow records are not a record notebook's."""
        del kind, record, item
        self.run.refused["(flow_record):not_in_this_kind"] += 1
        return False

    def skip(self, item: str, reason: str | None, fields: list[str]) -> None:
        if reason is None:
            self.run.ignored += 1
            return
        self.run.reasons[reason[:40]] += 1
        if len(self.run.skips) < MAX_SKIPS:
            self.run.skips.append(Skip(item, reason[:40], tuple(fields[:MAX_FIELDS])))


async def run_records(
    notebook: RecordNotebook,
    batch: SilverBatch,
    *,
    sandbox: SandboxSettings,
    max_records: int,
    configured: bool = False,
) -> RecordRun:
    """Run ``notebook`` once on ``batch`` in a fresh sandboxed kernel. ``configured``: a
    PROD run, its shadow or a canary's Silver step, which take the source's parameters
    from the configuration in force (AN-038, ``parameters``); a refusal fails the run
    before any item (its summary the reason code), nothing of it is stored. Only a
    notebook that declares the ``read`` parameter gets the batch's operation (NB-042)."""
    writer = RecordWriter.for_notebook(notebook.notebook_id, notebook.version, notebook.meta)
    port = _Port(notebook, batch, writer, max_records)
    run = port.run
    try:
        parsed = notebook.notebook()
        declared = parsed.parameter_defaults()
        given: JsonObject = (
            {OBSERVED_AT: batch.observed_at.isoformat()} if OBSERVED_AT in declared else {}
        )
        if configured:
            try:
                from_configuration = parameters.for_source(batch.source)
            except parameters.ParametersRefusedError as error:
                run.summary = error.code
                return run
            given.update(parameters.declared_only(from_configuration, declared))
            run.parameters = dict(from_configuration)
        if READ in declared:
            given[READ] = batch.operation
        checked = parsed.check_parameters(given)
        execution = await execute_notebook(
            notebook.data,
            parsed,
            batch=[],
            parameters=checked,
            sink=port,
            lookups=None,
            settings=sandbox,
            records=port,
        )
    except NotebookError:
        run.summary = error_summary("NotebookInvalid")
        return run
    except ParameterError:
        run.summary = error_summary("ParameterError")
        return run
    except (OSError, zmq.ZMQError) as error:
        run.summary = resource_summary(error)
        return run
    run.executed = True
    run.status = {
        RunStatus.SUCCEEDED: FlowRunStatus.SUCCEEDED,
        RunStatus.FAILED: FlowRunStatus.FAILED,
        RunStatus.TIMED_OUT: FlowRunStatus.TIMED_OUT,
    }[execution.status]
    run.summary = execution.error_summary
    return run


__all__ = ["CONTRACT_REJECTED", "OBSERVED_AT", "READ", "RecordRun", "Skip", "run_records"]
