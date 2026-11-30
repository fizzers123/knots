"""The TEST pipeline of a Gold notebook (NB-040, for every ``<capability>/gold`` of wave J4):
its inputs' Silver on a fresh TEST tenant's reads, then the Gold notebook on that Silver.

For each Silver input the notebook declares (``metadata.knots.inputs``; an input without a
source stands for every source its capability may read it from, NB2), the source's record
notebook (``silver-<source>`` in the folder of the source's home capability, at the same
commit) runs its own TEST pipeline (``silver_records.pipeline``: the source's intake reads
on a fresh TEST tenant of the in-process mock world, fixtures first, sealed as the broker
does, the notebook in the flow sandbox). Its records, the last per key as the Silver store
keeps them, are the Gold notebook's inputs: one ``schedule`` tick of a fresh sandboxed kernel
(``gold.run_gold_tick``) whose reads see only those records, its emits prepared by the
capability's Gold ``RecordWriter``. Nothing is written: the caller records the run
(``flow_runs``, TEST, counts only).

It passes when every input's Silver pipeline passed, at least one input source has a
record notebook, the Gold tick ran through and the contract refused none of its records.
A source without a record notebook (a moved normalise flow's: its signals are not
``silver_records``) is named in the summary and adds nothing. Summaries carry sources,
datasets, codes and counts, never a value.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from vibesoar_connector_sdk.content.capability import CapabilityFolder
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import FlowRunStatus
from vibesoar_layers.datasets import PreparedRecord, resolve
from vibesoar_worker.capability_data.port import readable_sources
from vibesoar_worker.connectors.scenarios import ScenarioWorld
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.kernels.tick import JsonObject
from vibesoar_worker.notebooks.folder import NotebookFilesError, NotebookUnderTest, notebook_of
from vibesoar_worker.silver_records.catalog import is_record_source

type Folders = Callable[[Capability], Awaitable[CapabilityFolder]]
"""The capability folder of a capability: at the version's commit (the job), or of the
working tree (``make notebooks-test``)."""

NO_SILVER_INPUT = "NoSilverInput"
PIPELINE_FLOW_PREFIX = "gold-test"


@dataclass
class GoldPipelineResult:
    status: FlowRunStatus
    summary: str | None = None
    inputs: int = 0
    """Silver records the Gold tick read (the last per key of each input's pipeline)."""
    records: int = 0
    """Gold records it emitted (the last per key, as the Gold commit keeps them)."""
    refused: dict[str, int] = field(default_factory=dict)
    sources: tuple[str, ...] = ()
    """The input sources whose record notebook ran."""

    @property
    def passed(self) -> bool:
        return self.status is FlowRunStatus.SUCCEEDED and not self.refused


def home_of(source: str) -> Capability | None:
    """The capability whose folder holds ``source`` (its home, NB2)."""
    return next(
        (c for c, contract in CAPABILITY_CONTRACTS.items() if source in contract.home_sources),
        None,
    )


def input_sources(notebook: NotebookUnderTest) -> dict[str, set[str]]:
    """Source -> the Silver datasets (``silver.<name>``) the notebook reads of it."""
    wanted: dict[str, set[str]] = {}
    for given in notebook.meta.inputs:
        if not given.dataset.startswith("silver."):
            continue
        name = resolve(given.dataset).name
        sources = (
            [given.source]
            if given.source is not None
            else list(readable_sources(notebook.capability, name))
        )
        for source in sources:
            wanted.setdefault(source, set()).add(given.dataset)
    return wanted


def _latest(records: list[PreparedRecord]) -> list[PreparedRecord]:
    by_key: dict[tuple[str, str], PreparedRecord] = {}
    for record in records:
        by_key[(record.target.ref, record.key)] = record
    return list(by_key.values())


async def run_gold_pipeline(
    notebook: NotebookUnderTest,
    folders: Folders,
    world: Callable[[], ScenarioWorld],
    *,
    sandbox: SandboxSettings | None = None,
) -> GoldPipelineResult:
    """The TEST pipeline of the Gold notebook ``notebook`` (module docstring)."""
    from vibesoar_worker.notebooks.gold import run_gold_tick
    from vibesoar_worker.silver_records.pipeline import run_pipeline

    records: dict[tuple[str, str], list[JsonObject]] = {}
    ran: list[str] = []
    skipped: list[str] = []
    for source, datasets in sorted(input_sources(notebook).items()):
        home = home_of(source)
        if home is None or not is_record_source(source):
            skipped.append(source)
            continue
        try:
            silver = notebook_of(await folders(home), f"silver-{source}")
        except NotebookFilesError as error:
            return GoldPipelineResult(
                FlowRunStatus.FAILED, f"SilverUnavailable: {source} ({error.code})"
            )
        made = world()
        try:
            result = await run_pipeline(
                silver,
                made,
                flow_id=f"{PIPELINE_FLOW_PREFIX}-{source}"[:64],
                version=1,
                sandbox=sandbox,
            )
        finally:
            await made.aclose()
        if not result.passed:
            reason = result.summary or ", ".join(sorted(result.refused)) or result.status.value
            return GoldPipelineResult(
                FlowRunStatus.FAILED, f"SilverFailed: {source}: {reason}"[:500]
            )
        ran.append(source)
        for record in _latest(result.prepared):
            if record.target.ref in datasets:
                records.setdefault((record.target.ref, source), []).append(
                    dict(record.valid.document)
                )
    if not ran:
        return GoldPipelineResult(
            FlowRunStatus.FAILED, f"{NO_SILVER_INPUT}: no input source has a record notebook"
        )
    inputs = sum(len(r) for r in records.values())
    tick = await run_gold_tick(notebook.notebook_id, notebook.data, records)
    if tick.port is None:
        return GoldPipelineResult(
            FlowRunStatus.FAILED, tick.error, inputs=inputs, sources=tuple(ran)
        )
    refused: dict[str, int] = {}
    for code in tick.port.refused:
        refused[code] = refused.get(code, 0) + 1
    emitted = len(tick.port.latest())
    summary = f"sources {', '.join(ran)}; Silver records {inputs}; Gold records {emitted}"
    if skipped:
        summary += f"; no record notebook: {', '.join(skipped)}"
    return GoldPipelineResult(
        FlowRunStatus.SUCCEEDED if not refused else FlowRunStatus.FAILED,
        summary[:500],
        inputs=inputs,
        records=emitted,
        refused=refused,
        sources=tuple(ran),
    )


__all__ = [
    "NO_SILVER_INPUT",
    "GoldPipelineResult",
    "home_of",
    "input_sources",
    "run_gold_pipeline",
]
