"""The TEST pipeline of a Silver record notebook (NB-036): its source's intake reads on a
fresh TEST tenant of the in-process mock world, the notebook on exactly those items.

The source's Bronze intake notebook (``bronze-<source>`` of the same capability folder)
names the reads: its ``events`` and ``inventory`` requests are sent once each by the broker
of its compiled definition to a fresh TEST tenant (fixtures first), and every page is
recorded (``notebooks.requests.record_calls``, NB-016). The pages are split by the declared
envelope and sealed as the broker does (``sealing``); the notebook then runs in the flow
sandbox on them (``runner``). It passes when the run succeeded and the store refused no
record it emitted (``RecordWriter.prepare``: the full contract). Nothing is written: the
caller records the run (``flow_runs``, TEST, counts only).
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime

from pydantic import JsonValue

from vibesoar_contracts.flows import FlowRunStatus
from vibesoar_layers.datasets import PreparedRecord
from vibesoar_worker.connectors.scenarios import ScenarioWorld
from vibesoar_worker.flows.sandbox import SandboxSettings, error_summary
from vibesoar_worker.notebooks.folder import NotebookFilesError, NotebookUnderTest, notebook_of
from vibesoar_worker.silver_records.batch import JsonObject
from vibesoar_worker.silver_records.catalog import RecordNotebook, RecordNotebookError
from vibesoar_worker.silver_records.runner import RecordRun, run_records
from vibesoar_worker.silver_records.sealing import envelope_list, seal

MAX_RECORDS = 50_000


@dataclass
class PipelineResult:
    status: FlowRunStatus
    summary: str | None = None
    items: int = 0
    records: int = 0
    rejected: int = 0
    refused: dict[str, int] = field(default_factory=dict)
    prepared: list[PreparedRecord] = field(default_factory=list, repr=False)
    """The records the run emitted, prepared and never written (the Gold TEST pipeline
    feeds them to the Gold notebook, ``notebooks.gold_pipeline``)."""

    @property
    def passed(self) -> bool:
        return self.status is FlowRunStatus.SUCCEEDED and not self.refused


def record_notebook(notebook: NotebookUnderTest, flow_id: str, version: int) -> RecordNotebook:
    return RecordNotebook.load(notebook.notebook_id, flow_id, version, notebook.data)


def _elements(page: JsonValue, list_field: str | None) -> list[JsonObject]:
    body = page.get("body") if isinstance(page, dict) else None
    if list_field is None:
        return [body] if isinstance(body, dict) else []
    found = body.get(list_field) if isinstance(body, dict) else None
    return [e for e in found if isinstance(e, dict)] if isinstance(found, list) else []


async def run_pipeline(
    notebook: NotebookUnderTest,
    world: ScenarioWorld | None,
    *,
    flow_id: str,
    version: int,
    sandbox: SandboxSettings | None = None,
    now: datetime | None = None,
) -> PipelineResult:
    from vibesoar_worker.notebooks import requests

    started = now if now is not None else datetime.now(UTC)
    try:
        subject = record_notebook(notebook, flow_id, version)
        intake = notebook_of(notebook.folder, f"bronze-{subject.source}")
    except (RecordNotebookError, NotebookFilesError) as error:
        code = getattr(error, "code", "Invalid")
        return PipelineResult(FlowRunStatus.FAILED, error_summary("NotebookInvalid") + f" ({code})")
    calls = await requests.record_calls(intake, world)
    failed = [c.error for c in calls if c.error is not None]
    if failed:
        return PipelineResult(FlowRunStatus.FAILED, f"ReadFailed: {failed[0]}"[:200])
    elements: list[tuple[str, JsonObject]] = []
    for call in calls:
        request = call.operation.request
        list_field = envelope_list(intake.meta, request)
        for page in call.pages:
            elements.extend((request, e) for e in _elements(page, list_field))
    sealed = seal(subject.source, intake.meta, elements, started)
    run: RecordRun = await run_records(
        subject,
        sealed.batch(subject.source, started),
        sandbox=sandbox if sandbox is not None else SandboxSettings(),
        max_records=MAX_RECORDS,
    )
    return PipelineResult(
        run.status,
        run.summary,
        items=len(sealed.items),
        records=len(run.prepared),
        rejected=len(run.skips),
        refused=dict(run.refused),
        prepared=list(run.prepared),
    )


__all__ = ["PipelineResult", "record_notebook", "run_pipeline"]
