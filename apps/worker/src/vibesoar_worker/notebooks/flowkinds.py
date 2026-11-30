"""The flow kinds (Silver, Gold, Decide, Enrich) on the flow machinery, reused by import.

A notebook of a flow kind is a flow version (ND13): a ``flows`` row with its capability
and stem, ``flow_versions`` with the commit and both hashes. Its TEST pipeline and its
scenarios run exactly as a flow's do (``flows/pipeline.py``, ``flows/scenarios.py``); only
the files come from the capability folder:

- :class:`NotebookFlowRepository` is the ``FlowRepository`` that serves a notebook and its
  ``tests/test_<stem>.py`` as ``flow.ipynb`` and ``test_flow.py`` of its flow id, and only
  at its commit, so ``FlowRunner`` checks both hashes before every run as for any flow;
- :class:`MemorySource` is the ``ScenarioSource`` that serves ``scenarios/<stem>/`` of the
  folder as ``flows/<flow id>/scenarios/``, so ``knots.scenario.parse_scenario`` reads a
  notebook's scenarios and payloads unchanged.

The working tree (``make notebooks-test``) has no ``flows`` row: its flow id is
``<capability>-<stem>`` and its stage follows from the kind (Silver ``normalise``, Enrich
``enrich``, Decide the decision point's stage). Gold has no flow runtime yet (NB-034): its
scenarios are an ``error`` (``NoRuntime``) until then.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from knots.repository import NOTEBOOK, TEST, Commit, RepositoryError
from knots.scenario import LoadedScenario, ScenarioError, parse_scenario, scenario_names

from vibesoar_contracts.content_tests import ScenarioRunStatus
from vibesoar_contracts.flows import (
    DECISION_POINT_STAGES,
    FlowStage,
    FlowVersionStatus,
)
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.scenarios import (
    WORKING_TREE,
    ScenarioResult,
    ScenarioWorld,
    Subject,
    run_scenario,
)
from vibesoar_worker.flows.store import VersionRef
from vibesoar_worker.notebooks.folder import NotebookUnderTest

FLOWS: Final = "flows"
NO_RUNTIME: Final = "NoRuntime"
NO_SCENARIOS: Final = "NoScenarios"
SCENARIOS_INVALID: Final = "ScenarioInvalid"
FLOW_KINDS: Final = frozenset(
    {NotebookKind.SILVER, NotebookKind.GOLD, NotebookKind.DECIDE, NotebookKind.ENRICH}
)


class NotebookFlowRepository:
    """A ``FlowRepository`` over notebooks in memory: ``(commit, flow id)`` to the notebook
    and its test. Anything else is ``RepositoryError``, as a missing file."""

    def __init__(self, files: Mapping[tuple[str, str], tuple[bytes, bytes]]) -> None:
        self._files = dict(files)

    @property
    def branch(self) -> str:
        return "notebooks"

    def head(self) -> str:
        return WORKING_TREE

    def flow_ids(self, commit: str) -> list[str]:
        return sorted(f for c, f in self._files if c == commit)

    def commits(self, flow_id: str) -> list[Commit]:
        del flow_id
        return []

    def read(self, commit: str, flow_id: str, name: str) -> bytes:
        found = self._files.get((commit, flow_id))
        if found is None or name not in (NOTEBOOK, TEST):
            msg = "notebook not found"
            raise RepositoryError(msg)
        return found[0] if name == NOTEBOOK else found[1]

    @classmethod
    def of(cls, notebook: NotebookUnderTest, flow_id: str, commit: str) -> "NotebookFlowRepository":
        return cls({(commit, flow_id): (notebook.data, notebook.test or b"")})


class MemorySource:
    """A ``ScenarioSource`` over files in memory (repository-relative paths)."""

    def __init__(self, files: Mapping[str, bytes]) -> None:
        self._files = dict(files)

    def list(self, folder: str) -> list[str]:
        prefix = folder.rstrip("/") + "/"
        return sorted(
            p.removeprefix(prefix)
            for p in self._files
            if p.startswith(prefix) and "/" not in p.removeprefix(prefix)
        )

    def read(self, path: str) -> bytes:
        found = self._files.get(path)
        if found is None:
            msg = f"{path}: not found"
            raise ScenarioError(msg)
        return found


def scenario_source(notebook: NotebookUnderTest, flow_id: str) -> MemorySource:
    """``scenarios/<stem>/`` of the folder as ``flows/<flow id>/scenarios/``."""
    return MemorySource(
        {
            f"{FLOWS}/{flow_id}/scenarios/{path}": data
            for path, data in notebook.scenario_files().items()
        }
    )


def flow_scenarios(notebook: NotebookUnderTest, flow_id: str) -> list[LoadedScenario]:
    """Every scenario of the notebook, sorted by id; one broken file fails the set."""
    source = scenario_source(notebook, flow_id)
    folder = f"{FLOWS}/{flow_id}"
    return [
        parse_scenario(source, folder, name, flow_id=flow_id)
        for name in scenario_names(source, folder)
    ]


def flow_scenario(notebook: NotebookUnderTest, flow_id: str, scenario_id: str) -> LoadedScenario:
    return parse_scenario(
        scenario_source(notebook, flow_id),
        f"{FLOWS}/{flow_id}",
        f"{scenario_id}.yaml",
        flow_id=flow_id,
    )


def working_flow_id(notebook: NotebookUnderTest) -> str:
    return f"{notebook.capability.value}-{notebook.stem}"[:64]


def is_record_silver(notebook: NotebookUnderTest) -> bool:
    """A Silver notebook that writes ``silver_records`` (NB-036): its TEST pipeline and
    scenarios are the Silver runtime's (``silver_records.pipeline``, ``.scenarios``), not
    the flow pipeline's."""
    from vibesoar_worker.silver_records.catalog import is_record_source

    return notebook.kind is NotebookKind.SILVER and is_record_source(notebook.meta.source)


def working_stage(notebook: NotebookUnderTest) -> FlowStage | None:
    """The flow stage a notebook of a flow kind runs as; ``None`` for Gold, which has no
    flow stage: its scenarios run as kernel ticks (``notebooks.gold``, NB-042)."""
    kind = notebook.kind
    if kind is NotebookKind.SILVER:
        return FlowStage.NORMALISE
    if kind is NotebookKind.ENRICH:
        return FlowStage.ENRICH
    point = notebook.meta.decision_point
    if kind is NotebookKind.DECIDE and point is not None:
        return DECISION_POINT_STAGES[point][1]
    return None


@dataclass(frozen=True)
class FlowSubject:
    """A notebook of a flow kind as a flow version, and the repository that serves it."""

    ref: VersionRef
    repository: NotebookFlowRepository
    name: str

    @property
    def subject(self) -> Subject:
        return Subject(ref=self.ref, name=self.name)


def subject_of(
    notebook: NotebookUnderTest,
    *,
    flow_id: str,
    version: int,
    commit: str,
    stage: FlowStage,
    source_id: str | None,
    status: FlowVersionStatus = FlowVersionStatus.IN_PROD,
) -> FlowSubject:
    ref = VersionRef(
        flow_id=flow_id,
        version=version,
        commit_sha=commit,
        notebook_sha256=notebook.sha256,
        test_sha256=notebook.test_sha256 or "",
        stage=stage,
        source_id=source_id,
        status=status,
        decision_point=notebook.meta.decision_point,
    )
    return FlowSubject(ref, NotebookFlowRepository.of(notebook, flow_id, commit), notebook.stem)


def working_subject(notebook: NotebookUnderTest) -> FlowSubject | None:
    stage = working_stage(notebook)
    if stage is None:
        return None
    return subject_of(
        notebook,
        flow_id=working_flow_id(notebook),
        version=1,
        commit=WORKING_TREE,
        stage=stage,
        source_id=notebook.meta.source if notebook.kind is NotebookKind.SILVER else None,
    )


async def run_flow_scenario(
    subject: FlowSubject,
    loaded: LoadedScenario,
    *,
    database_url: str,
    world: ScenarioWorld,
    sandbox: SandboxSettings | None = None,
) -> ScenarioResult:
    """One flow scenario of a notebook against the scratch database ``database_url``."""
    return await run_scenario(
        subject.subject,
        loaded,
        database_url=database_url,
        world=world,
        repository=subject.repository,
        sandbox=sandbox,
    )


def error_result(summary: str) -> ScenarioResult:
    return ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary=summary)


__all__ = [
    "FLOW_KINDS",
    "NO_RUNTIME",
    "NO_SCENARIOS",
    "FlowSubject",
    "MemorySource",
    "NotebookFlowRepository",
    "error_result",
    "flow_scenario",
    "flow_scenarios",
    "is_record_silver",
    "run_flow_scenario",
    "scenario_source",
    "subject_of",
    "working_flow_id",
    "working_stage",
    "working_subject",
]
