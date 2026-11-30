"""Every check of one notebook, by kind (``docs/history/notebooks/NOTEBOOKS_BACKLOG.md``
section 5), as ``make notebooks-test`` and CI run them on the working tree. Nothing is stored.

- every kind: ``unit_test`` (``unit.py``);
- Bronze intake and Bronze requests: ``replay``, ``test_run`` (the TEST pipeline) and the
  generated checks and author scenarios in a fresh TEST tenant (``requests.py``);
- Act: ``replay`` and the generated checks with ``target_confinement`` and ``idempotency``
  and its author scenarios;
- Silver, Decide and Enrich: their flow scenarios, each on a scratch database of its
  own (``flowkinds.py``); a notebook of a flow kind without a scenario fails
  (``NoScenarios``), as a flow does;
- Gold: its TEST pipeline (``test_run``, NB-040: its inputs' Silver notebooks on a fresh
  TEST tenant's reads, then the Gold notebook on that Silver, ``gold_pipeline.py``) and its
  scenarios (NB-042: ``goldInputs``, ``expect.goldRecords``, each one tick of a fresh
  sandboxed kernel over the scenario's Silver records, ``gold.py``; no database); without a
  scenario it fails (``NoScenarios``);
- a Silver **record** notebook (NB-036, ``flowkinds.is_record_silver``): the Silver
  runtime's TEST pipeline (``test_run``: its source's intake reads on a fresh TEST tenant,
  the notebook on those sealed items, no record refused by the store) and its scenarios
  (``silverInputs``, ``expect.records``, ``expect.rejected``; no database needed).

Lines name checks, test ids, expectation ids, reason codes and field names, never a value.
"""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from knots.scenario import ScenarioError

from vibesoar_connector_sdk.content.capability import CapabilityFolder
from vibesoar_contracts.connector_content import ConnectorRunStatus
from vibesoar_contracts.content_tests import ScenarioRunStatus
from vibesoar_contracts.notebooks import NotebookGateCheckName, NotebookKind
from vibesoar_worker.connectors.replay import ReplayReport, TestResult
from vibesoar_worker.connectors.scenarios import (
    ConnectorScenarioSettings,
    ScenarioWorld,
    in_process_world,
    run_check,
)
from vibesoar_worker.connectors.scenarios import ScenarioResult as CheckResult
from vibesoar_worker.flows import scenarios as flow_scenarios
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.notebooks import flowkinds, requests, unit
from vibesoar_worker.notebooks.folder import NotebookUnderTest

REPLAY: Final = NotebookGateCheckName.REPLAY.value
SCENARIOS: Final = NotebookGateCheckName.SCENARIOS.value
NO_SERVER: Final = "ScratchUnavailable: NoScenarioServer"


@dataclass
class CheckOutcome:
    name: str
    passed: bool
    lines: list[str] = field(default_factory=list)
    summary: str = ""


@dataclass
class NotebookReport:
    notebook_id: str
    kind: NotebookKind
    checks: list[CheckOutcome] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return bool(self.checks) and all(c.passed for c in self.checks)

    def check(self, name: str) -> CheckOutcome | None:
        return next((c for c in self.checks if c.name == name), None)


@dataclass
class CheckSettings:
    sandbox: SandboxSettings = field(default_factory=SandboxSettings)
    connector: ConnectorScenarioSettings = field(
        default_factory=lambda: ConnectorScenarioSettings(
            error_timeout_seconds=0.3, hang_seconds=1.0, in_child=False
        )
    )
    scenario_server: str | None = None
    """The scratch database server of flow scenarios (``VIBESOAR_TEST_DATABASE_URL``)."""
    world: Callable[[], ScenarioWorld] = in_process_world
    """A fresh mock world for each generated check, scenario and TEST pipeline."""
    flow_world: Callable[[], flow_scenarios.ScenarioWorld] = flow_scenarios.InProcessWorld
    root: Path | None = None
    """The working tree's ``capabilities/``: a Gold TEST pipeline reads its inputs' Silver
    notebooks from the folders of their home capabilities (``gold_pipeline``)."""


def _tests(name: str, results: list[TestResult]) -> CheckOutcome:
    failed = [t for t in results if not t.passed]
    lines = [f"{t.test_id} {t.reason}" for t in failed[:20]]
    return CheckOutcome(
        name, not failed, lines, f"{len(results) - len(failed)}/{len(results)} tests"
    )


def _replay(report: ReplayReport) -> CheckOutcome:
    return _tests(REPLAY, report.tests)


def _check(label: str, result: CheckResult) -> CheckOutcome:
    lines = []
    for failure in result.failures[:10]:
        fields = ",".join(failure.fields)
        lines.append(
            f"{failure.expectation_id} {failure.reason.value}"
            + (f" [{failure.request_name}]" if failure.request_name else "")
            + (f" ({fields})" if fields else "")
        )
    if result.error_summary:
        lines.append(f"error {result.error_summary}")
    return CheckOutcome(
        label, result.status is ConnectorRunStatus.PASSED, lines, result.status.value
    )


def _flow(label: str, result: flow_scenarios.ScenarioResult) -> CheckOutcome:
    lines = []
    for failure in result.failures[:10]:
        fields = f" [{', '.join(failure.fields)}]" if failure.fields else ""
        lines.append(f"{failure.expectation_id}: {failure.reason.value}{fields}")
    if result.error_summary:
        lines.append(f"error {result.error_summary}")
    return CheckOutcome(
        label, result.status is ScenarioRunStatus.PASSED, lines, result.status.value
    )


async def unit_check(notebook: NotebookUnderTest, settings: CheckSettings) -> CheckOutcome:
    report = await unit.run_unit_test(notebook, settings.sandbox)
    failed = unit.unit_failures(report)
    lines = [*failed, *(f"uncovered {line}" for line in report.uncovered_lines[:20])]
    if not report.passed and report.tests_run == 0:
        lines += report.summary.splitlines()[:5]
    return CheckOutcome(
        unit.UNIT_TEST,
        report.sufficient and not failed,
        lines,
        f"tests {report.tests_run}, failed {report.tests_failed}, "
        f"coverage {report.coverage_percent:.2f} %",
    )


async def request_checks(
    notebook: NotebookUnderTest, settings: CheckSettings
) -> list[CheckOutcome]:
    found = [_replay(await requests.run_replay(notebook))]
    if requests.pipeline_operations(notebook):
        world = settings.world()
        try:
            results = await requests.run_pipeline(notebook, settings.sandbox, world)
        finally:
            await world.aclose()
        found.append(_tests(requests.TEST_RUN, results))
    for job in requests.check_jobs(notebook):
        world = settings.world()
        try:
            result = await run_check(job, world, settings.connector)
        finally:
            await world.aclose()
        found.append(_check(requests.check_label(job), result))
    return found


async def flow_checks(notebook: NotebookUnderTest, settings: CheckSettings) -> list[CheckOutcome]:
    subject = flowkinds.working_subject(notebook)
    try:
        loaded = flowkinds.flow_scenarios(notebook, flowkinds.working_flow_id(notebook))
    except ScenarioError:
        return [CheckOutcome(SCENARIOS, False, [f"error {flowkinds.SCENARIOS_INVALID}"])]
    if not loaded:
        return [CheckOutcome(SCENARIOS, False, [f"error {flowkinds.NO_SCENARIOS}"])]
    if subject is None:
        return [CheckOutcome(SCENARIOS, False, [f"error {flowkinds.NO_RUNTIME}"])]
    found: list[CheckOutcome] = []
    for scenario in loaded:
        label = f"scenario:{scenario.scenario.id}"
        if settings.scenario_server is None:
            found.append(CheckOutcome(label, False, [f"error {NO_SERVER}"]))
            continue
        try:
            async with flow_scenarios.scratch_database(settings.scenario_server) as url:
                result = await flowkinds.run_flow_scenario(
                    subject,
                    scenario,
                    database_url=url,
                    world=settings.flow_world(),
                    sandbox=settings.sandbox,
                )
        except flow_scenarios.ScenarioRunError as error:
            result = flowkinds.error_result(error.summary)
        found.append(_flow(label, result))
    return found


async def silver_checks(notebook: NotebookUnderTest, settings: CheckSettings) -> list[CheckOutcome]:
    """A Silver record notebook's TEST pipeline and scenarios (NB-036)."""
    from vibesoar_worker.notebooks.folder import NotebookFilesError, notebook_of
    from vibesoar_worker.silver_records.pipeline import record_notebook, run_pipeline
    from vibesoar_worker.silver_records.scenarios import run_scenario

    flow_id = flowkinds.working_flow_id(notebook)
    world = settings.world()
    try:
        pipeline = await run_pipeline(
            notebook, world, flow_id=flow_id, version=1, sandbox=settings.sandbox
        )
    finally:
        await world.aclose()
    lines = [f"{k} {v}" for k, v in sorted(pipeline.refused.items())]
    if pipeline.summary:
        lines.append(pipeline.summary)
    found = [
        CheckOutcome(
            requests.TEST_RUN,
            pipeline.passed,
            lines,
            f"{pipeline.status.value}: items {pipeline.items}, records {pipeline.records}, "
            f"rejected {pipeline.rejected}",
        )
    ]
    try:
        loaded = flowkinds.flow_scenarios(notebook, flow_id)
    except ScenarioError:
        return [*found, CheckOutcome(SCENARIOS, False, [f"error {flowkinds.SCENARIOS_INVALID}"])]
    if not loaded:
        return [*found, CheckOutcome(SCENARIOS, False, [f"error {flowkinds.NO_SCENARIOS}"])]
    try:
        subject = record_notebook(notebook, flow_id, 1)
        intake = notebook_of(notebook.folder, f"bronze-{subject.source}")
    except NotebookFilesError as error:
        return [*found, CheckOutcome(SCENARIOS, False, [f"error {error.code}"])]
    for scenario in loaded:
        result = await run_scenario(subject, intake.meta, scenario, sandbox=settings.sandbox)
        found.append(_flow(f"scenario:{scenario.scenario.id}", result))
    return found


async def gold_test_run(notebook: NotebookUnderTest, settings: CheckSettings) -> CheckOutcome:
    """A Gold notebook's TEST pipeline (NB-040): its inputs' Silver notebooks on a fresh
    TEST tenant's reads, the Gold notebook on that Silver (``gold_pipeline``)."""
    from vibesoar_contracts.enums import Capability
    from vibesoar_worker.notebooks.folder import read_directory
    from vibesoar_worker.notebooks.gold_pipeline import run_gold_pipeline

    root = settings.root
    own = notebook.folder

    async def folders(capability: Capability) -> CapabilityFolder:
        if capability is own.capability or root is None:
            return own
        return await asyncio.to_thread(read_directory, root / capability.value)

    result = await run_gold_pipeline(notebook, folders, settings.world, sandbox=settings.sandbox)
    lines = [f"{k} {v}" for k, v in sorted(result.refused.items())]
    if not result.passed and result.summary:
        lines.append(result.summary)
    return CheckOutcome(
        requests.TEST_RUN,
        result.passed,
        lines,
        f"{result.status.value}: Silver records {result.inputs}, Gold records {result.records}",
    )


async def gold_checks(notebook: NotebookUnderTest, settings: CheckSettings) -> list[CheckOutcome]:
    """A Gold notebook's TEST pipeline (NB-040) and scenarios (NB-042)."""
    from vibesoar_worker.notebooks.gold import run_gold_scenario

    found = [await gold_test_run(notebook, settings)]
    try:
        loaded = flowkinds.flow_scenarios(notebook, flowkinds.working_flow_id(notebook))
    except ScenarioError:
        return [*found, CheckOutcome(SCENARIOS, False, [f"error {flowkinds.SCENARIOS_INVALID}"])]
    if not loaded:
        return [*found, CheckOutcome(SCENARIOS, False, [f"error {flowkinds.NO_SCENARIOS}"])]
    for scenario in loaded:
        result = await run_gold_scenario(notebook.notebook_id, notebook.data, scenario)
        found.append(_flow(f"scenario:{scenario.scenario.id}", result))
    return found


async def check_notebook(notebook: NotebookUnderTest, settings: CheckSettings) -> NotebookReport:
    """Every check of ``notebook`` for its kind, one after the other."""
    report = NotebookReport(notebook.notebook_id, notebook.kind)
    report.checks.append(await unit_check(notebook, settings))
    if flowkinds.is_record_silver(notebook):
        report.checks.extend(await silver_checks(notebook, settings))
    elif notebook.kind is NotebookKind.GOLD:
        report.checks.extend(await gold_checks(notebook, settings))
    elif notebook.declares_requests:
        report.checks.extend(await request_checks(notebook, settings))
    else:
        report.checks.extend(await flow_checks(notebook, settings))
    return report


__all__ = [
    "CheckOutcome",
    "CheckSettings",
    "NotebookReport",
    "check_notebook",
    "flow_checks",
    "gold_checks",
    "gold_test_run",
    "request_checks",
    "silver_checks",
    "unit_check",
]
