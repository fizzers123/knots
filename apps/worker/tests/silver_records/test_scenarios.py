"""NB-036: the scenarios and the TEST pipeline of a Silver record notebook (real sandbox,
no database): expectations that hold pass, expectations that do not fail with their ids,
an expectation naming a value outside its input, an undeclared request and a transport
reject are invalid; a notebook that reads another source's Bronze fails its run."""

from pathlib import Path
from typing import Final

import pytest
from knots.scenario import FolderSource, LoadedScenario, parse_scenario

from vibesoar_contracts.content_tests import ScenarioFailureReason, ScenarioRunStatus
from vibesoar_contracts.notebooks import NotebookMeta
from vibesoar_worker.connectors.scenarios import in_process_world
from vibesoar_worker.notebooks.folder import notebook_of, read_directory
from vibesoar_worker.silver_records.pipeline import run_pipeline
from vibesoar_worker.silver_records.scenarios import run_scenario

from .conftest import ROOT, cmdb_notebook, needs_sandbox, with_code

pytestmark = needs_sandbox

TICKETING: Final = ROOT / "capabilities" / "ticketing"
FOLDER: Final = "flows/ticketing-silver-servicenow-cmdb"


def intake() -> NotebookMeta:
    return notebook_of(read_directory(TICKETING), "bronze-servicenow-cmdb").meta


def scenario(tmp_path: Path, yaml_text: str, payloads: dict[str, str]) -> LoadedScenario:
    folder = tmp_path / FOLDER / "scenarios"
    (folder / "payloads").mkdir(parents=True)
    (folder / "scn.yaml").write_text(yaml_text)
    for name, body in payloads.items():
        (folder / "payloads" / f"{name}.json").write_text(body)
    return parse_scenario(
        FolderSource(tmp_path), FOLDER, "scn.yaml", flow_id="ticketing-silver-servicenow-cmdb"
    )


SERVICE: Final = (TICKETING / "scenarios" / "silver-servicenow-cmdb" / "payloads").joinpath(
    "finance-file-services.json"
)


def one(expect: str, request: str = "table_cmdb_ci") -> str:
    return (
        "name: test\n"
        f"silverInputs:\n  - {{ request: {request}, payloadRef: payloads/service.json }}\n"
        f"expect:\n{expect}"
    )


async def test_expectations_that_do_not_hold_fail_by_id(tmp_path: Path) -> None:
    loaded = scenario(
        tmp_path,
        one(
            "  records:\n"
            "    - { id: wrong-tier, dataset: silver.cmdb_services,\n"
            "        fields: { criticality: tier0 } }\n"
            "    - { id: too-many, dataset: silver.cmdb_services, count: 0 }\n"
            "  rejected:\n    - { id: no-reject, reason: schema }\n"
        ),
        {"service": SERVICE.read_text()},
    )
    result = await run_scenario(cmdb_notebook(), intake(), loaded)
    assert result.status is ScenarioRunStatus.FAILED
    assert [(f.expectation_id, f.reason) for f in result.failures] == [
        ("wrong-tier", ScenarioFailureReason.MISSING),
        ("too-many", ScenarioFailureReason.UNEXPECTED),
        ("no-reject", ScenarioFailureReason.MISSING),
    ]


@pytest.mark.parametrize(
    ("yaml_text", "payload", "summary"),
    [
        (
            one(
                "  records:\n    - { id: x-y, dataset: silver.cmdb_services, "
                "fields: { name: Not In The Input } }\n"
            ),
            SERVICE.read_text(),
            "expected value outside its input",
        ),
        (
            one("  records:\n    - { id: x-y, dataset: silver.inventory }\n", "health"),
            SERVICE.read_text(),
            "request_undeclared",
        ),
        (
            one("  records:\n    - { id: x-y, dataset: silver.inventory }\n"),
            '{"number": "AA-1107"}',
            "transport_schema",
        ),
    ],
)
async def test_an_invalid_scenario_is_an_error(
    tmp_path: Path, yaml_text: str, payload: str, summary: str
) -> None:
    loaded = scenario(tmp_path, yaml_text, {"service": payload})
    result = await run_scenario(cmdb_notebook(), intake(), loaded)
    assert result.status is ScenarioRunStatus.ERROR
    assert summary in (result.error_summary or "")


async def test_a_notebook_reading_another_sources_bronze_fails_its_run(tmp_path: Path) -> None:
    read_past_the_lint = "import knots\nother = 'bronze.' + 'tenable'\nknots.read(other)\n"
    loaded = scenario(
        tmp_path,
        one("  records:\n    - { id: x-y, dataset: silver.inventory }\n"),
        {"service": SERVICE.read_text()},
    )
    result = await run_scenario(cmdb_notebook(data=with_code(read_past_the_lint)), intake(), loaded)
    assert result.status is ScenarioRunStatus.ERROR
    assert (result.error_summary or "").startswith("RunFailed: failed")


async def test_the_test_pipeline_reads_a_test_tenant_and_runs_the_notebook() -> None:
    notebook = notebook_of(read_directory(TICKETING), "silver-servicenow-cmdb")
    world = in_process_world()
    try:
        result = await run_pipeline(
            notebook, world, flow_id="ticketing-silver-servicenow-cmdb", version=1
        )
    finally:
        await world.aclose()
    assert result.passed, result.summary
    assert result.items > 100
    assert result.records > result.items
