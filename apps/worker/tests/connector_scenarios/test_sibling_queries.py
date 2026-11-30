"""An Act scenario's query steps run on the sibling requests notebook (NB-050): the
requests notebook of the same source in the same folder, on the same TEST tenant, as
CN-031's query steps ran on the one definition that held the action and the queries. A
sibling of another product or with another hash is refused; a query neither offers fails
exactly as it did before. Synthetic data only."""

import base64
from pathlib import Path
from typing import Final

from knots.connector_scenario import sha256 as scenario_sha256

from vibesoar_contracts.connector_content import ConnectorRunStatus, ConnectorScenarioCheck
from vibesoar_worker.connectors.scenarios import (
    CheckJob,
    ScenarioResult,
    in_process_world,
    run_check,
)
from vibesoar_worker.notebooks import requests
from vibesoar_worker.notebooks.folder import NotebookUnderTest, notebook_of, read_directory

from .conftest import FAST

ROOT: Final = Path(__file__).resolve().parents[4]
DETECTION: Final = ROOT / "capabilities" / "detection"
FIREWALL: Final = ROOT / "capabilities" / "firewall_policy"
ISOLATE: Final = "act-defender-endpoint-endpoint-isolate"
SCENARIO: Final = b"""# Synthetic NB-050 scenario: a preview, then the device on the sibling.
name: Preview an isolation, then read the device
steps:
  - id: preview-isolation
    action: endpoint.isolate
    params:
      deviceIds: [device:laptop-zh-0388]
      isolationType: Selective
      comment: "SEC-INC-48213: precautionary isolation"
    dryRun: true
    expect: { status: ok, count: 1, worldChanged: false }
  - id: look-up-device
    query: device
    params: { deviceId: device:laptop-zh-0388 }
    expect: { count: 1, worldChanged: false }
"""
NOT_OFFERED: Final = b"""# Synthetic NB-050 scenario: a query kind neither definition offers.
name: A query of another product
steps:
  - id: look-up-host
    query: host
    params: { deviceId: device:laptop-zh-0388 }
    expect: { count: 1 }
"""


def act_notebook() -> NotebookUnderTest:
    return notebook_of(read_directory(DETECTION), ISOLATE)


def scenario_job(base: CheckJob, raw: bytes) -> CheckJob:
    return base.model_copy(
        update={
            "check": ConnectorScenarioCheck.AUTHOR_SCENARIO,
            "scenario_id": "nb050-synthetic",
            "scenario_sha256": scenario_sha256(raw),
            "scenario": base64.b64encode(raw).decode("ascii"),
        }
    )


def base_job() -> CheckJob:
    jobs = requests.check_jobs(act_notebook())
    assert jobs
    assert all(job.sibling_definition is not None for job in jobs)
    return jobs[0]


async def run(job: CheckJob) -> ScenarioResult:
    world = in_process_world()
    try:
        return await run_check(job, world, FAST)
    finally:
        await world.aclose()


def test_an_act_notebooks_jobs_carry_its_sources_requests_notebook() -> None:
    sibling = requests.sibling_requests(act_notebook())
    assert sibling is not None
    canonical, digest = sibling
    job = base_job()
    assert job.sibling_definition == canonical.decode("ascii")
    assert job.sibling_definition_sha256 == digest
    other = notebook_of(read_directory(DETECTION), "bronze-defender-endpoint-requests")
    assert all(j.sibling_definition is None for j in requests.check_jobs(other))


async def test_a_query_step_runs_on_the_sibling() -> None:
    result = await run(scenario_job(base_job(), SCENARIO))
    assert result.status is ConnectorRunStatus.PASSED, result


async def test_without_the_sibling_the_query_step_fails() -> None:
    bare = base_job().model_copy(
        update={"sibling_definition": None, "sibling_definition_sha256": None}
    )
    result = await run(scenario_job(bare, SCENARIO))
    assert result.status is ConnectorRunStatus.FAILED
    assert [f.expectation_id for f in result.failures] == ["look-up-device"]


async def test_a_query_neither_offers_fails_as_before() -> None:
    with_sibling = await run(scenario_job(base_job(), NOT_OFFERED))
    bare = base_job().model_copy(
        update={"sibling_definition": None, "sibling_definition_sha256": None}
    )
    before = await run(scenario_job(bare, NOT_OFFERED))
    assert with_sibling.status is ConnectorRunStatus.FAILED
    assert with_sibling == before


async def test_a_sibling_of_another_product_is_refused() -> None:
    fortinac = notebook_of(read_directory(FIREWALL), "bronze-fortinac-requests")
    found = fortinac.compilation.compilation
    assert found is not None
    job = base_job().model_copy(
        update={
            "sibling_definition": found.canonical_json.decode("ascii"),
            "sibling_definition_sha256": found.sha256,
        }
    )
    result = await run(scenario_job(job, SCENARIO))
    assert (result.status, result.error_summary) == (ConnectorRunStatus.ERROR, "CompiledRefused")


async def test_a_sibling_with_another_hash_or_half_declared_is_refused() -> None:
    job = base_job()
    for update in (
        {"sibling_definition_sha256": "0" * 64},
        {"sibling_definition_sha256": None},
        {"sibling_definition": None},
    ):
        result = await run(scenario_job(job.model_copy(update=update), SCENARIO))
        assert (result.status, result.error_summary) == (
            ConnectorRunStatus.ERROR,
            "CompiledRefused",
        ), update
