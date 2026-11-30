"""CN-031: the generated checks and the author scenarios run a script action through the
worker's sandbox, as a PROD run would: ``endpoint.isolate`` version 2 (the K16 change of
``scripts/demo_connectors/``) passes the purity of its dry run, target confinement,
idempotency and its scenarios, in process and in the confined child of the job. A job
without the scripts reports the script as not run, as before."""

import base64

from vibesoar_contracts.connector_content import ConnectorRunStatus, ConnectorScenarioCheck
from vibesoar_worker.connectors import scenarios
from vibesoar_worker.connectors.replay import FileSettings
from vibesoar_worker.connectors.scenarios import (
    in_process_world,
    planned_jobs,
    run_check,
    script_files,
)

from .conftest import (
    FAST,
    NOW,
    ROOT,
    Repo,
    Sessions,
    add_scenario_runs,
    add_version,
    baseline_files,
    compile_files,
)

ENDPOINT = "defender-endpoint"
SCRIPT = f"connectors/{ENDPOINT}/actions/endpoint_isolate.py"
Check = ConnectorScenarioCheck


def version_2() -> dict[str, bytes]:
    """Version 1 with the documents of the demo change over it, as the demo commits it."""
    files = baseline_files(ENDPOINT)
    change = ROOT / "scripts" / "demo_connectors" / ENDPOINT
    files.update(
        {p.relative_to(change).as_posix(): p.read_bytes() for p in change.rglob("*") if p.is_file()}
    )
    return files


def test_a_job_carries_the_scripts_but_not_their_tests() -> None:
    found = script_files(ENDPOINT, version_2())
    assert list(found) == [SCRIPT]
    assert base64.b64decode(found[SCRIPT]).startswith(b'"""endpoint.isolate')


async def test_every_check_and_scenario_of_version_2_passes_with_its_script() -> None:
    files = version_2()
    compilation = compile_files(ENDPOINT, files)
    jobs = planned_jobs(compilation.compiled, compilation.canonical_json, compilation.sha256, files)
    checks = {j.check for j in jobs}
    assert checks >= {Check.READ_PURITY, Check.TARGET_CONFINEMENT, Check.IDEMPOTENCY}
    assert {j.scenario_id for j in jobs if j.scenario_id} >= {
        "isolate-by-name",
        "reimaged-name-refused",
        "contain-second-laptop",
        "unknown-device-refused",
    }
    for planned in jobs:
        assert planned.scripts.keys() == {SCRIPT}
        world = in_process_world()
        try:
            result = await run_check(planned, world, FAST)
        finally:
            await world.aclose()
        assert result.status is ConnectorRunStatus.PASSED, (planned.check, planned.scenario_id)


async def test_without_its_script_the_action_is_reported_not_run() -> None:
    """Only the script is missing, so the run is an error, never a pass."""
    files = version_2()
    compilation = compile_files(ENDPOINT, files)
    jobs = planned_jobs(compilation.compiled, compilation.canonical_json, compilation.sha256, files)
    for planned in jobs:
        if planned.check not in (Check.TARGET_CONFINEMENT, Check.IDEMPOTENCY):
            continue
        bare = planned.model_copy(update={"scripts": {}})
        world = in_process_world()
        try:
            result = await run_check(bare, world, FAST)
        finally:
            await world.aclose()
        isolate = [f for f in result.failures if f.fields == ["script"]]
        assert [f.expectation_id.endswith("endpoint-isolate") for f in isolate] == [True]
        assert (result.status, result.error_summary) == (ConnectorRunStatus.ERROR, "ScriptsNotRun")


async def test_a_tampered_script_does_not_run() -> None:
    files = version_2()
    compilation = compile_files(ENDPOINT, files)
    [confinement] = [
        j
        for j in planned_jobs(
            compilation.compiled, compilation.canonical_json, compilation.sha256, files
        )
        if j.check is Check.TARGET_CONFINEMENT
    ]
    tampered = base64.b64encode(files["actions/endpoint_isolate.py"] + b"\n# changed\n")
    job = confinement.model_copy(update={"scripts": {SCRIPT: tampered.decode("ascii")}})
    world = in_process_world()
    try:
        result = await run_check(job, world, FAST)
    finally:
        await world.aclose()
    assert result.status is not ConnectorRunStatus.PASSED


async def test_the_scripts_run_in_the_confined_child_of_the_job(
    sessions: Sessions, repo: Repo, file_settings: FileSettings
) -> None:
    files = version_2()
    compilation = compile_files(ENDPOINT, files)
    jobs = [
        j
        for j in planned_jobs(
            compilation.compiled, compilation.canonical_json, compilation.sha256, files
        )
        if j.check in (Check.TARGET_CONFINEMENT, Check.READ_PURITY)
        or j.scenario_id == "reimaged-name-refused"
    ]
    row = await add_version(sessions, ENDPOINT, 31, files, repo.commit(ENDPOINT, files))
    run_ids = await add_scenario_runs(sessions, row, jobs)
    child = FAST.model_copy(update={"in_child": True})
    outcomes = await scenarios.execute_scenario_runs(
        sessions, run_ids, settings=child, files=file_settings, now=lambda: NOW
    )
    assert [o.status for o in outcomes] == [ConnectorRunStatus.PASSED] * len(jobs)
