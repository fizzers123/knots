"""NB-016 acceptance: the checks of a notebook that declares requests, reusing CN-022 by
import. A declared read that writes (a mock route that changes state) fails
``read_purity``; an Act notebook whose action changes a non-target fails
``target_confinement``; the TEST pipeline runs the notebook's own code on what a TEST tenant
answered and validates its answers against the query kind's result model (CG8, ND8)."""

from collections.abc import Callable

from vibesoar_connectors_mock.defender_endpoint import DefenderEndpointMock
from vibesoar_contracts.connector_content import ConnectorScenarioCheck
from vibesoar_worker.connectors.scenarios import ScenarioWorld, in_process_world
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.notebooks import checks, requests
from vibesoar_worker.notebooks.checks import CheckOutcome, CheckSettings

from .conftest import (
    FAST,
    INTAKE,
    ISOLATE,
    REQUESTS,
    REQUESTS_CODE,
    REQUESTS_TEST,
    BeyondTargets,
    Folder,
    WritingQueries,
    detection,
    with_endpoint,
)

SANDBOX = SandboxSettings()


def settings(kind: type[DefenderEndpointMock] | None = None) -> CheckSettings:
    world: Callable[[], ScenarioWorld] = (
        in_process_world if kind is None else lambda: in_process_world(with_endpoint(kind))
    )
    return CheckSettings(sandbox=SANDBOX, connector=FAST, world=world)


def named(found: list[CheckOutcome], name: str) -> CheckOutcome:
    outcome = next((c for c in found if c.name == name), None)
    assert outcome is not None, [c.name for c in found]
    return outcome


async def test_every_check_of_the_honest_notebooks_passes(folder: Folder) -> None:
    detection(folder)
    for stem in (INTAKE, REQUESTS, ISOLATE):
        found = await checks.request_checks(folder.under_test(stem), settings())
        failed = [(c.name, c.lines) for c in found if not c.passed]
        assert failed == [], stem
    requests_checks = {
        c.name for c in await checks.request_checks(folder.under_test(REQUESTS), settings())
    }
    assert {"replay", "test_run", "read_purity", "error_mapping"} <= requests_checks


async def test_a_declared_read_that_writes_fails_read_purity(folder: Folder) -> None:
    notebook = detection(folder).under_test(REQUESTS)
    found = await checks.request_checks(notebook, settings(WritingQueries))
    purity = named(found, ConnectorScenarioCheck.READ_PURITY.value)
    assert not purity.passed
    assert "purity-query-device state_changed [query] (risk)" in purity.lines
    assert all(c.passed for c in found if c.name != purity.name)


async def test_an_act_notebook_that_changes_a_non_target_fails_target_confinement(
    folder: Folder,
) -> None:
    notebook = detection(folder).under_test(ISOLATE)
    found = await checks.request_checks(notebook, settings(BeyondTargets))
    confinement = named(found, ConnectorScenarioCheck.TARGET_CONFINEMENT.value)
    assert not confinement.passed
    assert confinement.lines == [
        "confinement-action-endpoint-isolate outside_targets [action] (isolated)"
    ]
    assert {c.name for c in found if not c.passed} == {"target_confinement"}


async def test_the_test_pipeline_calls_the_notebook_once_per_query_kind(folder: Folder) -> None:
    notebook = detection(folder).under_test(REQUESTS)
    world = in_process_world()
    try:
        results = await requests.run_pipeline(notebook, SANDBOX, world)
    finally:
        await world.aclose()
    assert [r.test_id for r in results] == [
        "pipeline:connector:query:alerts",
        "pipeline:connector:query:device",
        "pipeline:connector:query:device_timeline",
        "pipeline:connector:query:indicators",
        "pipeline:connector:query:machine_actions",
    ]
    assert all(r.passed for r in results), results


async def test_an_answer_outside_the_result_model_fails_the_test_pipeline(
    folder: Folder,
) -> None:
    metas = folder.source("defender-endpoint")
    code = REQUESTS_CODE.replace(
        '[knots.thaw(item["data"]) for item in fetched]', '[{"unexpected": 1} for _ in fetched]'
    )
    folder.notebook(REQUESTS, metas[REQUESTS], code, REQUESTS_TEST)
    found = await checks.request_checks(folder.under_test(REQUESTS), settings())
    pipeline = named(found, requests.TEST_RUN)
    assert not pipeline.passed
    assert "pipeline:connector:query:device record_invalid" in pipeline.lines


async def test_an_answer_citing_no_sealed_item_fails_the_test_pipeline(folder: Folder) -> None:
    metas = folder.source("defender-endpoint")
    code = REQUESTS_CODE.replace("[item.id for item in fetched]", '["not-sealed"]')
    folder.notebook(REQUESTS, metas[REQUESTS], code, REQUESTS_TEST)
    world = in_process_world()
    try:
        results = await requests.run_pipeline(folder.under_test(REQUESTS), SANDBOX, world)
    finally:
        await world.aclose()
    assert {r.reason for r in results} == {"answer_ref_unknown"}


async def test_an_intake_tick_runs_on_the_tenants_pages(folder: Folder) -> None:
    notebook = detection(folder).under_test(INTAKE)
    world = in_process_world()
    try:
        results = await requests.run_pipeline(notebook, SANDBOX, world)
    finally:
        await world.aclose()
    assert [(r.test_id, r.reason) for r in results] == [
        ("pipeline:source:events", None),
        ("pipeline:source:inventory", None),
    ]


def test_a_cursor_beyond_the_sealed_items_is_refused() -> None:
    raw = (
        b'{"items": ["a"], "times": ["2026-10-28T07:41:00+00:00"],'
        b' "advanced": "2026-10-29T07:41:00+00:00", "requests": ["alerts_v2"]}'
    )
    assert requests.judge_tick(raw, None) == "cursor_ahead"
    within = raw.replace(b"2026-10-29", b"2026-10-28")
    assert requests.judge_tick(within, None) is None
    assert requests.judge_tick(b'{"error": "request_undeclared"}', None) == "request_undeclared"
    assert requests.judge_tick(b'{"error": "Not A Code"}', None) == "notebook_failed"
    assert requests.judge_tick(b"[]", None) == "notebook_failed"
