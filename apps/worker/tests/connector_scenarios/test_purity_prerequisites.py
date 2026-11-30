"""BD-004: a query whose example names an object a fresh world does not have (Tenable's
``scan`` reads the scan ``vuln.start_scan`` starts) is proven pure against that object:
``read_purity`` performs the prerequisite for real in its own TEST tenant, then takes the
digest, then reads. A read that answers 404 still proves nothing (CN-040), and neither
does a read whose prerequisite failed."""

from vibesoar_connector_sdk import ConnectorError
from vibesoar_connector_sdk.content import read_directory
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock.tenable import TenableMock
from vibesoar_contracts.connector_content import (
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorScenarioFailureReason,
)
from vibesoar_worker.connectors import replay
from vibesoar_worker.connectors.replay import ExampleMissingError
from vibesoar_worker.connectors.scenarios import (
    Checker,
    ScenarioResult,
    in_process_world,
    planned_jobs,
    run_check,
)

from .conftest import (
    CONNECTORS,
    FAST,
    CompletingScans,
    FoundScans,
    LostScans,
    RefusingScans,
    baseline_files,
    compile_files,
    with_tenable,
)

Check = ConnectorScenarioCheck
Reason = ConnectorScenarioFailureReason
TENABLE = "tenable"
START_SCAN = b"    vuln.start_scan: { request: action }\n"


async def _purity(
    kind: type[TenableMock] | None = None, files: dict[str, bytes] | None = None
) -> ScenarioResult:
    files = files if files is not None else baseline_files(TENABLE)
    compilation = compile_files(TENABLE, files)
    [planned] = [
        j
        for j in planned_jobs(
            compilation.compiled, compilation.canonical_json, compilation.sha256, files
        )
        if j.check is Check.READ_PURITY
    ]
    world = in_process_world(None if kind is None else with_tenable(kind))
    try:
        return await run_check(planned, world, FAST)
    finally:
        await world.aclose()


def _found(result: ScenarioResult) -> list[tuple[str, Reason, str | None, list[str]]]:
    return [(f.expectation_id, f.reason, f.request_name, f.fields) for f in result.failures]


async def test_tenable_proves_its_scan_read_against_a_scan_that_exists() -> None:
    FoundScans.found.clear()
    result = await _purity(FoundScans)
    assert result.status is ConnectorRunStatus.PASSED, result
    assert FoundScans.found == [1001]


async def test_a_scan_read_that_writes_fails_read_purity() -> None:
    """The digest is taken after the prerequisite: only the read's own change counts."""
    result = await _purity(CompletingScans)
    assert result.status is ConnectorRunStatus.FAILED
    assert [(e, r, n) for e, r, n, _ in _found(result)] == [
        ("purity-query-scan", Reason.STATE_CHANGED, "query")
    ]


async def test_a_scan_read_that_answers_404_still_proves_nothing() -> None:
    result = await _purity(LostScans)
    assert result.status is ConnectorRunStatus.FAILED
    assert _found(result) == [("purity-query-scan", Reason.UNEXPECTED, "query", ["status"])]


async def test_a_failed_prerequisite_leaves_the_scan_read_unproven() -> None:
    result = await _purity(RefusingScans)
    assert result.status is ConnectorRunStatus.FAILED
    assert _found(result) == [("purity-query-scan", Reason.UNEXPECTED, "query", ["prerequisite"])]


async def test_a_definition_without_the_prerequisite_leaves_the_scan_read_unproven() -> None:
    """The definition loses the action and its (then unused) request."""
    files = baseline_files(TENABLE)
    yaml = files["connector.yaml"]
    assert START_SCAN in yaml
    action, query = yaml.index(b"\n  action:\n"), yaml.index(b"\n  query:\n")
    files["connector.yaml"] = (
        (yaml[:action] + yaml[query:])
        .replace(START_SCAN, b"")
        .replace(b"  actions: # each implements an action kind (CG10); dry run native\n", b"")
    )
    result = await _purity(files=files)
    assert result.status is ConnectorRunStatus.FAILED
    assert _found(result) == [("purity-query-scan", Reason.MISSING, "query", ["prerequisite"])]


def test_every_prepared_query_names_an_action_of_its_definition_with_an_example() -> None:
    assert replay.EXTRA_QUERIES
    for (connector_id, kind), prepared in replay.EXTRA_QUERIES.items():
        assert replay.example_action(prepared.prerequisite) is not None, prepared
        plan = compile_files(connector_id, baseline_files(connector_id)).compiled.connector
        assert plan is not None
        assert kind in plan.queries
        assert prepared.prerequisite in plan.actions
        assert replay.query_prerequisite(connector_id, kind) == prepared.prerequisite


def _shipped() -> list[CompiledDefinition]:
    """Every shipped definition the mock world models."""
    folders = sorted(p for p in CONNECTORS.iterdir() if p.is_dir())
    found = [read_directory(folder).compile().compiled for folder in folders]
    return [c for c in found if replay.modelled(c.id)]


async def test_every_shipped_query_example_reads_an_object_a_fresh_world_has() -> None:
    """No other example hides a dependency: each query of each shipped definition, in a
    fresh TEST tenant with only its declared prerequisite performed, is answered."""
    unanswered: list[str] = []
    for compiled in _shipped():
        operations = replay.operations(compiled)
        world = in_process_world()
        tenant = await world.create_tenant()
        try:
            checker = Checker(world, compiled, tenant, FAST)
            checker.build()
            for query in (o for o in operations if o.kind == "query"):
                needed = replay.query_prerequisite(compiled.id, query.name or "")
                for action in (o for o in operations if needed and o.name == needed):
                    await checker.call(action, key=f"prerequisite-{query.slug}")
                try:
                    await checker.call(query)
                except (ConnectorError, ExampleMissingError) as error:
                    unanswered.append(f"{compiled.id}:{query.name} {type(error).__name__}")
        finally:
            await world.delete_tenant(tenant)
            await world.aclose()
    assert unanswered == []
