"""CN-022 acceptance: the generated checks catch a read that writes, a dry run that acts, an
action beyond its targets, a key that acts twice and an error of the wrong family; every
baseline check passes; failures carry ids, reasons and field names only."""

import base64

import pytest

from vibesoar_connectors_mock.defender_endpoint import DefenderEndpointMock
from vibesoar_connectors_mock.remote.admin import FaultMode, FaultSet
from vibesoar_contracts.connector_content import (
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorScenarioFailureReason,
)
from vibesoar_worker.connectors import replay
from vibesoar_worker.connectors.scenarios import (
    ScenarioResult,
    in_process_world,
    planned_jobs,
    run_check,
)

from .conftest import (
    FAST,
    ActingDryRuns,
    BeyondTargets,
    ForgetfulKeys,
    HangingDryRuns,
    RefusingQueries,
    WritingQueries,
    baseline_files,
    compile_files,
    job,
    with_endpoint,
)

Check = ConnectorScenarioCheck
Reason = ConnectorScenarioFailureReason
ENDPOINT = "defender-endpoint"


async def _run(
    check: Check,
    kind: type[DefenderEndpointMock] | None = None,
    *,
    request_names: list[str] | None = None,
    action_ids: list[str] | None = None,
) -> ScenarioResult:
    compilation = compile_files(ENDPOINT, baseline_files(ENDPOINT))
    world = in_process_world(None if kind is None else with_endpoint(kind))
    try:
        return await run_check(
            job(compilation, check, request_names=request_names, action_ids=action_ids),
            world,
            FAST,
        )
    finally:
        await world.aclose()


@pytest.mark.parametrize("connector_id", ["defender-endpoint", "defender-xdr", "fortigate"])
async def test_every_generated_check_of_a_baseline_definition_passes(connector_id: str) -> None:
    files = baseline_files(connector_id)
    compilation = compile_files(connector_id, files)
    jobs = planned_jobs(compilation.compiled, compilation.canonical_json, compilation.sha256, files)
    assert {j.check for j in jobs} >= {Check.ERROR_MAPPING}
    for planned in jobs:
        world = in_process_world()
        try:
            result = await run_check(planned, world, FAST)
        finally:
            await world.aclose()
        assert result.status is ConnectorRunStatus.PASSED, (planned.check, result)


async def test_a_query_request_that_writes_fails_read_purity() -> None:
    result = await _run(Check.READ_PURITY, WritingQueries, request_names=["query"])
    assert result.status is ConnectorRunStatus.FAILED
    found = {(f.expectation_id, f.reason, f.request_name) for f in result.failures}
    assert ("purity-query-device", Reason.STATE_CHANGED, "query") in found
    assert all(f.fields == ["risk"] for f in result.failures)


async def test_a_read_that_fails_in_test_is_not_proven() -> None:
    """CN-040 security review: a refused request leaves the digest unchanged but proves
    nothing; PROD would load it as a proven read."""
    result = await _run(Check.READ_PURITY, RefusingQueries, request_names=["query"])
    assert result.status is ConnectorRunStatus.FAILED
    found = {(f.expectation_id, f.reason, f.request_name) for f in result.failures}
    assert ("purity-query-device", Reason.UNEXPECTED, "query") in found
    assert "query" not in {f.request_name for f in result.failures if f.reason is Reason.MISSING}


async def test_a_native_dry_run_that_acts_fails_read_purity() -> None:
    result = await _run(
        Check.READ_PURITY, ActingDryRuns, request_names=["action"], action_ids=["endpoint.isolate"]
    )
    assert result.status is ConnectorRunStatus.FAILED, result
    assert [(f.expectation_id, f.reason) for f in result.failures] == [
        ("purity-action-endpoint-isolate", Reason.STATE_CHANGED)
    ]
    assert result.failures[0].request_name == "action"


async def test_a_dry_run_that_times_out_proves_no_purity() -> None:
    """BD-003: the call times out before the product acts; an unchanged digest then proves
    nothing (a real product may still act), so the run fails with ``timeout``."""
    compilation = compile_files(ENDPOINT, baseline_files(ENDPOINT))
    world = in_process_world(with_endpoint(HangingDryRuns))
    short = FAST.model_copy(update={"call_timeout_seconds": 0.2})
    try:
        result = await run_check(
            job(compilation, Check.READ_PURITY, action_ids=["endpoint.isolate"]), world, short
        )
    finally:
        await world.aclose()
    assert result.status is ConnectorRunStatus.FAILED, result
    assert [(f.expectation_id, f.reason, f.request_name) for f in result.failures] == [
        ("purity-action-endpoint-isolate", Reason.TIMEOUT, "action")
    ]


async def test_the_same_reads_and_dry_runs_pass_on_the_honest_product() -> None:
    result = await _run(
        Check.READ_PURITY, request_names=["action", "query"], action_ids=["endpoint.isolate"]
    )
    assert result.status is ConnectorRunStatus.PASSED, result


async def test_an_action_that_also_changes_a_non_target_fails_target_confinement() -> None:
    result = await _run(Check.TARGET_CONFINEMENT, BeyondTargets, action_ids=["endpoint.isolate"])
    assert result.status is ConnectorRunStatus.FAILED
    assert [(f.expectation_id, f.reason, f.fields) for f in result.failures] == [
        ("confinement-action-endpoint-isolate", Reason.OUTSIDE_TARGETS, ["isolated"])
    ]


async def test_a_key_that_acts_twice_fails_idempotency() -> None:
    result = await _run(Check.IDEMPOTENCY, ForgetfulKeys, action_ids=["endpoint.live_response"])
    assert result.status is ConnectorRunStatus.FAILED
    assert [(f.expectation_id, f.reason) for f in result.failures] == [
        ("idempotency-action-endpoint-live-response", Reason.ACTED_TWICE)
    ]


async def test_an_answer_that_maps_to_no_error_fails_error_mapping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compilation = compile_files("defender-xdr", baseline_files("defender-xdr"))
    world = in_process_world()

    async def no_fault(tenant_id: str, product: str, mode: FaultMode, **_: object) -> FaultSet:
        return FaultSet(tenant_id=tenant_id, product=product, mode=mode, times=0)

    monkeypatch.setattr(world.admin, "inject_fault", no_fault)
    try:
        result = await run_check(job(compilation, Check.ERROR_MAPPING), world, FAST)
    finally:
        await world.aclose()
    assert result.status is ConnectorRunStatus.FAILED
    reasons = {f.reason for f in result.failures}
    assert reasons == {Reason.WRONG_ERROR_FAMILY}
    ids = {f.expectation_id for f in result.failures}
    assert "errors-events-timeout" in ids
    assert "errors-health-malformed" in ids


async def test_a_stale_or_tampered_compiled_value_is_an_error() -> None:
    compilation = compile_files(ENDPOINT, baseline_files(ENDPOINT))
    tampered = job(compilation, Check.ERROR_MAPPING).model_copy(
        update={"compiled_sha256": "0" * 64}
    )
    world = in_process_world()
    try:
        result = await run_check(tampered, world, FAST)
    finally:
        await world.aclose()
    assert (result.status, result.error_summary) == (ConnectorRunStatus.ERROR, "CompiledRefused")


SCENARIO = b"""
name: Isolate the second laptop
steps:
  - id: alert-arrives
    inject:
      kind: alert
      at: "2026-10-28T09:00:00Z"
      eventId: mde-scn-0001
      entityIds: [device:laptop-zh-0388]
      payload: {title: Synthetic alert}
    expect: {worldChanged: true}
  - id: alerts
    fetch: events
    since: "2026-10-28T08:00:00Z"
    expect: {ids: [mde-scn-0001], kinds: [alert], worldChanged: false}
  - id: device
    query: device
    params: {deviceId: device:laptop-zh-0388}
    expect: {count: 1, worldChanged: false}
  - id: preview
    action: endpoint.isolate
    params: {deviceIds: [device:laptop-zh-0388], isolationType: Full, comment: Scenario}
    dryRun: true
    expect: {status: ok, worldChanged: false}
  - id: isolate
    action: endpoint.isolate
    params: {deviceIds: [device:laptop-zh-0388], isolationType: Full, comment: Scenario}
    idempotencyKey: scn-isolate-1
    expect: {status: ok, count: 1, ids: [device:laptop-zh-0388], changed: [device:laptop-zh-0388]}
  - id: unknown-device
    query: device
    params: {deviceId: device:no-such-device}
    expect: {status: refused}
"""


async def _scenario(raw: bytes) -> ScenarioResult:
    compilation = compile_files(ENDPOINT, baseline_files(ENDPOINT))
    world = in_process_world()
    try:
        return await run_check(
            job(compilation, Check.AUTHOR_SCENARIO, scenario_id="isolate-second", scenario=raw),
            world,
            FAST,
        )
    finally:
        await world.aclose()


async def test_an_author_scenario_passes_step_by_step() -> None:
    result = await _scenario(SCENARIO)
    assert result.status is ConnectorRunStatus.PASSED, result


async def test_a_failing_scenario_names_the_step_a_reason_and_field_names_only() -> None:
    wrong = (
        SCENARIO.replace(b"expect: {count: 1, worldChanged: false}", b"expect: {count: 3}")
        .replace(b"changed: [device:laptop-zh-0388]", b"changed: [device:laptop-zh-0412]")
        .replace(b"expect: {status: refused}", b"expect: {status: ok}")
    )
    result = await _scenario(wrong)
    assert result.status is ConnectorRunStatus.FAILED
    found = {(f.expectation_id, f.reason, tuple(f.fields)) for f in result.failures}
    assert found == {
        ("device", Reason.MISMATCH, ("count",)),
        ("isolate", Reason.MISSING, ("changed",)),
        ("isolate", Reason.UNEXPECTED, ("changed",)),
        ("unknown-device", Reason.MISMATCH, ("status",)),
    }
    text = result.model_dump_json()
    for value in ("laptop-zh-0388", "Scenario", "no-such-device", "Synthetic"):
        assert value not in text


async def test_a_scenario_whose_hash_differs_is_an_error() -> None:
    compilation = compile_files(ENDPOINT, baseline_files(ENDPOINT))
    planned = job(
        compilation, Check.AUTHOR_SCENARIO, scenario_id="isolate-second", scenario=SCENARIO
    ).model_copy(update={"scenario": base64.b64encode(SCENARIO + b"# changed\n").decode()})
    world = in_process_world()
    try:
        result = await run_check(planned, world, FAST)
    finally:
        await world.aclose()
    assert result.error_summary == "HashMismatch: scenario"


def test_operations_put_queries_after_actions() -> None:
    compiled = compile_files("tenable", baseline_files("tenable")).compiled
    kinds = [o.kind for o in replay.operations(compiled)]
    assert kinds.index("query") > kinds.index("action")
