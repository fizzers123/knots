"""CN-022: the connector scenario format and its expectation check."""

import pytest
from knots.connector_scenario import (
    ConnectorScenarioError,
    ObservedStep,
    check_step,
    parse_connector_scenario,
    scenario_files,
    sha256,
)

from vibesoar_contracts.connector_content import ConnectorScenarioFailureReason as Reason

VALID = b"""
name: Isolate one laptop
baseline: demo
steps:
  - id: alert-arrives
    inject:
      kind: alert
      at: 2026-10-28T09:00:00Z
      eventId: xdr-scn-0001
      entityIds: [device:laptop-zh-0412]
      payload: {title: Synthetic alert}
  - id: alerts
    fetch: events
    since: "2026-10-27T00:00:00Z"
    expect: {count: 1, ids: [xdr-scn-0001], kinds: [alert], worldChanged: false}
  - id: isolate
    action: endpoint.isolate
    params: {deviceIds: [device:laptop-zh-0388], isolationType: Full, comment: Test}
    idempotencyKey: scn-isolate-1
    expect: {status: ok, worldChanged: true, changed: [device:laptop-zh-0388]}
"""


def test_a_valid_scenario_is_read_with_its_hash() -> None:
    loaded = parse_connector_scenario(VALID, "isolate-one")
    assert loaded.sha256 == sha256(VALID)
    steps = loaded.scenario.steps
    assert [s.operation for s in steps] == ["inject", "fetch:events", "action:endpoint.isolate"]
    assert steps[0].inject is not None
    assert steps[0].inject.at is not None
    assert steps[2].expect.changed == ["device:laptop-zh-0388"]


@pytest.mark.parametrize(
    "raw",
    [
        b"name: x\nsteps:\n  - id: a\n    fetch: events\n    query: device\n",
        b"name: x\nsteps:\n  - id: a\n    fetch: events\n    surprise: 1\n",
        b"name: x\nsteps:\n  - &a {id: a, fetch: events}\n  - *a\n",
        b"name: x\nsteps:\n  - !!python/object {id: a}\n",
        b"name: x\nsteps:\n  - {id: a, fetch: events}\n  - {id: a, fetch: inventory}\n",
        b"name: x\nsteps:\n  - {id: a, query: device, dryRun: true}\n",
        b"name: x\nsteps:\n  - {id: A, fetch: events}\n",
        b"name: x\nsteps: []\n",
        b"- not a mapping\n",
        b"\xff\xfe",
        b"name: " + b"x" * (70 * 1024),
    ],
)
def test_a_broken_scenario_is_refused_without_its_values(raw: bytes) -> None:
    with pytest.raises(ConnectorScenarioError) as raised:
        parse_connector_scenario(raw, "broken")
    assert "scenarios/broken.yaml" in str(raised.value)


def test_a_scenario_name_must_be_a_file_name() -> None:
    with pytest.raises(ConnectorScenarioError):
        parse_connector_scenario(VALID, "../escape")


def test_scenario_files_are_the_yaml_files_of_scenarios() -> None:
    files = {
        "connector.yaml": b"x",
        "scenarios/one.yaml": b"a",
        "scenarios/two.yaml": b"b",
        "fixtures/one.json": b"{}",
    }
    assert scenario_files(files) == {"one": b"a", "two": b"b"}


def test_expectations_that_hold_give_no_failure() -> None:
    steps = parse_connector_scenario(VALID, "isolate-one").scenario.steps
    fetched = ObservedStep(
        status="ok",
        request_name="alerts",
        count=1,
        ids=frozenset({"xdr-scn-0001"}),
        kinds=frozenset({"alert"}),
    )
    assert check_step(steps[1], fetched) == []
    acted = ObservedStep(
        status="ok",
        request_name="action",
        world_changed=True,
        changed=(frozenset({"device:laptop-zh-0388", "domain:laptop-zh-0388.corp.example"}),),
    )
    assert check_step(steps[2], acted) == []


def test_failures_name_the_expectation_a_reason_and_field_names_only() -> None:
    steps = parse_connector_scenario(VALID, "isolate-one").scenario.steps
    fetched = ObservedStep(status="ok", request_name="alerts", count=2, world_changed=True)
    failures = check_step(steps[1], fetched)
    found = {(f.expectation_id, f.reason, tuple(f.fields)) for f in failures}
    assert found == {
        ("alerts", Reason.MISMATCH, ("count",)),
        ("alerts", Reason.MISSING, ("ids",)),
        ("alerts", Reason.MISSING, ("kinds",)),
        ("alerts", Reason.UNEXPECTED, ("worldChanged",)),
    }
    assert all(f.request_name == "alerts" for f in failures)
    acted = ObservedStep(
        status="ok",
        request_name="action",
        world_changed=True,
        changed=(frozenset({"device:laptop-zh-0412"}),),
    )
    reasons = {(f.reason, tuple(f.fields)) for f in check_step(steps[2], acted)}
    assert reasons == {(Reason.MISSING, ("changed",)), (Reason.UNEXPECTED, ("changed",))}
    unchanged = ObservedStep(status="ok", request_name="action")
    assert (Reason.MISSING, ("worldChanged",)) in {
        (f.reason, tuple(f.fields)) for f in check_step(steps[2], unchanged)
    }


def test_an_error_fails_a_step_by_its_status() -> None:
    steps = parse_connector_scenario(VALID, "isolate-one").scenario.steps
    timed_out = check_step(steps[1], ObservedStep(status="timeout"))
    assert [(f.reason, f.fields) for f in timed_out] == [(Reason.TIMEOUT, ["status"])]
    refused = check_step(steps[1], ObservedStep(status="refused"))
    assert [(f.reason, f.fields) for f in refused] == [(Reason.UNEXPECTED, ["status"])]
    wrong = check_step(steps[2], ObservedStep(status="refused", world_changed=True))
    assert (Reason.MISMATCH, ["status"]) in [(f.reason, f.fields) for f in wrong]
    expected_error = parse_connector_scenario(
        b"name: x\nsteps:\n  - {id: a, fetch: events, expect: {status: unavailable}}\n", "x"
    ).scenario.steps[0]
    assert check_step(expected_error, ObservedStep(status="unavailable")) == []
