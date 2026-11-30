"""CN-022: replay tests render every request with the kinds' example params, answer it from
``fixtures/`` (else the in-process mock world) and apply every mapping."""

import json

import pytest

from vibesoar_contracts.connector_content import OPTIONAL_CONNECTORS
from vibesoar_worker.connectors import replay

from .conftest import CONNECTORS, baseline_files, compile_files

SHIPPED = sorted(p.name for p in CONNECTORS.iterdir() if (p / "connector.yaml").is_file())
BASELINE = [c for c in SHIPPED if c not in OPTIONAL_CONNECTORS]


def _event(event_id: str) -> dict[str, object]:
    return {
        "@knots.event": {
            "id": event_id,
            "kind": "alert",
            "occurredAt": "2026-10-28T08:30:00Z",
            "entityIds": ["device:laptop-zh-0412"],
        },
        "title": "Synthetic alert",
    }


EVENT = _event("acme-0001")
ENTITY = {
    "@knots.entity": {
        "entityId": "device:laptop-zh-0412",
        "kind": "device",
        "displayName": "LAPTOP-ZH-0412",
    }
}


def _json(value: object) -> bytes:
    return json.dumps(value).encode()


def test_seventeen_baseline_definitions() -> None:
    assert len(BASELINE) == 17
    assert set(SHIPPED) - set(BASELINE) == OPTIONAL_CONNECTORS


@pytest.mark.parametrize("connector_id", SHIPPED)
async def test_every_baseline_definition_passes_its_replay_tests(connector_id: str) -> None:
    files = baseline_files(connector_id)
    report = await replay.replay_definition(compile_files(connector_id, files).compiled, files)
    assert report.tests
    assert report.failed == [], [(t.test_id, t.reason) for t in report.failed]
    assert all(t.test_id.startswith("replay:") for t in report.tests)


async def test_test_ids_name_the_role_and_the_operation() -> None:
    files = baseline_files("defender-endpoint")
    report = await replay.replay_definition(
        compile_files("defender-endpoint", files).compiled, files
    )
    ids = {t.test_id for t in report.tests}
    assert {
        "replay:connector:health",
        "replay:connector:events",
        "replay:connector:inventory",
        "replay:connector:query:device",
        "replay:connector:action:endpoint.isolate:dry",
        "replay:connector:action:endpoint.isolate",
    } <= ids


async def test_a_fixture_whose_records_do_not_map_fails_with_the_guardrail() -> None:
    files = {
        **baseline_files("defender-endpoint"),
        "fixtures/machines.json": _json({"value": [{"id": "no annotation"}]}),
    }
    report = await replay.replay_definition(
        compile_files("defender-endpoint", files).compiled, files
    )
    assert [(t.test_id, t.reason) for t in report.failed] == [
        ("replay:connector:inventory", "record_invalid")
    ]
    failure = report.failed[0].failure()
    assert (failure.test_id, failure.guardrail) == ("replay:connector:inventory", "CG8")


async def test_a_fixture_of_the_wrong_shape_fails_the_envelope() -> None:
    files = {**baseline_files("defender-xdr"), "fixtures/alerts_v2.json": _json([EVENT])}
    report = await replay.replay_definition(compile_files("defender-xdr", files).compiled, files)
    assert [(t.test_id, t.reason) for t in report.failed] == [
        ("replay:source:events", "envelope_invalid")
    ]


def _unmodelled(fixtures: dict[str, bytes]) -> dict[str, bytes]:
    definition = baseline_files("defender-xdr")["connector.yaml"].replace(
        b"id: defender-xdr", b"id: acme-xdr"
    )
    return {"connector.yaml": definition, **fixtures}


async def test_a_product_the_mock_world_does_not_model_needs_fixtures() -> None:
    files = _unmodelled({})
    report = await replay.replay_definition(compile_files("acme-xdr", files).compiled, files)
    assert {t.reason for t in report.failed} == {replay.FIXTURE_MISSING}
    assert len(report.failed) == 3


async def test_its_fixtures_answer_every_request() -> None:
    files = _unmodelled(
        {
            "fixtures/health.json": _json({"state": "ok", "message": "fine"}),
            "fixtures/alerts_v2.json": _json({"value": [EVENT]}),
            "fixtures/inventory.json": _json({"value": [ENTITY]}),
        }
    )
    report = await replay.replay_definition(compile_files("acme-xdr", files).compiled, files)
    assert report.failed == []
    assert len(report.tests) == 3


async def test_a_second_page_comes_from_its_own_fixture() -> None:
    first = {
        "value": [EVENT],
        "@odata.nextLink": "/graph/defender-xdr/v1.0/security/alerts_v2?skip=1",
    }
    second_event = _event("acme-0002")
    files = _unmodelled(
        {
            "fixtures/health.json": _json({"state": "ok", "message": "fine"}),
            "fixtures/alerts_v2.json": _json(first),
            "fixtures/alerts_v2-2.json": _json({"value": [second_event]}),
            "fixtures/inventory.json": _json({"value": []}),
        }
    )
    report = await replay.replay_definition(compile_files("acme-xdr", files).compiled, files)
    assert report.failed == []


async def test_script_actions_are_not_run_without_cn023() -> None:
    files = baseline_files("defender-endpoint")
    compiled = compile_files("defender-endpoint", files).compiled
    report = replay.ReplayReport()
    await replay.run_script_tests(compiled, files, report)
    assert report.scripts_not_run == []


class _Report:
    """The shape of CN-023's ``ScriptTestReport``."""

    def __init__(
        self,
        action_id: str,
        *,
        passed: bool,
        tests_run: int,
        failed: list[str],
        coverage: float | None,
        reason: str = "passed",
    ) -> None:
        self.action_id = action_id
        self.passed = passed
        self.tests_run = tests_run
        self.failed_test_ids = failed
        self.coverage_percent = coverage
        self.reason = reason


def test_script_reports_map_onto_the_run() -> None:
    report = replay.ReplayReport(tests=[replay.TestResult("replay:connector:health")])
    replay.apply_script_reports(
        ["endpoint.isolate", "endpoint.release_isolation", "nac.quarantine"],
        [
            _Report("endpoint.isolate", passed=True, tests_run=3, failed=[], coverage=100.0),
            _Report(
                "endpoint.release_isolation",
                passed=False,
                tests_run=2,
                failed=["script:endpoint.release_isolation:test_one"],
                coverage=90.0,
                reason="tests_failed",
            ),
            _Report("unknown.action", passed=True, tests_run=9, failed=[], coverage=100.0),
        ],
        report,
    )
    assert report.total == 1 + 3 + 2
    assert [(t.test_id, t.reason) for t in report.failed] == [
        ("script:endpoint.release_isolation:test_one", "script_test_failed")
    ]
    assert report.script_coverage_percent == 90.0
    assert report.scripts_not_run == ["nac.quarantine"]


def test_a_script_below_full_coverage_fails_by_its_reason() -> None:
    report = replay.ReplayReport()
    replay.apply_script_reports(
        ["endpoint.isolate"],
        [
            _Report(
                "endpoint.isolate",
                passed=False,
                tests_run=2,
                failed=[],
                coverage=80.0,
                reason="coverage_insufficient",
            )
        ],
        report,
    )
    assert [(t.test_id, t.reason) for t in report.failed] == [
        ("script:endpoint.isolate", "coverage_insufficient")
    ]
    assert (report.total, report.script_coverage_percent) == (3, 80.0)
