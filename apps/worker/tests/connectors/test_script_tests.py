"""Script tests in the sandbox with line coverage (CN-023, K12): ``run_script_tests`` is
what the replay job (CN-022) calls for a version's scripts."""

import pytest
from pydantic import TypeAdapter

from vibesoar_connector_sdk.content.folder import read_directory
from vibesoar_contracts.connector_content import TestId
from vibesoar_worker.connectors.scripts import (
    ScriptTestReason,
    run_script_tests,
    script_test_id,
)

from .script_support import ROOT, SCRIPT, TEST, definition, sandbox_available, template_files

pytestmark = pytest.mark.skipif(
    not sandbox_available(), reason="the script sandbox needs Linux x86-64 with Landlock ABI 6"
)

TEST_IDS = TypeAdapter(TestId)


async def test_the_template_passes_at_full_coverage() -> None:
    folder, compiled = definition()
    [report] = await run_script_tests(compiled, folder.files)
    assert report.passed, report
    assert report.reason is None
    assert report.coverage_percent == 100.0
    assert report.uncovered_lines == ()
    assert report.tests_run == 4
    assert report.failed_test_ids == ()
    assert "script:endpoint.isolate:test_a_dry_run_only_looks_up" in report.passed_test_ids
    for identifier in report.test_ids:
        TEST_IDS.validate_python(identifier)
    assert report.script == "connectors/defender-endpoint/actions/endpoint_isolate.py"


async def test_a_line_the_test_misses_fails_the_gate_even_with_a_pragma() -> None:
    script = (
        template_files()[SCRIPT]
        .decode()
        .replace(
            '    ctx.result(targets=done, message="would isolate" if ctx.dry_run else "isolated")',
            "    if len(done) > 50:  # pragma: no cover\n"
            '        raise Refused("not_unique")\n'
            '    ctx.result(targets=done, message="would isolate" if ctx.dry_run else "isolated")',
        )
    )
    folder, compiled = definition(script)
    [report] = await run_script_tests(compiled, folder.files)
    assert not report.passed
    assert report.reason is ScriptTestReason.COVERAGE
    assert report.coverage_percent is not None
    assert report.coverage_percent < 100.0
    assert report.uncovered_lines == (28,)
    assert report.failed_test_ids == ("script:endpoint.isolate:coverage",)


async def test_a_failing_test_is_named_without_its_values() -> None:
    test = (
        template_files()[TEST].decode()
        + """

def test_a_wrong_expectation() -> None:
    broker = ReplayBroker().answer("machines_by_name", fixture("machines_by_name"))
    assert broker.run(PARAMS, dry_run=True).targets == ["device:MARKER-PAYLOAD-value"]


def test_an_unexpected_stop() -> None:
    broker = ReplayBroker().answer("machines_by_name", fixture("machines_by_name"))
    broker.run(PARAMS, testing=True)
"""
    )
    folder, compiled = definition(test=test)
    [report] = await run_script_tests(compiled, folder.files)
    assert not report.passed
    assert report.reason is ScriptTestReason.TESTS_FAILED
    assert set(report.failed_test_ids) == {
        "script:endpoint.isolate:test_a_wrong_expectation",
        "script:endpoint.isolate:test_an_unexpected_stop",
    }
    assert report.tests_run == 6
    assert report.error_summary is not None
    assert "test_a_wrong_expectation: AssertionError" in report.error_summary
    assert "test_an_unexpected_stop: ReplayRefused (testing_dry_run_only)" in report.error_summary
    assert "MARKER" not in report.error_summary


async def test_a_test_must_exist_and_the_script_must_be_the_compiled_one() -> None:
    folder, compiled = definition()
    files = dict(folder.files)
    del files[TEST]
    [missing] = await run_script_tests(compiled, files)
    assert missing.reason is ScriptTestReason.TEST_MISSING
    assert missing.failed_test_ids == (script_test_id("endpoint.isolate", "run"),)
    changed = {**folder.files, SCRIPT: folder.files[SCRIPT] + b"\n# changed\n"}
    [mismatch] = await run_script_tests(compiled, changed)
    assert mismatch.reason is ScriptTestReason.HASH_MISMATCH
    assert not mismatch.passed


async def test_a_definition_without_a_script_has_no_script_tests() -> None:
    folder = read_directory(ROOT / "connectors" / "defender-endpoint")
    assert await run_script_tests(folder.compile().compiled, folder.files) == []
