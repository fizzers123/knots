"""Every version's test runs in the sandbox with line coverage of every code cell; only a
passing test at 100 % makes a version ``tested`` (the precondition of TEST and PROD)."""

from sqlalchemy import select

from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_db import models as db
from vibesoar_worker.flows.runner import FlowRunner

from .conftest import Repo, Sessions, notebook, register

FLOW = notebook(
    "import knots\n"
    "for item in knots.batch():\n"
    "    if item['kind'] == 'alert':\n"
    "        knots.skip(item['id'], 'not_needed')\n"
    "    else:\n"
    "        knots.skip(item['id'])  # pragma: no cover\n",
    parameters="threshold = 3\n",
)
FULL_TEST = b"""
from pathlib import Path

from knots.testing import Flow

FLOW = Flow.load(Path(__file__).with_name("flow.ipynb"))


def test_alerts() -> None:
    assert FLOW.run([{"id": "a", "kind": "alert"}]).rejected == {"a": "not_needed"}


def test_other_kinds() -> None:
    assert FLOW.run([{"id": "b", "kind": "event"}], parameters={"threshold": 4}).ignored == ["b"]
"""
PARTIAL_TEST = FULL_TEST.split(b"\n\ndef test_other_kinds")[0] + b"\n"
FAILING_TEST = FULL_TEST.replace(b'== ["b"]', b'== ["c"]')


async def version_after_test(
    owner: Sessions, runner: FlowRunner, repo: Repo, test: bytes
) -> db.FlowVersion:
    repo.write("demo-flow", "flow.ipynb", FLOW)
    repo.write("demo-flow", "test_flow.py", test)
    commit = repo.commit("A demo flow")
    await register(owner, repo, "demo-flow", commit, status=FlowVersionStatus.DRAFT, enabled=False)
    await runner.test_and_store("demo-flow", 1)
    async with owner() as session:
        row: db.FlowVersion | None = await session.scalar(select(db.FlowVersion))
    assert row is not None
    return row


async def test_a_passing_test_at_full_coverage_makes_the_version_tested(
    owner: Sessions, runner: FlowRunner, repo: Repo
) -> None:
    row = await version_after_test(owner, runner, repo, FULL_TEST)
    assert (row.status, row.test_passed, row.tests_run, row.tests_failed) == (
        FlowVersionStatus.TESTED,
        True,
        2,
        0,
    )
    assert float(row.coverage_percent or 0) == 100.0
    assert row.uncovered_lines == []
    async with owner() as session:
        events = list(await session.scalars(select(db.OutboxEvent)))
    assert [(e.event_type, e.aggregate_id) for e in events] == [
        ("flow.version_tested", "demo-flow:1")
    ]


async def test_coverage_exclusions_are_not_honoured(
    owner: Sessions, runner: FlowRunner, repo: Repo
) -> None:
    row = await version_after_test(owner, runner, repo, PARTIAL_TEST)
    assert row.test_passed is True
    assert float(row.coverage_percent or 0) < 100.0
    assert row.uncovered_lines == ["cell 2: line 6"]
    assert row.status is FlowVersionStatus.DRAFT


async def test_a_failing_test_keeps_the_version_a_draft(
    owner: Sessions, runner: FlowRunner, repo: Repo
) -> None:
    row = await version_after_test(owner, runner, repo, FAILING_TEST)
    assert (row.test_passed, row.tests_run, row.tests_failed) == (False, 2, 1)
    assert row.status is FlowVersionStatus.DRAFT
    assert "FAILED test_other_kinds" in row.test_summary


async def test_a_test_that_ends_without_a_report_fails(
    owner: Sessions, runner: FlowRunner, repo: Repo
) -> None:
    row = await version_after_test(owner, runner, repo, b"import os\nos._exit(0)\n")
    assert (row.test_passed, row.tests_run, row.status) == (False, 0, FlowVersionStatus.DRAFT)
    assert row.test_summary == "TestProcessEnded"


async def test_a_notebook_outside_the_allowed_imports_fails_its_test(
    owner: Sessions, runner: FlowRunner, repo: Repo
) -> None:
    repo.write("demo-flow", "flow.ipynb", notebook("import socket\n"))
    repo.write("demo-flow", "test_flow.py", FULL_TEST)
    commit = repo.commit("A flow that imports socket")
    await register(owner, repo, "demo-flow", commit, status=FlowVersionStatus.DRAFT, enabled=False)
    report = await runner.test_and_store("demo-flow", 1)
    assert report is not None
    assert not report.passed
    assert "import outside the allowed modules" in report.summary
