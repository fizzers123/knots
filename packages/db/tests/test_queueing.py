"""AN-089: the one deferral statement both apps run, without a database (the API's
``tests/kernel/test_quiet_deferrals.py`` and the worker's ``tests/queueing/`` run it on one)."""

import inspect
import json
import re

from vibesoar_db import queueing

BIND = re.compile(r"(?<![:\w]):(\w+)")


def test_the_priority_is_named_by_every_caller() -> None:
    for function in (queueing.defer_unless_queued, queueing.parameters):
        priority = inspect.signature(function).parameters["priority"]
        assert priority.kind is inspect.Parameter.KEYWORD_ONLY
        assert priority.default is inspect.Parameter.empty
    assert queueing.BACKGROUND_PRIORITY == 0


def test_the_statement_asks_the_index_before_it_inserts() -> None:
    statement = queueing.DEFER_UNLESS_QUEUED
    check = queueing.WAITING_CHECK.format(":queueing_lock")
    assert statement.index(check) < statement.index("procrastinate_defer_jobs_v1(")
    assert "CASE WHEN queued THEN NULL ELSE" in statement
    assert "CAST(:priority AS integer)" in statement
    assert queueing.DEFER_UNLESS_QUEUED_STATEMENT.text == statement


def test_the_psycopg_form_is_the_same_text() -> None:
    assert queueing.psycopg_form() == BIND.sub(r"%(\1)s", queueing.DEFER_UNLESS_QUEUED)
    assert queueing.WAITING_CHECK.format("%(queueing_lock)s") in queueing.psycopg_form()


def test_the_parameters_bind_every_name_of_the_statement() -> None:
    bound = queueing.parameters(
        queue="q",
        task_name="t",
        priority=7,
        queueing_lock="l",
        args={"run_id": "r"},
    )
    assert set(bound) == set(BIND.findall(queueing.DEFER_UNLESS_QUEUED))
    assert bound["priority"] == 7
    assert bound["lock"] is None
    assert bound["scheduled_at"] is None
    assert isinstance(bound["args"], str)
    assert json.loads(bound["args"]) == {"run_id": "r"}
