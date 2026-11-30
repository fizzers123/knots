"""Test of the template script ``endpoint_isolate.py`` with replayed product responses.

Every script has a test like this one next to it, ``actions/test_<action>.py``. KNOTS runs
it in the sandbox and measures line coverage of the script: 100 % is required, and
``# pragma: no cover`` does not count. The replay broker answers each request from the
test's answers in order (here the synthetic ``fixtures/*.json``) and stops the test where
a live run would be stopped (a request outside ``uses``, a write in a dry run, the write
budget).
"""
# ruff: noqa: S101 - a pytest file: plain asserts

import pytest
from knots.connector import Refused
from knots.connector.testing import ReplayBroker, ReplayRefused, fixture

LAPTOP = "device:laptop-zh-0412"
PARAMS = {"deviceIds": [LAPTOP], "isolationType": "Full", "comment": "Contain SEC-INC-48213"}
MACHINE = "4f2a9c0d1e8b7a6f5c4d3e2f1a0b9c8d7e6f5a4b"


def test_looks_the_machine_up_then_isolates_it() -> None:
    broker = ReplayBroker()
    broker.answer("machines_by_name", fixture("machines_by_name"))
    broker.answer("machine_isolate", fixture("machine_isolate"))
    result = broker.run(PARAMS)
    assert result.targets == [LAPTOP]
    assert result.message == "isolated"
    assert [(call.name, dict(call.params)) for call in broker.calls] == [
        ("machines_by_name", {"name": "laptop-zh-0412"}),
        (
            "machine_isolate",
            {"machineId": MACHINE, "comment": PARAMS["comment"], "isolationType": "Full"},
        ),
    ]


def test_a_dry_run_only_looks_up() -> None:
    broker = ReplayBroker().answer("machines_by_name", fixture("machines_by_name"))
    result = broker.run(PARAMS, dry_run=True)
    assert (result.dry_run, result.targets, result.message) == (True, [LAPTOP], "would isolate")
    assert [call.name for call in broker.calls] == ["machines_by_name"]


def test_a_name_that_is_not_unique_is_refused() -> None:
    broker = ReplayBroker().answer("machines_by_name", {"value": []})
    with pytest.raises(Refused) as refused:
        broker.run(PARAMS)
    assert refused.value.code == "device_not_unique"


def test_a_testing_run_cannot_write() -> None:
    broker = ReplayBroker().answer("machines_by_name", fixture("machines_by_name"))
    with pytest.raises(ReplayRefused) as stopped:
        broker.run(PARAMS, testing=True)
    assert stopped.value.code == "testing_dry_run_only"
