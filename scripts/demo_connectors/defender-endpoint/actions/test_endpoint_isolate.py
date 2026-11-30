"""Test of ``endpoint_isolate.py`` (version 2) with replayed, synthetic Defender answers.

KNOTS runs it in the sandbox and measures line coverage of the script: 100 % is required
and ``# pragma: no cover`` does not count. The replay broker answers each request from the
answers in order (``fixtures/*.json``) and stops the test where a live run would stop.
"""
# ruff: noqa: S101 - a pytest file: plain asserts

import pytest
from knots.connector import Refused
from knots.connector.testing import ReplayBroker, ReplayRefused, fixture

LAPTOP = "device:laptop-zh-0412"
PARAMS = {"deviceIds": [LAPTOP], "isolationType": "Full", "comment": "Contain SEC-INC-48213"}
MACHINE = "4f1c9e7a2b6d8035c1e4a9f70b2d6c8e1a3f5b79"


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


def test_a_name_that_matches_two_machines_is_refused() -> None:
    broker = ReplayBroker().answer("machines_by_name", fixture("machines_by_name-two"))
    with pytest.raises(Refused) as refused:
        broker.run(PARAMS)
    assert refused.value.code == "device_not_unique"
    assert [call.name for call in broker.calls] == ["machines_by_name"]


def test_a_name_that_matches_no_machine_is_unknown() -> None:
    broker = ReplayBroker().answer("machines_by_name", fixture("machines_by_name-none"))
    with pytest.raises(Refused) as refused:
        broker.run(PARAMS, dry_run=True)
    assert refused.value.code == "not_found"
    assert [call.name for call in broker.calls] == ["machines_by_name"]


def test_a_testing_run_cannot_write() -> None:
    broker = ReplayBroker().answer("machines_by_name", fixture("machines_by_name"))
    with pytest.raises(ReplayRefused) as stopped:
        broker.run(PARAMS, testing=True)
    assert stopped.value.code == "testing_dry_run_only"
