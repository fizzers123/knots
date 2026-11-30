"""The test of `act-defender-endpoint-endpoint-isolate.ipynb` version 2 (NB-051, K16) with
replayed, synthetic Defender answers: look the machine up by its name, then isolate it by its
id; a dry run only looks up; a name that matches no machine is `not_found`, one that matches
two is `device_not_unique`, and a `testing` run cannot write.

KNOTS runs it in the sandbox with line coverage of every code cell: 100 % is required and
`# pragma: no cover` does not count. `ActReplay` answers each request from the test, else
from `fixtures/defender-endpoint/<request>.json`, and stops the test where a live run would
stop (`ReplayRefused`)."""

import json
from pathlib import Path
from typing import Final

import pytest
from knots import JsonObject
from knots.connector import Refused
from knots.connector.testing import ReplayRefused
from knots.testing import ActReplay

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "act-defender-endpoint-endpoint-isolate.ipynb"
FIXTURES: Final = FOLDER / "fixtures" / "defender-endpoint"
LAPTOP: Final = "device:laptop-zh-0412"
PARAMS: Final[JsonObject] = {
    "deviceIds": [LAPTOP],
    "isolationType": "Full",
    "comment": "Contain SEC-INC-48213",
}
MACHINE: Final = "4f1c9e7a2b6d8035c1e4a9f70b2d6c8e1a3f5b79"


def answer(name: str) -> JsonObject:
    """A synthetic answer of the source's fixtures that no request is named after."""
    found = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    assert isinstance(found, dict)
    return found


def test_looks_the_machine_up_then_isolates_it() -> None:
    replay = ActReplay.load(NOTEBOOK)
    result = replay.run(PARAMS)
    assert result.targets == [LAPTOP]
    assert result.message == "isolated"
    assert [(call.name, dict(call.params)) for call in replay.calls] == [
        ("machines_by_name", {"name": "laptop-zh-0412"}),
        (
            "machine_isolate",
            {"machineId": MACHINE, "comment": PARAMS["comment"], "isolationType": "Full"},
        ),
    ]


def test_a_dry_run_only_looks_up() -> None:
    replay = ActReplay.load(NOTEBOOK)
    result = replay.run(PARAMS, dry_run=True)
    assert (result.dry_run, result.targets, result.message) == (True, [LAPTOP], "would isolate")
    assert [call.name for call in replay.calls] == ["machines_by_name"]


def test_a_name_that_matches_two_machines_is_refused() -> None:
    replay = ActReplay.load(NOTEBOOK).answer("machines_by_name", answer("machines_by_name_two"))
    with pytest.raises(Refused) as refused:
        replay.run(PARAMS)
    assert refused.value.code == "device_not_unique"
    assert [call.name for call in replay.calls] == ["machines_by_name"]


def test_a_name_that_matches_no_machine_is_unknown() -> None:
    replay = ActReplay.load(NOTEBOOK).answer("machines_by_name", answer("machines_by_name_none"))
    with pytest.raises(Refused) as refused:
        replay.run(PARAMS, dry_run=True)
    assert refused.value.code == "not_found"
    assert [call.name for call in replay.calls] == ["machines_by_name"]


def test_a_testing_run_cannot_write() -> None:
    replay = ActReplay.load(NOTEBOOK)
    with pytest.raises(ReplayRefused) as stopped:
        replay.run(PARAMS, testing=True)
    assert stopped.value.code == "testing_dry_run_only"
