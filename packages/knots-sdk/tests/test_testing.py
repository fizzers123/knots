"""The test harness runs a notebook through the SDK in process, like KNOTS does."""

import json
from pathlib import Path

import knots
import pytest
from knots import FlowError
from knots.notebook import NotebookError, ParameterError
from knots.protocol import MAX_RECORD_BYTES
from knots.testing import Flow, Lookups


def write(tmp_path: Path, *cells: str, parameters: str | None = None) -> Path:
    raw = [{"cell_type": "code", "source": c, "metadata": {}, "outputs": []} for c in cells]
    if parameters is not None:
        raw.insert(
            0,
            {
                "cell_type": "code",
                "source": parameters,
                "metadata": {"tags": ["parameters"]},
                "outputs": [],
            },
        )
    path = tmp_path / "flow.ipynb"
    path.write_text(json.dumps({"cells": raw, "metadata": {}, "nbformat": 4}))
    return path


def test_a_run_reads_the_batch_and_parameters_and_collects_outcomes(tmp_path: Path) -> None:
    flow = Flow.load(
        write(
            tmp_path,
            "import knots\n"
            "for item in knots.batch():\n"
            "    if item['kind'] == 'alert':\n"
            "        knots.emit_signal({'t': prefix + item['id']}, item=item['id'])\n"
            "    elif item['kind'] == 'bad':\n"
            "        knots.skip(item['id'], 'schema', ['severity'])\n"
            "    else:\n"
            "        knots.skip(item['id'])\n"
            "knots.emit_entity({'id': 'device:a'})\n"
            "knots.emit_context_section({'kind': 'network'})\n"
            "hosts = knots.lookup_hosts(['device:a', 'device:b'])\n"
            "knots.emit_entity({'hosts': hosts, 'service': knots.lookup_service('AA-1'),"
            " 'entity': knots.lookup_entity('device:a'), 'edges': knots.neighbours('device:a'),"
            " 'parameters': knots.parameters()})\n",
            parameters="prefix = 'x-'\n",
        )
    )
    lookups = Lookups(
        hosts={"device:a": {"hostId": "device:a"}},
        services={"AA-1": {"id": "AA-1"}},
        entities={"device:a": {"id": "device:a"}},
        edges={"device:a": [{"from": "device:a", "to": "user:b", "kind": "uses"}]},
    )
    result = flow.run(
        [{"id": "1", "kind": "alert"}, {"id": "2", "kind": "bad"}, {"id": "3", "kind": "event"}],
        parameters={"prefix": "p-"},
        lookups=lookups,
    )
    assert result.signals == [{"t": "p-1"}]
    assert result.rejected == {"2": "schema"}
    assert result.ignored == ["3"]
    assert result.sections == [{"kind": "network"}]
    assert result.entities[1] == {
        "hosts": [{"hostId": "device:a"}],
        "service": {"id": "AA-1"},
        "entity": {"id": "device:a"},
        "edges": [{"from": "device:a", "to": "user:b", "kind": "uses"}],
        "parameters": {"prefix": "p-"},
    }


def test_parameters_are_checked(tmp_path: Path) -> None:
    flow = Flow.load(write(tmp_path, "x = 1\n", parameters="limit = 1\n"))
    with pytest.raises(ParameterError):
        flow.run([], parameters={"limit": "one"})
    with pytest.raises(FlowError):
        flow.run([{"id": object()}])


def test_records_are_plain_json_and_bounded(tmp_path: Path) -> None:
    flow = Flow.load(write(tmp_path, "import knots\nknots.emit_entity({'x': object()})\n"))
    with pytest.raises(FlowError, match="not plain JSON"):
        flow.run([])
    big = Flow.load(
        write(tmp_path, f"import knots\nknots.emit_entity({{'x': 'a' * {MAX_RECORD_BYTES}}})\n")
    )
    with pytest.raises(FlowError, match="too large"):
        big.run([])


def test_a_notebook_that_fails_the_static_checks_cannot_be_loaded(tmp_path: Path) -> None:
    with pytest.raises(NotebookError, match="import outside"):
        Flow.load(write(tmp_path, "import subprocess\n"))


def test_outside_a_run_there_is_no_channel() -> None:
    with pytest.raises(FlowError, match="no KNOTS channel"):
        knots.batch()
