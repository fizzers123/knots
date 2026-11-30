"""Act notebooks in the action mode (NB-050, ADR 0021 ND9): an Act notebook that declares
several requests compiles to a script implementation whose hash is its code hash (NB-011);
``SandboxScriptRunner`` runs the notebook itself, once per run, in a fresh sandboxed
process, against a real broker and a scripted product. Synthetic data only."""

import json
from pathlib import Path
from typing import Final

import httpx
import pytest

from vibesoar_connector_sdk.broker import BrokerRefusedError
from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.content.notebooks import NotebookCompilation
from vibesoar_connector_sdk.kinds import action_kind
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_connector_sdk.models import ExecutionResult
from vibesoar_connector_sdk.plan import CompiledDefinition, ScriptImplementation
from vibesoar_contracts.base import JsonValue
from vibesoar_worker.connectors.scripts import (
    SandboxScriptRunner,
    ScriptFailedError,
    ScriptRefusedError,
    ScriptStop,
    ScriptStoppedError,
    ScriptTestReason,
    act_notebook_in,
    act_notebook_script,
    run_script_tests,
)

from .script_support import BASE_PATH, LAPTOP, MACHINE, ROOT, Product, broker, sandbox_available

pytestmark = pytest.mark.skipif(
    not sandbox_available(), reason="the script sandbox needs Linux x86-64 with Landlock ABI 6"
)

STEM: Final = "act-defender-endpoint-endpoint-isolate"
CONTENT_PATH: Final = f"capabilities/detection/{file_of(STEM)}"
MANIFEST: Final = ROOT / "capabilities" / "detection" / "capability.yaml"
REQUESTS: Final[dict[str, JsonValue]] = {
    "machines_by_name": {
        "effect": "read",
        "method": "GET",
        "path": "/machines",
        "params": {"name": "hostname"},
        "query": {"$filter": "computerDnsName eq {{ name | odata_string }}", "$top": "2"},
        "response": {"envelope": {"list": "value", "next": "@odata.nextLink"}},
    },
    "machine_isolate": {
        "effect": "write",
        "method": "POST",
        "path": "/machines/{{ machineId | segment }}/isolate",
        "params": {
            "machineId": {"pattern": "^[0-9a-f]{40}$"},
            "comment": {"maxLength": 1000},
            "isolationType": {"pattern": "^(Full|Selective)$"},
        },
        "body": {"Comment": "{{ comment }}", "IsolationType": "{{ isolationType }}"},
        "idempotency": "none",
    },
}
LOOK_UP_THEN_ISOLATE: Final = """from knots.act import action
from knots.connector import Refused

ctx = action()
done = []
for device in ctx.params["deviceIds"]:
    found = ctx.request("machines_by_name", name=ctx.entity_key(device))
    if len(found.items) != 1:
        raise Refused("device_not_unique")
    if not ctx.dry_run:
        ctx.request(
            "machine_isolate",
            machineId=found.items[0]["id"],
            comment=ctx.params["comment"],
            isolationType=ctx.params["isolationType"],
        )
    done.append(device)
ctx.result(targets=done, message="would isolate" if ctx.dry_run else "isolated")
"""
TEST: Final = "def test_nothing() -> None:\n    assert True\n"


def notebook(code: str, *, action: str = "endpoint.isolate", kind: str = "act") -> bytes:
    document: dict[str, JsonValue] = {
        "cells": [
            {"cell_type": "markdown", "metadata": {}, "source": ["# A synthetic Act notebook"]},
            {
                "cell_type": "code",
                "metadata": {},
                "source": list[JsonValue](code.splitlines(keepends=True)),
                "execution_count": None,
                "outputs": [],
            },
        ],
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "knots": {
                "kind": kind,
                "capability": "detection",
                "source": "defender-endpoint",
                "action": action,
                "requests": REQUESTS,
            },
            "language_info": {"name": "python"},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    return (json.dumps(document, indent=1) + "\n").encode("utf-8")


def compilation_of(tmp_path: Path, data: bytes, test: str = TEST) -> NotebookCompilation:
    """The notebook compiled with Detection's shipped manifest, as the sync compiles it."""
    folder = tmp_path / "detection"
    (folder / "tests").mkdir(parents=True)
    (folder / "capability.yaml").write_bytes(MANIFEST.read_bytes())
    (folder / file_of(STEM)).parent.mkdir(parents=True, exist_ok=True)
    (folder / file_of(STEM)).write_bytes(data)
    (folder / "tests" / f"test_{STEM.replace('-', '_')}.py").write_text(test)
    compilation = read_capability_directory(folder).compile()
    compilation.raise_if_refused()
    return compilation.notebooks[STEM]


def compiled_of(tmp_path: Path, data: bytes) -> CompiledDefinition:
    found = compilation_of(tmp_path, data).compiled
    assert found is not None
    return found


def implementation(compiled: CompiledDefinition) -> ScriptImplementation:
    plan = compiled.connector
    assert plan is not None
    found = plan.actions["endpoint.isolate"]
    assert isinstance(found, ScriptImplementation)
    return found


async def run(
    tmp_path: Path,
    product: Product,
    *,
    compiled_from: bytes,
    runs: bytes | None = None,
    dry_run: bool = False,
    testing: bool = False,
    devices: tuple[str, ...] = (LAPTOP,),
) -> ExecutionResult:
    compiled = compiled_of(tmp_path, compiled_from)
    params = IsolateParams(
        device_ids=list(devices), isolation_type="Selective", comment="Contain SEC-INC-48213"
    )
    session = broker(compiled, product, tmp_path).action_session(
        action_kind("endpoint.isolate"),
        params,
        dry_run=dry_run,
        idempotency_key="nb050-key-0001",
        testing=testing,
    )
    runner = SandboxScriptRunner.for_notebooks({CONTENT_PATH: runs or compiled_from})
    return await runner.run_script(
        session, implementation(compiled), params, base_path=BASE_PATH, timeout_seconds=20.0
    )


def test_a_notebook_with_several_requests_compiles_to_its_code_as_the_script(
    tmp_path: Path,
) -> None:
    data = notebook(LOOK_UP_THEN_ISOLATE)
    found = implementation(compiled_of(tmp_path, data))
    entry = act_notebook_script(CONTENT_PATH, data)
    assert (
        found.script == entry.script == "connectors/defender-endpoint/actions/endpoint_isolate.py"
    )
    assert found.script_sha256 == entry.code_sha256
    assert entry.file_name == f"{STEM}.ipynb"
    assert entry.action_id == "endpoint.isolate"
    assert "data" not in repr(entry)


async def test_the_notebook_looks_the_machine_up_then_isolates_it(tmp_path: Path) -> None:
    product = Product()
    data = notebook(LOOK_UP_THEN_ISOLATE)
    result = await run(tmp_path, product, compiled_from=data)
    assert result.dry_run is False
    assert result.targets == [LAPTOP]
    assert result.message == "isolated"
    assert [(r.method, r.url.path) for r in product.requests] == [
        ("GET", "/mde/api/machines"),
        ("POST", f"/mde/api/machines/{MACHINE}/isolate"),
    ]
    assert json.loads(product.requests[1].content) == {
        "Comment": "Contain SEC-INC-48213",
        "IsolationType": "Selective",
    }


async def test_a_dry_run_and_a_testing_run_only_read(tmp_path: Path) -> None:
    for testing in (False, True):
        product = Product()
        data = notebook(LOOK_UP_THEN_ISOLATE)
        here = tmp_path / f"testing-{testing}"
        result = await run(here, product, compiled_from=data, dry_run=True, testing=testing)
        assert result.dry_run is True
        assert result.message == "would isolate"
        assert product.writes == []


async def test_a_write_in_a_testing_run_is_stopped_before_it_is_sent(tmp_path: Path) -> None:
    product = Product()
    data = notebook(LOOK_UP_THEN_ISOLATE)
    with pytest.raises(BrokerRefusedError, match="testing_dry_run_only"):
        await run(tmp_path, product, compiled_from=data, testing=True)
    assert product.writes == []


async def test_a_refusal_of_the_notebook_is_permanent(tmp_path: Path) -> None:
    product = Product(lookup=httpx.Response(200, json={"value": []}))
    data = notebook(LOOK_UP_THEN_ISOLATE)
    with pytest.raises(ScriptRefusedError, match="device_not_unique"):
        await run(tmp_path, product, compiled_from=data)
    assert product.writes == []


async def test_a_notebook_whose_code_changed_does_not_run(tmp_path: Path) -> None:
    product = Product()
    compiled_from = notebook(LOOK_UP_THEN_ISOLATE)
    changed = notebook(LOOK_UP_THEN_ISOLATE.replace('"isolated"', '"done"'))
    with pytest.raises(ScriptStoppedError) as stopped:
        await run(tmp_path, product, compiled_from=compiled_from, runs=changed)
    assert stopped.value.code is ScriptStop.SCRIPT_CHANGED
    assert product.requests == []


async def test_only_the_notebook_of_the_runs_action_runs(tmp_path: Path) -> None:
    product = Product()
    compiled_from = notebook(LOOK_UP_THEN_ISOLATE)
    compiled = compiled_of(tmp_path, compiled_from)
    other = act_notebook_script(CONTENT_PATH, compiled_from)
    params = IsolateParams(device_ids=[LAPTOP], comment="Contain SEC-INC-48213")
    session = broker(compiled, product, tmp_path).action_session(
        action_kind("endpoint.release_isolation"),
        params,
        dry_run=False,
        idempotency_key="nb050-key-0002",
    )
    runner = SandboxScriptRunner.for_notebooks({CONTENT_PATH: compiled_from})
    with pytest.raises(ScriptStoppedError) as stopped:
        await runner.run_script(
            session, implementation(compiled), params, base_path=BASE_PATH, timeout_seconds=20.0
        )
    assert stopped.value.code is ScriptStop.SCRIPT_CHANGED
    assert other.action_id == "endpoint.isolate"
    assert product.requests == []


async def test_a_notebook_that_fails_its_lint_does_not_run(tmp_path: Path) -> None:
    """``import os`` is a lint problem of a notebook: the sandbox runs no cell of it."""
    product = Product()
    data = notebook("import os\n" + LOOK_UP_THEN_ISOLATE)
    with pytest.raises(ScriptFailedError, match="script_error"):
        await run(tmp_path, product, compiled_from=data)
    assert product.requests == []


@pytest.mark.parametrize(
    ("path", "data"),
    [
        ("connectors/defender-endpoint/actions/endpoint_isolate.py", notebook("x = 1\n")),
        (
            "capabilities/nowhere/act/act-defender-endpoint-endpoint-isolate.ipynb",
            notebook("x = 1\n"),
        ),
        (f"capabilities/detection/{file_of(STEM)}", b"not json"),
        (
            "capabilities/detection/decide/decide-detection-rules.ipynb",
            notebook("x = 1\n", kind="decide"),
        ),
    ],
)
def test_only_an_act_notebook_of_a_capability_folder_is_taken(path: str, data: bytes) -> None:
    with pytest.raises(ValueError, match=r"^(an Act notebook|not a valid|not an Act)"):
        act_notebook_script(path, data)


SCRIPT_PATH: Final = "connectors/defender-endpoint/actions/endpoint_isolate.py"
"""A notebook a check job carries under its script path (NB-050)."""
NOTEBOOK_TEST: Final = """from pathlib import Path

import pytest
from knots.connector import Refused
from knots.testing import ActReplay

NOTEBOOK = Path(__file__).resolve().parents[1] / "act-defender-endpoint-endpoint-isolate.ipynb"
MACHINE = "4f2a9c0d1e8b7a6f5c4d3e2f1a0b9c8d7e6f5a4b"
LAPTOP = "device:laptop-zh-0412"
PARAMS = {"deviceIds": [LAPTOP], "isolationType": "Full", "comment": "Synthetic"}


def test_looks_up_then_isolates() -> None:
    replay = ActReplay.load(NOTEBOOK).answer("machines_by_name", {"value": [{"id": MACHINE}]})
    result = replay.answer("machine_isolate", {}).run(PARAMS, targets=[LAPTOP])
    assert result.targets == [LAPTOP]
    assert [call.name for call in replay.calls] == ["machines_by_name", "machine_isolate"]


def test_a_dry_run_only_looks_up() -> None:
    replay = ActReplay.load(NOTEBOOK).answer("machines_by_name", {"value": [{"id": MACHINE}]})
    assert replay.run(PARAMS, dry_run=True, targets=[LAPTOP]).message == "would isolate"
"""
NOT_UNIQUE_TEST: Final = """

def test_a_name_that_is_not_unique_is_refused() -> None:
    replay = ActReplay.load(NOTEBOOK).answer("machines_by_name", {"value": []})
    with pytest.raises(Refused, match="device_not_unique"):
        replay.run(PARAMS, targets=[LAPTOP])
"""


def carried(data: bytes, test: str) -> dict[str, bytes]:
    """The files a job carries for the notebook: itself and its test, at the script's paths."""
    return {"actions/endpoint_isolate.py": data, "actions/test_endpoint_isolate.py": test.encode()}


def test_a_job_carries_an_act_notebook_under_its_script_path() -> None:
    data = notebook(LOOK_UP_THEN_ISOLATE)
    found = act_notebook_in(data)
    assert found is not None
    assert found.script == SCRIPT_PATH
    assert found == act_notebook_script(CONTENT_PATH, data)
    assert act_notebook_in(b"def run(ctx):\n    pass\n") is None
    assert act_notebook_in(b"{not json") is None
    assert act_notebook_in(b'{"metadata": {"knots": {"kind": "act"}}}') is None
    assert act_notebook_in(notebook("x = 1\n", kind="decide")) is None


async def test_the_runner_of_a_job_runs_the_carried_notebook(tmp_path: Path) -> None:
    """The scenario checker's runner (``SandboxScriptRunner(job.scripts)``)."""
    product = Product()
    data = notebook(LOOK_UP_THEN_ISOLATE)
    compiled = compiled_of(tmp_path, data)
    params = IsolateParams(device_ids=[LAPTOP], isolation_type="Full", comment="Synthetic")
    session = broker(compiled, product, tmp_path).action_session(
        action_kind("endpoint.isolate"), params, dry_run=False, idempotency_key="nb050-k"
    )
    runner = SandboxScriptRunner({SCRIPT_PATH: data})
    result = await runner.run_script(
        session, implementation(compiled), params, base_path=BASE_PATH, timeout_seconds=20.0
    )
    assert result.targets == [LAPTOP]
    assert [r.method for r in product.requests] == ["GET", "POST"]
    changed = SandboxScriptRunner({SCRIPT_PATH: notebook(LOOK_UP_THEN_ISOLATE + "x = 1\n")})
    with pytest.raises(ScriptStoppedError) as stopped:
        await changed.run_script(
            session, implementation(compiled), params, base_path=BASE_PATH, timeout_seconds=20.0
        )
    assert stopped.value.code is ScriptStop.SCRIPT_CHANGED


async def test_the_script_test_of_a_carried_notebook_is_its_own_test(tmp_path: Path) -> None:
    data = notebook(LOOK_UP_THEN_ISOLATE)
    test = NOTEBOOK_TEST + NOT_UNIQUE_TEST
    compiled = compilation_of(tmp_path, data, test).compiled
    assert compiled is not None
    files = {"actions/endpoint_isolate.py": data, "actions/test_endpoint_isolate.py": test.encode()}
    (report,) = await run_script_tests(compiled, files)
    assert report.passed is True, report
    assert report.reason is None
    assert report.tests_run == 3
    assert report.coverage_percent == 100.0


async def test_a_short_or_missing_notebook_test_fails_its_script_test(tmp_path: Path) -> None:
    data = notebook(LOOK_UP_THEN_ISOLATE)
    compiled = compilation_of(tmp_path / "short", data, NOTEBOOK_TEST).compiled
    assert compiled is not None
    short = {
        "actions/endpoint_isolate.py": data,
        "actions/test_endpoint_isolate.py": NOTEBOOK_TEST.encode(),
    }
    (report,) = await run_script_tests(compiled, short)
    assert report.passed is False
    assert report.reason is ScriptTestReason.COVERAGE
    failing = NOTEBOOK_TEST.replace('== "would isolate"', '== "isolated"')
    (report,) = await run_script_tests(
        compiled,
        {"actions/endpoint_isolate.py": data, "actions/test_endpoint_isolate.py": failing.encode()},
    )
    assert report.passed is False
    assert report.reason is ScriptTestReason.TESTS_FAILED
    assert report.failed_test_ids
    (report,) = await run_script_tests(compiled, {"actions/endpoint_isolate.py": data})
    assert report.reason is ScriptTestReason.TEST_MISSING
    other = notebook(LOOK_UP_THEN_ISOLATE + "x = 1\n")
    (report,) = await run_script_tests(
        compiled,
        {
            "actions/endpoint_isolate.py": other,
            "actions/test_endpoint_isolate.py": NOTEBOOK_TEST.encode(),
        },
    )
    assert report.reason is ScriptTestReason.HASH_MISMATCH
