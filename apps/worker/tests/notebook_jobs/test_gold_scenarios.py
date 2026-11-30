"""NB-042 (for every Gold notebook of wave J4): a Gold notebook's scenarios, Silver records
in, Gold records expected, one tick of a fresh sandboxed kernel (``notebooks.gold``).
Synthetic data only."""

import json
import platform
import sys
from typing import Final

import pytest
from knots.sandbox import landlock_abi
from knots.scenario import LoadedScenario

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.content_tests import (
    FlowScenario,
    ScenarioFailureReason,
    ScenarioRunStatus,
)
from vibesoar_worker.notebooks.gold import run_gold_scenario

Json = dict[str, JsonValue]
NOTEBOOK_ID: Final = "firewall_policy/gold"
HOSTS: Final = "gold.firewall_policy.nac_hosts"


def _sandbox() -> bool:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _sandbox(), reason="Gold scenarios run in a kernel: Linux x86-64, Landlock ABI 6"
)

PROJECT: Final = """import knots

for host in knots.read("silver.nac_observations", source="fortinac"):
    if host["posture"] == "FAIL":
        raise ValueError("a failing Gold notebook")
    if host["posture"] == "BAD":
        host = {**dict(host), "vlan": -1}
    knots.emit("gold.firewall_policy.nac_hosts", dict(host))
"""
UNDECLARED: Final = """import knots

knots.read("silver.inventory", source="fortigate")
"""


def notebook(code: str = PROJECT) -> bytes:
    meta: Json = {
        "kind": "gold",
        "capability": "firewall_policy",
        "inputs": [{"dataset": "silver.nac_observations", "source": "fortinac"}],
        "outputs": [HOSTS],
    }
    cell: Json = {
        "cell_type": "code",
        "source": code,
        "metadata": {},
        "outputs": [],
        "execution_count": None,
    }
    return json.dumps(
        {"cells": [cell], "metadata": {"knots": meta}, "nbformat": 4, "nbformat_minor": 5}
    ).encode()


def host(device: str, posture: str = "compliant") -> Json:
    return {
        "sourceId": "fortinac",
        "deviceId": f"device:{device}",
        "zoneId": "zone:office-clients",
        "vlan": 110,
        "quarantined": False,
        "posture": posture,
    }


def scenario(*hosts: Json, expect: list[Json], source: str = "fortinac") -> LoadedScenario:
    payloads = {f"payloads/host-{n}.json": h for n, h in enumerate(hosts)}
    data: Json = {
        "id": "hosts",
        "flowId": "firewall-policy-gold",
        "name": "Hosts become Gold",
        "path": "flows/firewall-policy-gold/scenarios/hosts.yaml",
        "sha256": "e" * 64,
        "goldInputs": [
            {"dataset": "silver.nac_observations", "source": source, "payloadRef": ref}
            for ref in payloads
        ],
        "expect": {"goldRecords": list[JsonValue](expect)},
    }
    return LoadedScenario(FlowScenario.model_validate(data), dict(payloads))


def expect(device: str, count: int = 1, **fields: JsonValue) -> Json:
    return {
        "id": f"the-{device}",
        "dataset": HOSTS,
        "fields": {"deviceId": f"device:{device}", **fields},
        "count": count,
    }


async def test_the_gold_records_are_what_the_scenario_expects() -> None:
    loaded = scenario(
        host("laptop-zh-0412", "non-compliant"),
        host("laptop-zh-0413"),
        expect=[
            expect("laptop-zh-0412", posture="non-compliant", vlan=110),
            expect("laptop-zh-0413"),
            expect("laptop-zh-9999", count=0),
        ],
    )
    result = await run_gold_scenario(NOTEBOOK_ID, notebook(), loaded)
    assert (result.status, result.failures) == (ScenarioRunStatus.PASSED, [])


async def test_missing_and_unexpected_records_fail_by_expectation_id() -> None:
    loaded = scenario(
        host("laptop-zh-0412"),
        expect=[expect("laptop-zh-0412", count=0), expect("laptop-zh-0413")],
    )
    result = await run_gold_scenario(NOTEBOOK_ID, notebook(), loaded)
    assert result.status is ScenarioRunStatus.FAILED
    assert [(f.expectation_id, f.reason) for f in result.failures] == [
        ("the-laptop-zh-0412", ScenarioFailureReason.UNEXPECTED),
        ("the-laptop-zh-0413", ScenarioFailureReason.MISSING),
    ]


async def test_the_last_record_per_key_counts_as_the_commit_keeps_it() -> None:
    loaded = scenario(
        host("laptop-zh-0412", "first"),
        host("laptop-zh-0412", "second"),
        expect=[expect("laptop-zh-0412", posture="second")],
    )
    result = await run_gold_scenario(NOTEBOOK_ID, notebook(), loaded)
    assert result.status is ScenarioRunStatus.PASSED


@pytest.mark.parametrize(
    ("code", "hosts", "summary"),
    [
        (PROJECT, [host("laptop-zh-0412", "FAIL")], "RunFailed: ValueError"),
        (PROJECT, [host("laptop-zh-0412", "BAD")], "RunFailed: contract_refused"),
        (UNDECLARED, [host("laptop-zh-0412")], "NotebookInvalid: lint_failed"),
    ],
)
async def test_a_failing_tick_or_a_refused_record_is_an_error(
    code: str, hosts: list[Json], summary: str
) -> None:
    loaded = scenario(*hosts, expect=[expect("laptop-zh-0412")])
    result = await run_gold_scenario(NOTEBOOK_ID, notebook(code), loaded)
    assert result.status is ScenarioRunStatus.ERROR
    assert (result.error_summary or "").startswith(summary)
    assert "laptop" not in (result.error_summary or "")


async def test_an_input_that_is_no_silver_record_is_invalid() -> None:
    broken = {**host("laptop-zh-0412"), "deviceId": "ip:192.0.2.45"}
    for loaded in (
        scenario(broken, expect=[expect("laptop-zh-0412")]),
        scenario(host("laptop-zh-0412"), expect=[expect("laptop-zh-0412")], source="fortigate"),
        scenario(host("laptop-zh-0412"), expect=[expect("x", posture="not in the input at all")]),
    ):
        result = await run_gold_scenario(NOTEBOOK_ID, notebook(), loaded)
        assert result.status is ScenarioRunStatus.ERROR
        assert (result.error_summary or "").startswith("ScenarioInvalid")


async def test_a_silver_scenario_is_not_a_gold_one() -> None:
    data: Json = {
        "id": "silver",
        "flowId": "firewall-policy-gold",
        "name": "A Silver scenario",
        "path": "flows/firewall-policy-gold/scenarios/silver.yaml",
        "sha256": "e" * 64,
        "silverInputs": [{"request": "hosts", "payloadRef": "payloads/x.json"}],
        "expect": {"records": [{"id": "the-x", "dataset": "silver.nac_observations"}]},
    }
    loaded = LoadedScenario(FlowScenario.model_validate(data), {"payloads/x.json": {}})
    result = await run_gold_scenario(NOTEBOOK_ID, notebook(), loaded)
    assert (result.error_summary or "").startswith("ScenarioInvalid")


async def test_a_notebook_that_is_no_gold_notebook_is_invalid() -> None:
    loaded = scenario(host("laptop-zh-0412"), expect=[expect("laptop-zh-0412")])
    result = await run_gold_scenario("firewall_policy/silver-fortinac", notebook(), loaded)
    assert (result.error_summary or "").startswith("NotebookInvalid")


async def test_the_port_refuses_an_undeclared_read_and_finds_no_stored_gold() -> None:
    """``silver.nac_observations`` is declared for ``fortinac`` only."""
    from vibesoar_contracts.notebooks import NotebookMeta
    from vibesoar_layers.datasets import RecordWriter
    from vibesoar_worker.kernels.tick import PortRefusedError
    from vibesoar_worker.notebooks.gold import ScenarioPort

    meta = NotebookMeta.model_validate(json.loads(notebook())["metadata"]["knots"])
    records = {("silver.nac_observations", "fortinac"): [host("laptop-zh-0412")]}
    port = ScenarioPort(meta, RecordWriter.for_notebook(NOTEBOOK_ID, 1, meta), records)
    with pytest.raises(PortRefusedError, match="input_undeclared"):
        await port.read("silver.inventory", "fortigate")
    with pytest.raises(PortRefusedError, match="input_undeclared"):
        await port.read("silver.nac_observations", None)
    assert len(await port.read("silver.nac_observations", "fortinac")) == 1
    assert await port.gold_records(HOSTS, [{"sourceId": "fortinac"}]) == [None]
    with pytest.raises(PortRefusedError, match="output_undeclared"):
        await port.gold_records("gold.firewall_policy.zones", [])
