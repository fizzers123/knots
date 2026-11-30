"""NB-022: with ``notebooks`` a content product's queries go to its requests kernel through
``kernel_calls``; health, the catalog and actions stay on the definition (ND7, K4); a
kernel that cannot answer fails as ``connector_unavailable (kernel_unavailable)`` and only
the caller's one section degrades (NFR-12). No database here: the calls are stood in for
by the answers the worker's kernel host writes (``TickOutcome.to_json``)."""

from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Final
from uuid import uuid4

import pytest
import structlog
from pydantic import JsonValue as PydanticJson

from vibesoar_api.access.pam import PamGateway, PamUnavailableError
from vibesoar_api.connector_runtime.kernel_bridge import (
    KERNEL_UNAVAILABLE,
    BridgeSettings,
    KernelBridgeConnector,
    KernelUnavailableError,
    NotebookRefusedError,
    NotebookUnavailableError,
    ProductUnavailableError,
    Route,
    RouteRefused,
    stopped_gate,
    tick_params,
)
from vibesoar_api.firewall.gateway import FirewallGateway, GatewayError
from vibesoar_api.topology import probe
from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorDescription,
    ConnectorEvent,
    ConnectorRegistry,
    ConnectorUnavailableError,
    ExecutionResult,
    HealthReport,
    InvalidConnectorResponseError,
    InventoryItem,
    PermanentConnectorError,
    QueryResult,
)
from vibesoar_connector_sdk.broker import BrokerRefusedError
from vibesoar_connector_sdk.kinds import QUERY_KINDS, QueryKind
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability, ConnectorState
from vibesoar_layers.calls import CallResult, CallStatus
from vibesoar_worker.kernels.tick import Code, TickAnswer, TickError, TickOutcome, TickStatus

MARKER: Final = "ZH-MARKER-0412"
"""A value that must never reach a log line or an error message."""
EDR: Final = "defender-endpoint"
FIREWALL: Final = "fortigate"


def kinds(*ids: str) -> dict[str, QueryKind]:
    return {QUERY_KINDS[i].name: QUERY_KINDS[i] for i in ids}


EDR_ROUTE: Final = Route(
    EDR,
    "detection/bronze-defender-endpoint-requests",
    1,
    kinds("endpoint.device", "endpoint.alerts"),
)
FW_ROUTE: Final = Route(
    FIREWALL,
    "firewall_policy/bronze-fortigate-requests",
    2,
    kinds("firewall.traffic_log", "firewall.policy"),
)


class Definition:
    """The source's definition: what the bridge keeps for health, describe, actions and
    inventory. Counts what it is asked; its own query answers ``definition``."""

    def __init__(self, connector_id: str) -> None:
        self.connector_id = connector_id
        self.asked: list[str] = []

    async def describe(self) -> ConnectorDescription:
        self.asked.append("describe")
        return ConnectorDescription(
            id=self.connector_id,
            product="Product",
            capabilities=[Capability.DETECTION],
            query_kinds=["device"],
        )

    async def health(self) -> HealthReport:
        self.asked.append("health")
        return HealthReport(state=ConnectorState.OK)

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        self.asked.append("fetch_events")
        return []

    async def fetch_inventory(self) -> list[InventoryItem]:
        self.asked.append("fetch_inventory")
        return []

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        self.asked.append(f"query:{kind}")
        return QueryResult(kind=kind, items=[{"from": "definition"}])

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        self.asked.append(f"execute:{action_id}")
        return ExecutionResult(dry_run=dry_run, message="done")


class Catalog:
    def __init__(self, routes: Mapping[str, Route | RouteRefused]) -> None:
        self.routes = dict(routes)

    async def route(self, source_id: str) -> Route | RouteRefused | None:
        return self.routes.get(source_id)


type Reply = Callable[[str, Mapping[str, PydanticJson]], CallResult | str]


class Ticks:
    """The kernel calls: what was submitted, and the reply the host would have written."""

    def __init__(self, reply: Reply) -> None:
        self.reply = reply
        self.calls: list[tuple[str, Mapping[str, PydanticJson], float]] = []

    async def query(
        self,
        kernel_id: str,
        params: Mapping[str, PydanticJson],
        timeout: float,  # noqa: ASYNC109 - the call's deadline
    ) -> CallResult | str:
        self.calls.append((kernel_id, params, timeout))
        return self.reply(kernel_id, params)


class NoTicks:
    """Every kernel is down: nothing may ask one."""

    async def query(
        self,
        kernel_id: str,
        params: Mapping[str, PydanticJson],
        timeout: float,  # noqa: ASYNC109 - the call's deadline
    ) -> CallResult | str:
        raise AssertionError("no kernel call for this operation")


def answered(outcome: TickOutcome) -> Reply:
    refs = outcome.answer.refs if outcome.answer is not None else ()

    def reply(kernel_id: str, params: Mapping[str, PydanticJson]) -> CallResult:
        return CallResult(
            call_id=uuid4(),
            status=CallStatus.ANSWERED,
            answer={"tick": outcome.to_json()},
            refs=refs,
        )

    return reply


def done(kernel_id: str, records: list[dict[str, PydanticJson]], *refs: str) -> TickOutcome:
    return TickOutcome(
        kernel_id,
        TickStatus.DONE,
        number=7,
        answer=TickAnswer(records=records, refs=refs, truncated=False),
        fetched=refs,
        seconds=0.004,
        port={"fetches": 1},
    )


def bridge(
    definition: Definition,
    ticks: Ticks | NoTicks,
    routes: Mapping[str, Route | RouteRefused],
    *,
    stopped: bool = False,
) -> KernelBridgeConnector:
    async def is_stopped() -> bool:
        return stopped

    return KernelBridgeConnector(
        definition,
        source_id=definition.connector_id,
        catalog=Catalog(routes),
        client=lambda: ticks,
        gate=stopped_gate(is_stopped),
        settings=BridgeSettings(call_seconds=3.0),
    )


DEVICE: Final[dict[str, PydanticJson]] = {
    "id": "machine-0412",
    "osPlatform": "Windows11",
    "isolationState": "Isolated",
    "computerDnsName": MARKER,
}


async def test_a_query_is_a_tick_of_the_sources_requests_kernel() -> None:
    ticks = Ticks(answered(done(f"requests:{EDR}", [DEVICE], "sha-item-1")))
    definition = Definition(EDR)
    connector = bridge(definition, ticks, {EDR: EDR_ROUTE})
    params: dict[str, JsonValue] = {"deviceId": "device:laptop-zh-0412"}
    with structlog.testing.capture_logs() as logs:
        result = await connector.query("device", params)
    assert result == QueryResult(kind="device", items=[DEVICE], truncated=False)
    assert ticks.calls == [(f"requests:{EDR}", tick_params("device", params), 3.0)]
    assert ticks.calls[0][1] == {
        "operation": "query",
        "since": None,
        "query": {"kind": "device", "params": {"deviceId": "device:laptop-zh-0412"}},
    }
    assert definition.asked == [], "the definition sends nothing for a routed query"
    assert connector.stats.last.refs == ("sha-item-1",)
    assert MARKER not in repr(logs)
    assert "laptop-zh-0412" not in repr(logs)


async def test_the_answer_carries_the_cited_sealed_items() -> None:
    ticks = Ticks(answered(done(f"requests:{EDR}", [DEVICE], "sha-a", "sha-b")))
    connector = bridge(Definition(EDR), ticks, {EDR: EDR_ROUTE})
    answer = await connector.query_answered("device", {"deviceId": "device:laptop-zh-0412"})
    assert answer.refs == ("sha-a", "sha-b")
    assert (answer.notebook_id, answer.version) == (EDR_ROUTE.notebook_id, 1)
    assert answer.result.items == [DEVICE]


async def test_a_source_without_a_requests_notebook_keeps_its_definition() -> None:
    definition = Definition(EDR)
    connector = bridge(definition, NoTicks(), {})
    result = await connector.query("device", {"deviceId": "device:laptop-zh-0412"})
    assert result.items == [{"from": "definition"}]
    assert definition.asked == ["query:device"]
    with pytest.raises(BrokerRefusedError, match="not_offered"):
        await connector.query_answered("device", {"deviceId": "device:laptop-zh-0412"})


async def test_health_describe_actions_and_inventory_never_ask_a_kernel() -> None:
    """ND7: health is broker-direct; the catalog and actions stay on the definition until
    the Act notebooks (NB-050); an intake tick is the intake's (ND5)."""
    definition = Definition(EDR)
    connector = bridge(definition, NoTicks(), {EDR: EDR_ROUTE})
    assert (await connector.health()).state is ConnectorState.OK
    assert (await connector.describe()).id == EDR
    assert await connector.fetch_inventory() == []
    assert await connector.fetch_events(datetime(2026, 11, 7, tzinfo=None).astimezone()) == []

    class Params(ActionParams):
        pass

    await connector.execute("endpoint.isolate", Params(), dry_run=True, idempotency_key="k-1")
    assert definition.asked == [
        "health",
        "describe",
        "fetch_inventory",
        "fetch_events",
        "execute:endpoint.isolate",
    ]


async def test_params_and_kinds_are_checked_before_any_call() -> None:
    ticks = Ticks(answered(done(f"requests:{EDR}", [DEVICE])))
    connector = bridge(Definition(EDR), ticks, {EDR: EDR_ROUTE})
    with pytest.raises(BrokerRefusedError, match="params_refused"):
        await connector.query("device", {"deviceId": "device:x", "extra": MARKER})
    with pytest.raises(BrokerRefusedError, match="not_offered"):
        await connector.query("device_timeline", {"deviceId": "device:x"})
    assert ticks.calls == []


async def test_every_record_is_checked_against_the_kinds_result_model() -> None:
    without_id: dict[str, PydanticJson] = {"osPlatform": MARKER}
    ticks = Ticks(answered(done(f"requests:{EDR}", [DEVICE, without_id])))
    connector = bridge(Definition(EDR), ticks, {EDR: EDR_ROUTE})
    with pytest.raises(InvalidConnectorResponseError, match="record_invalid") as caught:
        await connector.query("device", {"deviceId": "device:x"})
    assert MARKER not in str(caught.value)


async def test_an_answer_is_cut_at_the_kinds_maximum() -> None:
    kind = QUERY_KINDS["endpoint.alerts"]
    many: list[dict[str, PydanticJson]] = [{"id": f"a-{i}"} for i in range(kind.max_items + 3)]
    ticks = Ticks(answered(done(f"requests:{EDR}", many)))
    connector = bridge(Definition(EDR), ticks, {EDR: EDR_ROUTE})
    result = await connector.query("alerts", {})
    assert len(result.items) == kind.max_items
    assert result.truncated is True


def failed_call(code: str) -> Reply:
    def reply(kernel_id: str, params: Mapping[str, PydanticJson]) -> CallResult:
        return CallResult(call_id=uuid4(), status=CallStatus.FAILED, error_code=code)

    return reply


def expired(kernel_id: str, params: Mapping[str, PydanticJson]) -> CallResult:
    return CallResult(call_id=uuid4(), status=CallStatus.EXPIRED)


def no_holder(kernel_id: str, params: Mapping[str, PydanticJson]) -> str:
    return KERNEL_UNAVAILABLE


@pytest.mark.parametrize(
    ("reply", "code"),
    [
        (no_holder, "kernel_unavailable"),
        (expired, "kernel_unavailable"),
        (failed_call("kernel_busy"), "kernel_busy"),
        (failed_call("kernel_stopped"), "kernel_stopped"),
        (failed_call("lease_lost"), "kernel_unavailable"),
        (failed_call("kernel_error"), "kernel_unavailable"),
        (answered(TickOutcome.not_run(f"requests:{EDR}", Code.TICK_TIMEOUT)), "kernel_unavailable"),
        (answered(TickOutcome.not_run(f"requests:{EDR}", Code.KERNEL_LOST)), "kernel_unavailable"),
        (answered(TickOutcome.not_run(f"requests:{EDR}", Code.KERNEL_BUSY)), "kernel_busy"),
    ],
)
async def test_no_answer_is_connector_unavailable(reply: Reply, code: str) -> None:
    connector = bridge(Definition(EDR), Ticks(reply), {EDR: EDR_ROUTE})
    with pytest.raises(KernelUnavailableError) as caught:
        await connector.query("device", {"deviceId": "device:x"})
    assert caught.value.code == code
    assert str(caught.value) == f"{EDR}: connector_unavailable ({code})"
    assert isinstance(caught.value, ConnectorUnavailableError), "retryable: the breaker counts it"


async def test_a_call_the_queue_refuses_is_permanent() -> None:
    def too_large(kernel_id: str, params: Mapping[str, PydanticJson]) -> str:
        return "params_too_large"

    connector = bridge(Definition(EDR), Ticks(too_large), {EDR: EDR_ROUTE})
    with pytest.raises(NotebookRefusedError, match=r"query refused \(params_too_large\)"):
        await connector.query("device", {"deviceId": "device:x"})


async def test_an_answer_that_is_not_the_hosts_tick_is_kernel_unavailable() -> None:
    def garbage(kernel_id: str, params: Mapping[str, PydanticJson]) -> CallResult:
        bad: dict[str, PydanticJson] = {"tick": {"status": "done", "answer": {"records": MARKER}}}
        return CallResult(call_id=uuid4(), status=CallStatus.ANSWERED, answer=bad)

    connector = bridge(Definition(EDR), Ticks(garbage), {EDR: EDR_ROUTE})
    with pytest.raises(KernelUnavailableError, match="kernel_unavailable") as caught:
        await connector.query("device", {"deviceId": "device:x"})
    assert MARKER not in str(caught.value)


async def test_a_failed_notebook_tick_keeps_its_code_only() -> None:
    def failing(code: str) -> Reply:
        return answered(
            TickOutcome(
                f"requests:{EDR}",
                TickStatus.FAILED,
                number=3,
                error=TickError(type="Unavailable", cell=1, line=3, code=code),
            )
        )

    product_down = bridge(Definition(EDR), Ticks(failing("timeout")), {EDR: EDR_ROUTE})
    with pytest.raises(ProductUnavailableError, match=r"query unavailable \(timeout\)"):
        await product_down.query("device", {"deviceId": "device:x"})
    refused = bridge(Definition(EDR), Ticks(failing("answer_ref_unknown")), {EDR: EDR_ROUTE})
    with pytest.raises(NotebookRefusedError, match=r"query refused \(answer_ref_unknown\)"):
        await refused.query("device", {"deviceId": "device:x"})


async def test_a_notebook_that_does_not_verify_and_a_stopped_source_are_never_asked() -> None:
    ticks = Ticks(answered(done(f"requests:{EDR}", [DEVICE])))
    definition = Definition(EDR)
    invalid = bridge(definition, ticks, {EDR: RouteRefused(EDR)})
    with pytest.raises(NotebookUnavailableError, match=r"connector_unavailable \(notebook_invalid"):
        await invalid.query("device", {"deviceId": "device:x"})
    stopped = bridge(definition, ticks, {EDR: EDR_ROUTE}, stopped=True)
    with pytest.raises(NotebookUnavailableError, match=r"connector_unavailable \(connector_stopp"):
        await stopped.query("device", {"deviceId": "device:x"})
    assert ticks.calls == []
    assert definition.asked == [], "no fallback to the definition (CG18)"


async def test_the_firewall_and_jit_degrade_one_section_through_the_runner() -> None:
    """The callers' own error mapping: the firewall's section is retryable, JIT's EDR
    step is unavailable (not refused), and nothing else of the registry is touched."""
    down = Ticks(no_holder)
    firewall = bridge(Definition(FIREWALL), down, {FIREWALL: FW_ROUTE})
    registry = ConnectorRegistry()
    await registry.register(firewall)
    gateway = FirewallGateway(registry, FIREWALL)
    with pytest.raises(GatewayError) as caught:
        await gateway.traffic(limit=10)
    assert caught.value.retryable is True
    assert "kernel_unavailable" in str(caught.value)
    assert (await registry.runner(FIREWALL).health()).state is ConnectorState.OK

    edr = bridge(Definition(EDR), down, {EDR: EDR_ROUTE})
    edr_registry = ConnectorRegistry()
    await edr_registry.register(edr)

    async def provider() -> ConnectorRegistry:
        return edr_registry

    with pytest.raises(PamUnavailableError) as jit:
        await PamGateway(provider).edr_device("device:laptop-zh-0412")
    assert jit.value.step == "edr_lookup"


async def test_the_topology_probe_answers_while_every_kernel_is_down() -> None:
    """ND7: the probe's health checks are broker-direct; no kernel is asked."""
    registry = ConnectorRegistry()
    for connector_id, route in ((EDR, EDR_ROUTE), (FIREWALL, FW_ROUTE)):
        await registry.register(bridge(Definition(connector_id), NoTicks(), {connector_id: route}))
    await probe.refresh(registry, ttl=0, wait=2)
    for connector_id in (EDR, FIREWALL):
        check = probe.last_check(registry, connector_id)
        assert check is not None
        assert check.answered_at is not None, connector_id


def test_a_permanent_error_is_not_the_kernel_error() -> None:
    assert not issubclass(KernelUnavailableError, PermanentConnectorError)
    assert issubclass(NotebookUnavailableError, PermanentConnectorError)
