"""``BrokerChannel``, server side (CG15): a script asks for its ``uses`` with declared params
only, and gets the run's guardrails and codes, never a message."""

import httpx
import pytest

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import BrokerChannel, BrokerRefusal
from vibesoar_connector_sdk.kinds import action_kind
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_connector_sdk.plan import (
    RequestParamSpec,
    RequestSpec,
    ScriptImplementation,
)

from .conftest import MACHINE_ISOLATE, MDE_BASE, Product, broker, endpoint_definition

SCRIPT = ScriptImplementation(
    script="connectors/defender-endpoint/actions/endpoint_isolate.py",
    script_sha256="0" * 64,
    uses=("machines_by_name", "machine_isolate"),
)
MACHINE = "a" * 40
STRICT_ISOLATE = MACHINE_ISOLATE.model_copy(
    update={"params": {"machineId": RequestParamSpec(pattern="^[0-9a-f]{40}$")}}
)


def channel(
    provider: DevFileSecretsProvider,
    product: Product,
    *,
    dry_run: bool,
    devices: tuple[str, ...] = ("device:laptop-zh-0412",),
    requests: dict[str, RequestSpec] | None = None,
) -> BrokerChannel:
    edr = broker(endpoint_definition(extra=requests), provider, product)
    params = IsolateParams(device_ids=list(devices), comment="contain")
    session = edr.action_session(
        action_kind("endpoint.isolate"), params, dry_run=dry_run, idempotency_key="k"
    )
    return BrokerChannel(session, SCRIPT, params, base_path=MDE_BASE)


def lookup(name: str = "laptop-zh-0412") -> dict[str, object]:
    return {"call": "request", "name": "machines_by_name", "params": {"name": name}}


def isolate(machine: str = MACHINE) -> dict[str, object]:
    return {"call": "request", "name": "machine_isolate", "params": {"machineId": machine}}


async def test_the_lookup_then_the_isolation(provider: DevFileSecretsProvider) -> None:
    product = Product(
        httpx.Response(200, json={"value": [{"id": MACHINE}]}),
        httpx.Response(200, json={"status": "Pending"}),
    )
    script = channel(provider, product, dry_run=False)
    found = await script.handle(lookup())
    assert found.error is None
    assert found.items == [{"id": MACHINE}]
    assert dict(product.requests[0].url.params) == {
        "$filter": "computerDnsName eq 'laptop-zh-0412'",
        "$top": "2",
    }
    done = await script.handle(isolate())
    assert done.error is None
    assert done.body == {"status": "Pending"}
    assert product.requests[1].url.path == f"{MDE_BASE}/machines/{MACHINE}/isolate"
    assert product.bodies()[1] == {"Comment": "contain"}


async def test_only_the_uses_and_declared_params(provider: DevFileSecretsProvider) -> None:
    product = Product(httpx.Response(200, json={"value": []}))
    script = channel(provider, product, dry_run=False)
    not_a_hostname = lookup("bad host name!")
    not_a_string = {**lookup(), "params": {"name": 5}}
    cases: list[tuple[object, BrokerRefusal]] = [
        ({"call": "request", "name": "action", "params": {}}, BrokerRefusal.UNKNOWN_REQUEST),
        ({"call": "request", "name": "health"}, BrokerRefusal.UNKNOWN_REQUEST),
        ({"call": "connect", "name": "machines_by_name"}, BrokerRefusal.INPUT_REFUSED),
        ({"call": "request", "name": "machines_by_name", "url": "x"}, BrokerRefusal.INPUT_REFUSED),
        (not_a_hostname, BrokerRefusal.INPUT_REFUSED),
        ({**lookup(), "params": {"name": "h", "extra": "x"}}, BrokerRefusal.INPUT_REFUSED),
        (not_a_string, BrokerRefusal.INPUT_REFUSED),
        (
            {"call": "request", "name": "machines_by_name", "params": {}},
            BrokerRefusal.INPUT_REFUSED,
        ),
    ]
    for call, code in cases:
        answer = await script.handle(call)
        assert answer.error == code.value, call
        assert answer.items == []
    assert product.requests == []


@pytest.mark.parametrize("machine", ["../../admin", "a/b", "%2e%2e"])
async def test_a_value_cannot_leave_its_segment(
    provider: DevFileSecretsProvider, machine: str
) -> None:
    product = Product()
    script = channel(provider, product, dry_run=False)
    assert (await script.handle(isolate(machine))).error == BrokerRefusal.PATH_REFUSED.value
    strict = channel(provider, product, dry_run=False, requests={"machine_isolate": STRICT_ISOLATE})
    assert (await strict.handle(isolate(machine))).error == BrokerRefusal.INPUT_REFUSED.value
    assert product.requests == []


async def test_a_script_in_a_dry_run_cannot_write(provider: DevFileSecretsProvider) -> None:
    product = Product(httpx.Response(200, json={"value": [{"id": MACHINE}]}))
    script = channel(provider, product, dry_run=True)
    assert (await script.handle(lookup())).error is None
    assert (await script.handle(isolate())).error == BrokerRefusal.WRITE_IN_READ_MODE.value
    assert len(product.requests) == 1


async def test_a_script_cannot_loop_over_the_fleet(provider: DevFileSecretsProvider) -> None:
    product = Product(httpx.Response(200, json={"status": "Pending"}))
    script = channel(provider, product, dry_run=False, devices=("device:a", "device:b"))
    answers = [await script.handle(isolate(c * 40)) for c in "abcdef"]
    assert [a.error for a in answers] == [None, None] + [
        BrokerRefusal.WRITE_BUDGET_EXCEEDED.value
    ] * 4
    assert len(product.requests) == 2


async def test_a_product_error_reaches_the_script_as_a_code(
    provider: DevFileSecretsProvider,
) -> None:
    product = Product(httpx.Response(500, json={"error": {"code": "Boom", "message": "x"}}))
    answer = await channel(provider, product, dry_run=False).handle(lookup())
    assert answer.error == "unavailable"
    assert answer.body is None


def test_a_channel_serves_one_action_run(provider: DevFileSecretsProvider) -> None:
    edr = broker(endpoint_definition(), provider, Product())
    params = IsolateParams(device_ids=["device:a"], comment="c")
    with pytest.raises(ValueError, match="one action run"):
        BrokerChannel(edr.reader(), SCRIPT, params, base_path=MDE_BASE)
