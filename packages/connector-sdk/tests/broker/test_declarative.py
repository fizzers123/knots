"""``DeclarativeConnector``: the protocol on a definition and a broker. The wire tests send
the same calls through the mock world's reference client and through a declarative
``defender-xdr`` and ``defender-endpoint`` (ADR 0018 section 4, version 1) and compare every
request: method, path, sorted query, header names and body bytes (a preview of CN-013's
golden wire log). Since the cut-over (CN-021) the reference is the shipped baseline
definition (``connect``), which the golden wire log proves equal to the deleted client."""

import hashlib
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

import httpx
import pytest

from vibesoar_connector_sdk import (
    ConnectorRegistry,
    DevFileSecretsProvider,
    InvalidConnectorResponseError,
    PermanentConnectorError,
)
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    BrokerResponseError,
    DeclarativeConnector,
    RequestBroker,
    resolve_query_kind,
)
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.kinds import action_kind
from vibesoar_connector_sdk.kinds.endpoint import BlockIocParams, IsolateParams, ReleaseParams
from vibesoar_connector_sdk.plan import (
    CompiledDefinition,
    RequestImplementation,
    ScriptImplementation,
)
from vibesoar_connectors_mock.defender_endpoint import DefenderEndpointMock
from vibesoar_connectors_mock.remote import NamedConnector, connect, world_transport
from vibesoar_connectors_mock.remote.wire import connector_profile, source_profile
from vibesoar_contracts.connector_content import ConnectorRole
from vibesoar_contracts.enums import RiskClass

from .conftest import (
    EGRESS,
    ENTITY_KEY,
    PAYLOAD_VALUE,
    Product,
    alerts_request,
    connector,
    endpoint_definition,
    instance,
    tpl,
    xdr_definition,
)

AT = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
Wire = tuple[str, str, tuple[tuple[str, str], ...], tuple[str, ...], str]


def wire(request: httpx.Request) -> Wire:
    return (
        request.method,
        request.url.raw_path.split(b"?")[0].decode(),
        tuple(sorted(request.url.params.multi_items())),
        tuple(sorted(name.lower() for name in request.headers)),
        hashlib.sha256(request.content).hexdigest(),
    )


def event(number: int) -> dict[str, object]:
    return {
        "title": PAYLOAD_VALUE,
        "@knots.event": {
            "id": f"e-{number}",
            "kind": "alert",
            "occurredAt": AT.isoformat(),
            "entityIds": [f"device:{ENTITY_KEY}"],
        },
    }


def answers() -> list[httpx.Response]:
    link = "/graph/defender-xdr/v1.0/security/alerts_v2?since=x&skip=1&top=500"
    return [
        httpx.Response(200, json={"value": [event(1)], "@odata.nextLink": link}),
        httpx.Response(200, json={"value": [event(2)]}),
    ]


def declarative(
    definition: CompiledDefinition, provider: DevFileSecretsProvider, product: Product
) -> DeclarativeConnector:
    http = HttpTransport(
        "http://mock-world",
        provider,
        service="mock-world",
        policy=HttpPolicy(max_retries=0),
        transport=httpx.MockTransport(product),
        user_agent="KNOTS-mock-world-client/1",
        egress=EGRESS,
    )
    broker = RequestBroker(
        instance(definition.id),
        definition,
        provider,
        http,
        proven=frozenset({"query", "action"} & set(definition.requests)),
    )
    return DeclarativeConnector(definition, broker)


def remote(connector_id: str, provider: DevFileSecretsProvider, product: Product) -> NamedConnector:
    http = world_transport(
        "http://mock-world",
        provider,
        policy=HttpPolicy(max_retries=0),
        transport=httpx.MockTransport(product),
    )
    profile = (
        source_profile(connector_id)
        if connector_id == "defender-xdr"
        else connector_profile(connector_id)
    )
    return connect(profile, http)


Call = Callable[[NamedConnector | DeclarativeConnector], Awaitable[object]]


async def same_wire(
    provider: DevFileSecretsProvider,
    definition: CompiledDefinition,
    call: Call,
    make_answers: Callable[[], list[httpx.Response]],
) -> tuple[object, object, list[Wire]]:
    code_product, content_product = Product(*make_answers()), Product(*make_answers())
    code_result = await call(remote(definition.id, provider, code_product))
    content_result = await call(declarative(definition, provider, content_product))
    code_wire = [wire(r) for r in code_product.requests]
    assert code_wire == [wire(r) for r in content_product.requests]
    return code_result, content_result, code_wire


async def test_fetch_events_sends_todays_requests(provider: DevFileSecretsProvider) -> None:
    async def call(target: NamedConnector | DeclarativeConnector) -> object:
        return await target.fetch_events(AT)

    code, content, sent = await same_wire(provider, xdr_definition(), call, answers)
    assert code == content
    assert len(sent) == 2
    assert sent[0][1] == "/graph/defender-xdr/v1.0/security/alerts_v2"


async def test_health_sends_todays_request(provider: DevFileSecretsProvider) -> None:
    async def call(target: NamedConnector | DeclarativeConnector) -> object:
        return await target.health()

    def healthy() -> list[httpx.Response]:
        return [httpx.Response(200, json={"state": "ok", "message": "fine"})]

    code, content, _ = await same_wire(provider, xdr_definition(), call, healthy)
    assert code == content


@pytest.mark.parametrize("dry_run", [True, False])
async def test_an_action_sends_todays_request(
    provider: DevFileSecretsProvider, dry_run: bool
) -> None:
    params = IsolateParams(device_ids=[f"device:{ENTITY_KEY}"], comment="contain")

    async def call(target: NamedConnector | DeclarativeConnector) -> object:
        return await target.execute(
            "endpoint.isolate", params, dry_run=dry_run, idempotency_key="run-1"
        )

    def done() -> list[httpx.Response]:
        return [httpx.Response(200, json={"dryRun": dry_run, "targets": [], "data": {}})]

    code, content, sent = await same_wire(provider, endpoint_definition(), call, done)
    assert code == content
    assert "idempotency-key" in sent[0][3]


async def test_a_query_sends_todays_request(provider: DevFileSecretsProvider) -> None:
    async def call(target: NamedConnector | DeclarativeConnector) -> object:
        return await target.query("device", {"deviceId": f"device:{ENTITY_KEY}"})

    def found() -> list[httpx.Response]:
        return [httpx.Response(200, json={"value": [{"id": "m-1"}], "@knots.truncated": True})]

    code, content, _ = await same_wire(provider, endpoint_definition(), call, found)
    assert code == content


async def test_describe_comes_from_the_manifest_and_the_kinds(
    provider: DevFileSecretsProvider,
) -> None:
    description = await connector(endpoint_definition(), provider, Product()).describe()
    mock = {spec.id: spec for spec in (await DefenderEndpointMock().describe()).actions}
    assert [spec.id for spec in description.actions] == [
        "endpoint.isolate",
        "endpoint.release_isolation",
        "endpoint.block_ioc",
    ]
    for spec in description.actions:
        assert spec == mock[spec.id]
    assert description.query_kinds == ["device", "alerts"]
    assert description.product == "Microsoft Defender for Endpoint"


async def test_content_may_only_tighten_a_kind(provider: DevFileSecretsProvider) -> None:
    stricter = endpoint_definition(
        actions={
            "endpoint.isolate": RequestImplementation(
                request="action", risk_class=RiskClass.CRITICAL, blast_radius_limit=2
            )
        },
        queries={},
    )
    (spec,) = (await connector(stricter, provider, Product()).describe()).actions
    assert (spec.risk_class, spec.blast_radius_limit) == (RiskClass.CRITICAL, 2)
    for implementation in (
        RequestImplementation(request="action", risk_class=RiskClass.LOW),
        RequestImplementation(request="action", blast_radius_limit=1000),
        RequestImplementation(request="action", timeout_seconds=600),
    ):
        wider = endpoint_definition(actions={"endpoint.isolate": implementation}, queries={})
        with pytest.raises(BrokerRefusedError) as caught:
            connector(wider, provider, Product())
        assert caught.value.code is BrokerRefusal.DEFINITION_UNSUPPORTED
    assert action_kind("endpoint.isolate").risk_floor is RiskClass.HIGH


@pytest.mark.parametrize(
    "action_id", ["pam.checkout_account", "pim.activate_role", "endpoint.nuke"]
)
def test_tier0_and_unknown_kinds_are_refused(
    provider: DevFileSecretsProvider, action_id: str
) -> None:
    definition = endpoint_definition(
        actions={action_id: RequestImplementation(request="action")}, queries={}
    )
    with pytest.raises(BrokerRefusedError) as caught:
        connector(definition, provider, Product())
    assert caught.value.code is BrokerRefusal.DEFINITION_UNSUPPORTED


def test_query_names_resolve_by_the_definitions_areas() -> None:
    assert resolve_query_kind("device_timeline", frozenset()) is not None
    a_user_of_active_directory_or_entra_id = "user"
    assert resolve_query_kind(a_user_of_active_directory_or_entra_id, frozenset()) is None
    found = resolve_query_kind("user", frozenset({"directory"}))
    assert found is not None
    assert found.id == "directory.user"
    assert resolve_query_kind("no_such_query", frozenset()) is None


def test_tier0_queries_and_ambiguous_names_are_refused(provider: DevFileSecretsProvider) -> None:
    for name in ("accounts", "user"):
        definition = endpoint_definition(actions={}, queries={name: "query"})
        with pytest.raises(BrokerRefusedError) as caught:
            connector(definition, provider, Product())
        assert caught.value.code is BrokerRefusal.DEFINITION_UNSUPPORTED


def test_a_role_needs_its_block(provider: DevFileSecretsProvider) -> None:
    broker = RequestBroker(
        instance("defender-xdr"),
        xdr_definition(),
        provider,
        HttpTransport("http://mock-world", provider, egress=EGRESS),
    )
    with pytest.raises(BrokerRefusedError):
        DeclarativeConnector(xdr_definition(), broker, role=ConnectorRole.CONNECTOR)
    another_definition = xdr_definition(alerts=alerts_request(path=tpl("/x")))
    with pytest.raises(BrokerRefusedError):
        DeclarativeConnector(another_definition, broker)


async def test_a_source_offers_no_action(provider: DevFileSecretsProvider) -> None:
    xdr = connector(xdr_definition(), provider, Product())
    description = await xdr.describe()
    assert (description.actions, description.query_kinds) == ([], [])
    with pytest.raises(BrokerRefusedError) as caught:
        await xdr.query("device", {})
    assert caught.value.code is BrokerRefusal.NOT_OFFERED
    with pytest.raises(BrokerRefusedError) as caught:
        await xdr.fetch_inventory()
    assert caught.value.code is BrokerRefusal.NOT_OFFERED


async def test_inventory_is_mapped(provider: DevFileSecretsProvider) -> None:
    machines = alerts_request(
        name="machines", path=tpl("/machines"), query={"top": tpl("{{ page.size }}")}
    )
    definition = xdr_definition(machines=machines)
    record = {
        "os": "Windows 11",
        "@knots.entity": {
            "entityId": f"device:{ENTITY_KEY}",
            "kind": "device",
            "displayName": "LAPTOP",
        },
    }
    product = Product(httpx.Response(200, json={"value": [record]}))
    (item,) = await connector(definition, provider, product).fetch_inventory()
    assert item.attributes == {"os": "Windows 11"}
    assert dict(product.requests[0].url.params) == {"top": "500"}


async def test_a_record_that_does_not_map_fails_the_call_with_its_field(
    provider: DevFileSecretsProvider,
) -> None:
    for body in ({"value": [{"no": "annotation"}]}, {"value": [{"@knots.event": {"id": "x"}}]}):
        product = Product(httpx.Response(200, json=body))
        with pytest.raises(BrokerResponseError) as caught:
            await connector(xdr_definition(), provider, product).fetch_events(AT)
        assert caught.value.code is BrokerRefusal.RECORD_INVALID


async def test_answers_are_validated_like_today(provider: DevFileSecretsProvider) -> None:
    product = Product(httpx.Response(200, json={"state": "fine"}))
    with pytest.raises(InvalidConnectorResponseError, match="state"):
        await connector(xdr_definition(), provider, product).health()
    product = Product(httpx.Response(200, json={"value": [], "@knots.truncated": 1}))
    with pytest.raises(InvalidConnectorResponseError, match="truncated"):
        await connector(endpoint_definition(), provider, product).query(
            "device", {"deviceId": "device:a"}
        )


async def test_query_params_and_items_are_checked_against_the_kind(
    provider: DevFileSecretsProvider,
) -> None:
    product = Product(httpx.Response(200, json={"value": [{"osPlatform": "Windows"}]}))
    edr = connector(endpoint_definition(), provider, product)
    with pytest.raises(BrokerRefusedError) as caught:
        await edr.query("device", {"deviceId": "not an entity"})
    assert caught.value.code is BrokerRefusal.PARAMS_REFUSED
    assert product.requests == []
    with pytest.raises(BrokerResponseError) as response:
        await edr.query("device", {"deviceId": "device:a"})
    assert response.value.code is BrokerRefusal.RECORD_INVALID
    assert "(id)" in str(response.value)


async def test_a_query_is_cut_at_the_kinds_maximum(provider: DevFileSecretsProvider) -> None:
    items = [{"id": f"a-{n}"} for n in range(205)]
    product = Product(httpx.Response(200, json={"value": items}))
    result = await connector(endpoint_definition(), provider, product).query("alerts", {})
    assert len(result.items) == 200
    assert result.truncated is True


async def test_a_script_never_runs_outside_the_sandbox(provider: DevFileSecretsProvider) -> None:
    script = ScriptImplementation(
        script="connectors/defender-endpoint/actions/endpoint_isolate.py",
        script_sha256="0" * 64,
        uses=("machines_by_name", "machine_isolate"),
    )
    product = Product()
    edr = connector(
        endpoint_definition(actions={"endpoint.isolate": script}, queries={}), provider, product
    )
    with pytest.raises(BrokerRefusedError) as caught:
        await edr.execute(
            "endpoint.isolate",
            IsolateParams(device_ids=["device:a"], comment="c"),
            dry_run=True,
            idempotency_key="k",
        )
    assert caught.value.code is BrokerRefusal.DEFINITION_UNSUPPORTED
    assert product.requests == []


async def test_params_must_be_the_kinds_model(provider: DevFileSecretsProvider) -> None:
    edr = connector(endpoint_definition(), provider, Product())
    wrong = ReleaseParams(device_ids=["device:a"], comment="c")
    with pytest.raises(BrokerRefusedError) as caught:
        await edr.execute("endpoint.isolate", wrong, dry_run=True, idempotency_key="k")
    assert caught.value.code is BrokerRefusal.PARAMS_REFUSED
    with pytest.raises(BrokerRefusedError) as caught:
        await edr.execute("mail.purge", wrong, dry_run=True, idempotency_key="k")
    assert caught.value.code is BrokerRefusal.NOT_OFFERED


async def test_the_unchanged_runner_drives_it(provider: DevFileSecretsProvider) -> None:
    product = Product(
        httpx.Response(200, json={"dryRun": True, "targets": ["ip:203.0.113.47"], "data": {}}),
        httpx.Response(400, json={"error": {"code": "BadRequest"}}),
    )
    registry = ConnectorRegistry(redactor=provider.redactor)
    await registry.register(connector(endpoint_definition(), provider, product))
    spec, runner = registry.runner_for_action("endpoint.block_ioc")
    params = BlockIocParams(indicator_type="IpAddress", value="203.0.113.47", title="C2")
    result = await runner.execute(spec, params, dry_run=True, idempotency_key="k")
    assert result.targets == ["ip:203.0.113.47"]
    with pytest.raises(PermanentConnectorError, match="BadRequest"):
        await runner.execute(spec, params, dry_run=True, idempotency_key="k2")
