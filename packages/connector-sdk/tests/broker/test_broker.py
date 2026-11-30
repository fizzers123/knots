"""The broker's checks on every call (CG3, CG5 to CG7, CG12 to CG14, K18), with a scripted
product (``httpx.MockTransport``)."""

import json
import logging
import re
from datetime import UTC, datetime

import httpx
import pytest

from vibesoar_connector_sdk import (
    ConnectorError,
    DevFileSecretsProvider,
    NoParams,
    PermanentConnectorError,
)
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    BrokerResponseError,
    Inputs,
    run_marks,
    write_budget,
)
from vibesoar_connector_sdk.kinds import ActionKind, action_kind
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams, ReleaseParams
from vibesoar_connector_sdk.kinds.pam import CheckinParams
from vibesoar_connector_sdk.plan import (
    ForEachImplementation,
    Limits,
    Method,
    Paging,
    PagingStrategy,
    RequestSpec,
    ResponseSpec,
)
from vibesoar_contracts.connector_content import RequestEffect
from vibesoar_contracts.enums import Capability, RiskClass

from .conftest import (
    ENTITY_KEY,
    MDE_BASE,
    ODATA,
    XDR_BASE,
    Product,
    alerts_request,
    broker,
    connector,
    endpoint_definition,
    tpl,
    xdr_definition,
)

AT = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
ACCOUNT = "12_3"
DONE = httpx.Response(200, json={"dryRun": False, "targets": [], "data": {}})


def isolate(*devices: str) -> IsolateParams:
    return IsolateParams(device_ids=list(devices), comment="contain")


def machine(machine_id: str) -> Inputs:
    """A script's inputs for ``machine_isolate``: its params and the declared machine."""
    return Inputs(params={"comment": "contain"}, declared={"machineId": machine_id})


def page(records: list[dict[str, object]], link: str | None = None) -> httpx.Response:
    body: dict[str, object] = {"value": records}
    if link is not None:
        body["@odata.nextLink"] = link
    return httpx.Response(200, json=body)


@pytest.mark.parametrize(
    "link",
    [
        "http://evil.example/graph/defender-xdr/v1.0/security/alerts_v2?skip=1",
        "//evil.example/graph/defender-xdr/v1.0/security/alerts_v2?skip=1",
        pytest.param(
            "https://mock-world/graph/defender-xdr/v1.0/security/alerts_v2?skip=1",
            id="another-scheme",
        ),
        pytest.param(
            "http://mock-world:8443/graph/defender-xdr/v1.0/security/alerts_v2?skip=1",
            id="another-port",
        ),
        pytest.param("/graph/defender-xdr/v1.0/security/incidents?skip=1", id="another-path"),
        "/graph/defender-xdr/v1.0/security/alerts_v2/../admin?skip=1",
        pytest.param(
            "/graph/defender-xdr/v1.0/security/alerts_v2?skip=1&token=x", id="unknown-parameter"
        ),
        "/graph/defender-xdr/v1.0/security/alerts_v2?skip=1#frag",
        "http://user:pw@mock-world/graph/defender-xdr/v1.0/security/alerts_v2?skip=1",
    ],
)
async def test_a_next_link_must_stay_on_the_resource(
    provider: DevFileSecretsProvider, link: str
) -> None:
    product = Product(page([], link))
    with pytest.raises(BrokerResponseError) as caught:
        await connector(xdr_definition(), provider, product).fetch_events(AT)
    assert caught.value.code is BrokerRefusal.NEXT_LINK_REFUSED
    assert "next_link_refused" in str(caught.value)
    assert "evil" not in str(caught.value)
    assert len(product.requests) == 1


async def test_a_good_next_link_is_followed_with_its_kept_keys_only(
    provider: DevFileSecretsProvider,
) -> None:
    product = Product(
        page([], "/graph/defender-xdr/v1.0/security/alerts_v2?since=a&skip=500&top=500"),
        page([], "http://mock-world/graph/defender-xdr/v1.0/security/alerts_v2?skip=1000"),
        page([]),
    )
    await connector(xdr_definition(), provider, product).fetch_events(AT)
    sent = [(r.url.path, dict(r.url.params)) for r in product.requests]
    path = f"{XDR_BASE}/alerts_v2"
    assert sent == [
        (path, {"since": AT.isoformat(), "top": "500"}),
        (path, {"since": "a", "skip": "500", "top": "500"}),
        (path, {"skip": "1000"}),
    ]


async def test_paging_stops_at_max_pages(provider: DevFileSecretsProvider) -> None:
    definition = xdr_definition().model_copy(update={"limits": Limits(max_pages=3)})
    product = Product(page([], "/graph/defender-xdr/v1.0/security/alerts_v2?skip=1"))
    with pytest.raises(BrokerResponseError) as caught:
        await connector(definition, provider, product).fetch_events(AT)
    assert caught.value.code is BrokerRefusal.TOO_MANY_PAGES
    assert len(product.requests) == 3


async def test_skip_top_paging(provider: DevFileSecretsProvider) -> None:
    request = alerts_request(
        paging=Paging(strategy=PagingStrategy.SKIP_TOP, skip_param="skip", top_param="top"),
        query={"since": tpl("{{ cursor.since | iso8601 }}")},
    )
    definition = xdr_definition(alerts=request).model_copy(update={"limits": Limits(page_size=2)})
    record: dict[str, object] = {
        "@knots.event": {"id": "e", "kind": "alert", "occurredAt": AT.isoformat(), "entityIds": []}
    }
    product = Product(page([record, record]), page([record]))
    events = await connector(definition, provider, product).fetch_events(AT)
    assert len(events) == 3
    assert [dict(r.url.params) for r in product.requests] == [
        {"since": AT.isoformat(), "skip": "0", "top": "2"},
        {"since": AT.isoformat(), "skip": "2", "top": "2"},
    ]


async def test_a_redirect_is_not_followed(provider: DevFileSecretsProvider) -> None:
    product = Product(
        httpx.Response(302, headers={"Location": "http://evil.example/steal"}),
        httpx.Response(200, json={"state": "up"}),
    )
    with pytest.raises(PermanentConnectorError) as caught:
        await connector(xdr_definition(), provider, product).health()
    assert "HTTP 302" in str(caught.value)
    assert [r.url.host for r in product.requests] == ["mock-world"]


async def test_envelopes_are_checked(provider: DevFileSecretsProvider) -> None:
    bodies: list[dict[str, object]] = [
        {"results": []},
        {"value": [1, 2]},
        {"value": [], "@odata.nextLink": 5},
    ]
    for body in bodies:
        product = Product(httpx.Response(200, json=body))
        with pytest.raises(BrokerResponseError) as caught:
            await connector(xdr_definition(), provider, product).fetch_events(AT)
        assert caught.value.code is BrokerRefusal.ENVELOPE_INVALID


async def test_a_preview_dry_run_sends_nothing(provider: DevFileSecretsProvider) -> None:
    product = Product(DONE)
    edr = connector(endpoint_definition(), provider, product)
    release = ReleaseParams(device_ids=[f"device:{ENTITY_KEY}"], comment="done")
    result = await edr.execute(
        "endpoint.release_isolation", release, dry_run=True, idempotency_key="k-1"
    )
    assert result.dry_run is True
    assert result.targets == [f"device:{ENTITY_KEY}"]
    assert product.requests == []


async def test_a_native_dry_run_needs_the_purity_proof(provider: DevFileSecretsProvider) -> None:
    """The ``dryRun`` flag in the body is written by the broker, never by content."""
    product = Product(httpx.Response(200, json={"dryRun": True, "targets": [], "data": {}}))
    unproven = connector(endpoint_definition(), provider, product, proven=frozenset({"query"}))
    with pytest.raises(BrokerRefusedError) as caught:
        await unproven.execute(
            "endpoint.isolate", isolate("device:a"), dry_run=True, idempotency_key="k"
        )
    assert caught.value.code is BrokerRefusal.READ_NOT_PROVEN
    assert product.requests == []
    proven = connector(endpoint_definition(), provider, product)
    result = await proven.execute(
        "endpoint.isolate", isolate("device:a"), dry_run=True, idempotency_key="k"
    )
    assert result.dry_run is True
    assert product.bodies()[0] == {
        "parameters": {"deviceIds": ["device:a"], "isolationType": "Full", "comment": "contain"},
        "parametersType": "IsolateParams",
        "dryRun": True,
    }


async def test_a_dry_run_cannot_send_a_write(provider: DevFileSecretsProvider) -> None:
    """A write request of an action without a native dry run is refused in a dry run."""
    product = Product(DONE)
    edr = broker(endpoint_definition(), provider, product, proven=frozenset({"action"}))
    kind = action_kind("endpoint.isolate")
    session = edr.action_session(kind, isolate("device:a"), dry_run=True, idempotency_key="k")
    with pytest.raises(BrokerRefusedError) as caught:
        await session.send("machine_isolate", machine("a" * 40), base_path=MDE_BASE)
    assert caught.value.code is BrokerRefusal.WRITE_IN_READ_MODE
    assert product.requests == []


async def test_a_query_cannot_send_a_write(provider: DevFileSecretsProvider) -> None:
    writes = RequestSpec(
        name="query",
        effect=RequestEffect.WRITE,
        method=Method.POST,
        path=tpl("/query/{{ query.kind | segment }}"),
        body=tpl("{{ params | json }}"),
        response=ResponseSpec(envelope=ODATA),
    )
    product = Product(page([]))
    edr = connector(endpoint_definition(extra={"query": writes}), provider, product)
    with pytest.raises(BrokerRefusedError) as caught:
        await edr.query("device", {"deviceId": "device:a"})
    assert caught.value.code is BrokerRefusal.WRITE_IN_READ_MODE
    assert product.requests == []


async def test_a_non_get_read_needs_the_purity_proof(provider: DevFileSecretsProvider) -> None:
    product = Product(page([]))
    edr = connector(endpoint_definition(), provider, product, proven=frozenset({"action"}))
    with pytest.raises(BrokerRefusedError) as caught:
        await edr.query("device", {"deviceId": "device:a"})
    assert caught.value.code is BrokerRefusal.READ_NOT_PROVEN
    assert product.requests == []


async def test_a_shadow_broker_never_writes(provider: DevFileSecretsProvider) -> None:
    product = Product(DONE)
    shadow = connector(endpoint_definition(), provider, product, read_only=True)
    for dry_run in (False, True):
        with pytest.raises(BrokerRefusedError) as caught:
            await shadow.execute(
                "endpoint.isolate", isolate("device:a"), dry_run=dry_run, idempotency_key="k"
            )
        assert caught.value.code is BrokerRefusal.WRITE_IN_READ_MODE
    assert product.requests == []


async def test_a_testing_run_cannot_write(provider: DevFileSecretsProvider) -> None:
    """A testing run refuses a real write, but a canary's proven native dry run still runs."""
    product = Product(DONE, httpx.Response(200, json={"dryRun": True, "targets": [], "data": {}}))
    edr = connector(endpoint_definition(), provider, product)
    with run_marks(testing=True):
        with pytest.raises(BrokerRefusedError) as caught:
            await edr.execute(
                "endpoint.isolate", isolate("device:a"), dry_run=False, idempotency_key="k"
            )
        assert caught.value.code is BrokerRefusal.TESTING_DRY_RUN_ONLY
        assert product.requests == []
        product.answers = [httpx.Response(200, json={"dryRun": True, "targets": [], "data": {}})]
        result = await edr.execute(
            "endpoint.isolate", isolate("device:a"), dry_run=True, idempotency_key="k"
        )
    assert result.dry_run is True
    assert len(product.requests) == 1


async def test_a_stopped_instance_is_not_called(provider: DevFileSecretsProvider) -> None:
    product = Product(httpx.Response(200, json={"state": "up"}))
    stopped = broker(xdr_definition(), provider, product, enabled=False)
    with pytest.raises(BrokerRefusedError) as caught:
        await stopped.reader().send("health", Inputs(), base_path=XDR_BASE)
    assert caught.value.code is BrokerRefusal.INSTANCE_STOPPED
    assert product.requests == []


async def test_the_write_budget_stops_the_n_plus_first_write(
    provider: DevFileSecretsProvider,
) -> None:
    """Reads are not counted against the budget."""
    product = Product(DONE)
    edr = broker(endpoint_definition(), provider, product)
    params = isolate("device:a", "device:b")
    session = edr.action_session(
        action_kind("endpoint.isolate"), params, dry_run=False, idempotency_key="k"
    )
    assert session.budget == 2
    for machine_id in ("a" * 40, "b" * 40):
        await session.send("machine_isolate", machine(machine_id), base_path=MDE_BASE)
    a_script_looping_over_the_fleet = machine("c" * 40)
    with pytest.raises(BrokerRefusedError) as caught:
        await session.send("machine_isolate", a_script_looping_over_the_fleet, base_path=MDE_BASE)
    assert caught.value.code is BrokerRefusal.WRITE_BUDGET_EXCEEDED
    assert len(product.requests) == 2
    reads = Inputs(declared={"name": "laptop-zh-0412"})
    product.answers = [page([])]
    await session.send("machines_by_name", reads, base_path=MDE_BASE)
    assert session.writes == 2


async def test_for_each_counts_every_item(provider: DevFileSecretsProvider) -> None:
    definition = endpoint_definition(
        actions={
            "endpoint.isolate": ForEachImplementation(
                request="isolate_one", for_each=("params", "deviceIds")
            )
        },
        queries={},
    )
    product = Product(httpx.Response(200, json={}))
    edr = connector(definition, provider, product)
    result = await edr.execute(
        "endpoint.isolate", isolate("device:a", "device:b"), dry_run=False, idempotency_key="k"
    )
    assert result.targets == ["device:a", "device:b"]
    assert [r.url.raw_path.decode() for r in product.requests] == [
        f"{MDE_BASE}/machines/device%3Aa/isolate",
        f"{MDE_BASE}/machines/device%3Ab/isolate",
    ]
    product.requests.clear()
    a_repeated_target_is_one_target = isolate("device:a", "device:a", "device:b")
    with pytest.raises(BrokerRefusedError) as caught:
        await edr.execute(
            "endpoint.isolate",
            a_repeated_target_is_one_target,
            dry_run=False,
            idempotency_key="k2",
        )
    assert caught.value.code is BrokerRefusal.WRITE_BUDGET_EXCEEDED
    assert len(product.requests) == 2


async def test_zero_targets_means_zero_writes(provider: DevFileSecretsProvider) -> None:
    """The rule for kinds whose params name no target (``pam.checkin_account``,
    ``pam.terminate_session``, the PAM ``CheckoutParams``): reads and previews, no write."""
    pam = action_kind("pam.checkin_account")
    assert write_budget(pam, CheckinParams(account_id=ACCOUNT, requested_by="mmuster")) == 0
    kind = ActionKind(
        id="vuln.ping_scanner",
        capability=Capability.DETECTION,
        title="Ping",
        params_model=NoParams,
        risk_floor=RiskClass.LOW,
    )
    assert write_budget(kind, NoParams()) == 0
    product = Product(DONE)
    edr = broker(endpoint_definition(), provider, product, proven=frozenset({"action"}))
    session = edr.action_session(kind, NoParams(), dry_run=False, idempotency_key="k")
    with pytest.raises(BrokerRefusedError) as caught:
        await session.send(
            "action",
            Inputs(params={}, action_id=kind.id, action_params_type="NoParams"),
            base_path=MDE_BASE,
        )
    assert caught.value.code is BrokerRefusal.WRITE_BUDGET_EXCEEDED
    product.answers = [page([])]
    await session.send("machines_by_name", Inputs(declared={"name": "host-1"}), base_path=MDE_BASE)
    assert len(product.requests) == 1


async def test_writes_are_retried_only_with_the_key(provider: DevFileSecretsProvider) -> None:
    """CG6 and CG13: a write whose request has no idempotency key is never retried."""
    unavailable = httpx.Response(503)
    product = Product(unavailable, unavailable, DONE)
    edr = connector(endpoint_definition(), provider, product, retries=2)
    await edr.execute("endpoint.isolate", isolate("device:a"), dry_run=False, idempotency_key="k-9")
    assert len(product.requests) == 3
    assert {r.headers["idempotency-key"] for r in product.requests} == {"k-9"}
    product = Product(unavailable, DONE)
    raw = broker(endpoint_definition(), provider, product, retries=2)
    session = raw.action_session(
        action_kind("endpoint.isolate"), isolate("device:a"), dry_run=False, idempotency_key="k"
    )
    with pytest.raises(Exception, match="HTTP 503"):
        await session.send("machine_isolate", machine("a" * 40), base_path=MDE_BASE)
    assert len(product.requests) == 1
    assert "idempotency-key" not in product.requests[0].headers


async def test_requests_carry_the_tenant_and_the_scheme(provider: DevFileSecretsProvider) -> None:
    product = Product(page([]))
    await connector(xdr_definition(), provider, product).fetch_events(AT)
    sent = product.requests[0]
    assert sent.headers["x-mock-world-tenant"] == "prod"
    assert sent.headers["authorization"].startswith("Bearer ")
    assert json.dumps(dict(sent.url.params)) == json.dumps({"since": AT.isoformat(), "top": "500"})


def test_unknown_requests_and_proofs_are_refused(provider: DevFileSecretsProvider) -> None:
    edr = broker(endpoint_definition(), provider, Product())
    with pytest.raises(BrokerRefusedError) as caught:
        edr.request("nope")
    assert caught.value.code is BrokerRefusal.UNKNOWN_REQUEST
    with pytest.raises(BrokerRefusedError) as caught:
        broker(endpoint_definition(), provider, Product(), proven=frozenset({"nope"}))
    assert caught.value.code is BrokerRefusal.DEFINITION_UNSUPPORTED


async def test_one_log_line_per_call_with_names_and_codes_only(
    provider: DevFileSecretsProvider, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="vibesoar.connector.broker")
    product = Product(
        page([], "/graph/defender-xdr/v1.0/security/alerts_v2?skip=1"),
        page([]),
        httpx.Response(503),
    )
    xdr = connector(xdr_definition(), provider, product)
    await xdr.fetch_events(AT)
    with pytest.raises(ConnectorError):
        await xdr.health()
    lines = [r.getMessage() for r in caplog.records if r.name == "vibesoar.connector.broker"]
    pattern = (
        r"^connector_request connector=defender-xdr request=(alerts|health) effect=read "
        r"outcome=(ok|failed) duration_ms=\d+ code=(-|unavailable)$"
    )
    assert len(lines) == 3
    assert all(re.fullmatch(pattern, line) for line in lines), lines
    assert lines[-1].endswith("code=unavailable")
    for line in lines:
        assert "/graph" not in line
        assert "skip" not in line
        assert AT.isoformat() not in line
        tenant_header_value = "prod"
        assert tenant_header_value not in line
