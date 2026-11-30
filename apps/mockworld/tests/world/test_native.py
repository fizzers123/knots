"""CN-031: the products' own shapes and the native switch.

- Defender XDR's Graph alerts (``$filter``/``$orderby``/``$top``/``$skiptoken``): the
  product's records without the annotation, each alert id once, stable next links;
- the native switch: in a native tenant the annotated shape lists the same alerts, so
  version 1 and version 2 of the ``defender-xdr`` definition read equal events (the read
  shadow of K16), through the very broker KNOTS uses; a tenant that is not native answers
  the annotated shape exactly as before;
- Defender for Endpoint's machines by name and the isolation of one machine by its id, on
  the same mock state as the action route;
- who may switch a tenant: the admin token anywhere, the scenario token on its own tenants.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import httpx
import pytest

from vibesoar_connector_sdk import (
    ConnectorEvent,
    DevFileSecretsProvider,
    ExecutionResult,
)
from vibesoar_connector_sdk.broker import (
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    RequestBroker,
)
from vibesoar_connector_sdk.content import read_directory
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_connectors_mock import build_suite, demo
from vibesoar_connectors_mock.remote.wire import (
    ADMIN_TOKEN_REF,
    EVENT_ANNOTATION,
    PROD_TENANT,
    SCENARIO_TOKEN_REF,
    TENANT_HEADER,
    event_record,
    token_ref,
)
from vibesoar_connectors_mock.sources import SourceSuite, build_sources
from vibesoar_contracts.connector_content import ConnectorRole
from vibesoar_mockworld.native import graph_alerts
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import Worlds, build_world

from .conftest import BASE_URL, Served, WorldProviders, serve, tokens

ROOT = Path(__file__).resolve().parents[4]
ALERTS = "/graph/defender-xdr/v1.0/security/alerts_v2"
MACHINES = "/mde/api/machines"
START = datetime(2026, 10, 27, 7, tzinfo=UTC)
LAPTOP_DNS = demo.LAPTOP_FQDN
REIMAGED_ID = "7d3b5f9a1c2e4068b3d5f7a9c1e3052b4d6f8a07"


def _headers(token: str, tenant: str | None = None) -> dict[str, str]:
    found = {"Authorization": f"Bearer {token}"}
    if tenant is not None:
        found[TENANT_HEADER] = tenant
    return found


def _generated() -> SourceSuite:
    """Three hours of the bank's rhythm, malformed records and resends included."""
    return build_sources(now=lambda: START + timedelta(hours=3), scheduled_outages=False)


def _since(at: datetime) -> str:
    return f"createdDateTime ge {at.astimezone(UTC).isoformat().replace('+00:00', 'Z')}"


async def _xdr(served: Served, params: dict[str, str], token: str) -> httpx.Response:
    async with served.http() as client:
        return await client.get(ALERTS, params=params, headers=_headers(token))


def _broker(served: Served, provider: DevFileSecretsProvider, folder: Path) -> RequestBroker:
    compiled = read_directory(folder).compile().compiled
    instance = ConnectorInstance(
        connector_id=compiled.id,
        base_url=BASE_URL,
        attributes={"tenant": PROD_TENANT},
        secret_refs={compiled.auth.slot: token_ref(compiled.id)},
    )
    http = HttpTransport(
        BASE_URL,
        provider,
        service="mock-world",
        policy=HttpPolicy(max_retries=0, timeout_seconds=30),
        transport=served.asgi,
        egress=EgressPolicy(["mock-world"]),
    )
    return RequestBroker(instance, compiled, provider, http)


def _source(served: Served, provider: DevFileSecretsProvider, folder: Path) -> DeclarativeConnector:
    broker = _broker(served, provider, folder)
    return DeclarativeConnector(broker.compiled, broker, role=ConnectorRole.SOURCE)


V1 = ROOT / "connectors" / "defender-xdr"
V2 = ROOT / "scripts" / "demo_connectors" / "defender-xdr"


async def test_graph_alerts_are_the_records_without_the_annotation_each_id_once(
    provider: DevFileSecretsProvider, secrets_file: Path
) -> None:
    """A collector sends a record again (as the sources' resends do): it is the same Graph
    alert. Every record is the product's own, with its id and time."""
    sources = _generated()
    served = serve(provider, sources=sources)
    token = tokens(secrets_file)[token_ref("defender-xdr")]
    first = (await sources.defender_xdr.fetch_events(START))[0]
    sources.defender_xdr.publish(
        first.kind,
        dict(first.payload),
        at=first.occurred_at + timedelta(minutes=5),
        event_id=f"{first.id}-r",
    )
    events = await sources.defender_xdr.fetch_events(START)
    response = await _xdr(served, {"$filter": _since(START), "$top": "500"}, token)
    assert response.status_code == 200
    body = response.json()
    records = body["value"]
    assert all(EVENT_ANNOTATION not in r for r in records)
    ids = [r["id"] for r in records]
    assert len(ids) == len(set(ids))
    originals = [e for e in events if e.id != f"{first.id}-r"]
    assert len(originals) == len(events) - 1
    assert len(records) == len({graph.id for graph in graph_alerts(originals)})
    by_payload = {e.payload.get("id"): e for e in originals if isinstance(e.payload.get("id"), str)}
    for record in records:
        source = by_payload.get(record["id"])
        if source is not None and "createdDateTime" in source.payload:
            assert record == dict(source.payload)
    times = [datetime.fromisoformat(r["createdDateTime"]) for r in records]
    assert times == sorted(times)


async def test_graph_alerts_page_with_a_skiptoken_and_the_pages_never_shift(
    provider: DevFileSecretsProvider, secrets_file: Path
) -> None:
    """An alert published after the first page is not part of this listing."""
    sources = _generated()
    served = serve(provider, sources=sources)
    token = tokens(secrets_file)[token_ref("defender-xdr")]
    whole = (await _xdr(served, {"$filter": _since(START), "$top": "500"}, token)).json()["value"]
    params = {"$filter": _since(START), "$orderby": "createdDateTime asc", "$top": "7"}
    first = (await _xdr(served, params, token)).json()
    link = first["@odata.nextLink"]
    parts = urlsplit(link)
    assert parts.path == ALERTS
    query = dict(parse_qsl(parts.query))
    assert set(query) == {"$filter", "$orderby", "$top", "$skiptoken"}
    sources.defender_xdr.publish(
        "alert",
        {"id": "da-late", "title": "Late", "severity": "low"},
        at=START + timedelta(hours=2, minutes=59),
    )
    collected = list(first["value"])
    while True:
        page = (await _xdr(served, query, token)).json()
        collected += page["value"]
        nxt = page.get("@odata.nextLink")
        if nxt is None:
            break
        query = dict(parse_qsl(urlsplit(nxt).query))
    assert [r["id"] for r in collected] == [r["id"] for r in whole]


@pytest.mark.parametrize(
    ("params", "word"),
    [
        ({"$top": "5"}, "$filter"),
        ({"$filter": "severity eq 'high'"}, "$filter"),
        ({"$filter": "createdDateTime ge yesterday"}, "$filter"),
        ({"$filter": _since(START), "$orderby": "createdDateTime desc"}, "$orderby"),
        ({"$filter": _since(START), "$skiptoken": "abc"}, "$skiptoken"),
    ],
)
async def test_unsupported_graph_options_are_refused(
    provider: DevFileSecretsProvider, params: dict[str, str], word: str, secrets_file: Path
) -> None:
    served = serve(provider)
    token = tokens(secrets_file)[token_ref("defender-xdr")]
    response = await _xdr(served, params, token)
    assert response.status_code == 400
    assert word in response.json()["error"]["message"]


async def test_an_injected_alert_without_id_or_time_gets_the_event_s(
    provider: DevFileSecretsProvider, secrets_file: Path
) -> None:
    sources = build_sources(generate=False)
    served = serve(provider, sources=sources)
    token = tokens(secrets_file)[token_ref("defender-xdr")]
    at = START + timedelta(minutes=5)
    sources.defender_xdr.publish(
        "alert", {"title": "Synthetic", "severity": "high"}, at=at, event_id="xdr-test-1"
    )
    sources.defender_xdr.publish("not_an_alert", {"x": 1}, at=at, event_id="xdr-test-2")
    records = (await _xdr(served, {"$filter": _since(START)}, token)).json()["value"]
    assert records == [
        {
            "title": "Synthetic",
            "severity": "high",
            "id": "xdr-test-1",
            "createdDateTime": "2026-10-27T07:05:00Z",
        }
    ]


async def test_a_tenant_that_is_not_native_answers_the_annotated_shape_as_before(
    provider: DevFileSecretsProvider, secrets_file: Path
) -> None:
    sources = _generated()
    served = serve(provider, sources=sources)
    token = tokens(secrets_file)[token_ref("defender-xdr")]
    since = START.isoformat()
    async with served.http() as client:
        response = await client.get(
            ALERTS, params={"since": since, "top": "500"}, headers=_headers(token)
        )
        missing = await client.get(ALERTS, headers=_headers(token))
    events = await sources.defender_xdr.fetch_events(START)
    assert response.json()["value"] == [event_record(e) for e in events[:500]]
    assert missing.status_code == 400
    assert missing.json()["error"]["message"] == "HTTP 400 Bad Request: query.since: Field required"


async def test_in_a_native_tenant_both_versions_read_the_same_events(
    provider: WorldProviders, admin_file: Path
) -> None:
    """Not native, the versions disagree (the annotation names entities, ids differ); native,
    they read the same ids, kinds, times, entities and payloads; switched back, the annotated
    shape is the mock's own again."""
    sources = _generated()
    served = serve(provider, sources=sources)
    v1 = _source(served, provider, V1)
    v2 = _source(served, provider, V2)
    before_v1, before_v2 = await v1.fetch_events(START), await v2.fetch_events(START)
    assert {e.id for e in before_v1} != {e.id for e in before_v2}
    admin = tokens(admin_file)[ADMIN_TOKEN_REF]
    async with served.http() as client:
        switched = await client.post(
            "/_world/prod/native", json={"products": ["defender-xdr"]}, headers=_headers(admin)
        )
    assert switched.status_code == 200
    assert switched.json()["native"] == ["defender-xdr"]
    first: list[ConnectorEvent] = await v1.fetch_events(START)
    second: list[ConnectorEvent] = await v2.fetch_events(START)
    assert len(first) > 50
    assert first == second
    assert all(e.entity_ids == [] and e.kind == "alert" for e in first)
    assert {e.id for e in second} == {e.id for e in before_v2}
    async with served.http() as client:
        await client.post("/_world/prod/native", json={"products": []}, headers=_headers(admin))
    assert await v1.fetch_events(START) == before_v1


async def test_who_may_switch_a_tenant(
    provider: WorldProviders, secrets_file: Path, admin_file: Path
) -> None:
    served = serve(provider)
    values = tokens(secrets_file)
    scenario = values[SCENARIO_TOKEN_REF]
    body = {"products": ["defender-xdr"]}
    async with served.http() as client:
        created = await client.post(
            "/_world/tenants",
            json={"baseline": "inventory", "native": ["defender-xdr"]},
            headers=_headers(scenario),
        )
        assert created.status_code == 201
        assert created.json()["native"] == ["defender-xdr"]
        own = created.json()["tenantId"]
        assert (
            await client.post(
                f"/_world/{own}/native", json={"products": []}, headers=_headers(scenario)
            )
        ).json()["native"] == []
        prod = await client.post("/_world/prod/native", json=body, headers=_headers(scenario))
        assert prod.status_code == 403
        connector = await client.post(
            "/_world/prod/native", json=body, headers=_headers(values[token_ref("defender-xdr")])
        )
        assert connector.status_code == 401
        twice = await client.post(
            "/_world/prod/native",
            json={"products": ["defender-xdr", "defender-xdr"]},
            headers=_headers(tokens(admin_file)[ADMIN_TOKEN_REF]),
        )
        assert twice.status_code == 400
        unknown = await client.post(
            "/_world/prod/native",
            json={"products": ["sentinel"]},
            headers=_headers(tokens(admin_file)[ADMIN_TOKEN_REF]),
        )
        assert unknown.status_code == 400
    assert served.worlds.prod.native == frozenset()


def test_prod_is_native_as_configured_and_a_reset_keeps_the_configured_default() -> None:
    worlds = Worlds(build_world(PROD_TENANT, "inventory", "off", native=["defender-xdr"]))
    assert worlds.prod.info().native == ["defender-xdr"]
    assert worlds.reset("inventory", "off").native == frozenset()
    assert worlds.create("inventory", "off").native == frozenset()
    settings = MockWorldSettings(native=["defender-xdr"])
    assert settings.native == ["defender-xdr"]


async def _machines(
    served: Served, token: str, name: str, tenant: str | None = None
) -> httpx.Response:
    async with served.http() as client:
        return await client.get(
            MACHINES,
            params={"$filter": f"computerDnsName eq '{name}'", "$top": "2"},
            headers=_headers(token, tenant),
        )


@pytest.mark.parametrize("name", ["laptop-zh-0412", "LAPTOP-ZH-0412", LAPTOP_DNS])
async def test_machines_by_name(
    provider: DevFileSecretsProvider, name: str, secrets_file: Path
) -> None:
    """Quotes are escaped as OData does; a different filter is refused."""
    served = serve(provider)
    token = tokens(secrets_file)[token_ref("defender-endpoint")]
    records = (await _machines(served, token, name)).json()["value"]
    assert [r["id"] for r in records] == [demo.LAPTOP_MDE_ID]
    assert records[0]["computerDnsName"] == LAPTOP_DNS
    assert all("@knots.entity" not in r and "aliases" not in r for r in records)
    assert (await _machines(served, token, "laptop-zh-9999")).json()["value"] == []
    assert (await _machines(served, token, "o''brien")).json()["value"] == []
    async with served.http() as client:
        refused = await client.get(
            MACHINES, params={"$filter": "osPlatform eq 'Linux'"}, headers=_headers(token)
        )
        annotated = await client.get(MACHINES, params={"top": "50"}, headers=_headers(token))
    assert refused.status_code == 400
    assert all("@knots.entity" in r for r in annotated.json()["value"])


async def test_a_reimaged_machine_answers_the_name_twice(
    provider: WorldProviders, secrets_file: Path, admin_file: Path
) -> None:
    """No action reaches the old record."""
    suite = build_suite()
    served = serve(provider, suite=suite)
    token = tokens(secrets_file)[token_ref("defender-endpoint")]
    admin = tokens(admin_file)[ADMIN_TOKEN_REF]
    reimaged = {"id": REIMAGED_ID, "computerDnsName": LAPTOP_DNS, "osPlatform": "Windows11"}
    async with served.http() as client:
        injected = await client.post(
            "/_world/prod/inject",
            json={
                "events": [
                    {
                        "product": "defender-endpoint",
                        "kind": "machine_onboarded",
                        "payload": reimaged,
                    }
                ]
            },
            headers=_headers(admin),
        )
    assert injected.status_code == 200
    records = (await _machines(served, token, "laptop-zh-0412")).json()["value"]
    assert [(r["id"], r["healthStatus"]) for r in records] == [
        (demo.LAPTOP_MDE_ID, "Active"),
        (REIMAGED_ID, "Inactive"),
    ]
    async with served.http() as client:
        stale = await client.post(
            f"{MACHINES}/{REIMAGED_ID}/isolate",
            json={"Comment": "Contain", "IsolationType": "Full"},
            headers=_headers(token),
        )
    assert stale.status_code == 404
    assert suite.defender_endpoint.isolated == {}


async def test_isolate_one_machine_by_id_on_the_same_mock(
    provider: DevFileSecretsProvider, secrets_file: Path
) -> None:
    """The product has no idempotency key: isolating a machine isolated already changes
    nothing."""
    suite = build_suite()
    served = serve(provider, suite=suite)
    token = tokens(secrets_file)[token_ref("defender-endpoint")]
    path = f"{MACHINES}/{demo.LAPTOP_MDE_ID}/isolate"
    body = {"Comment": "Contain SEC-INC-48213", "IsolationType": "Selective"}
    async with served.http() as client:
        first = await client.post(path, json=body, headers=_headers(token))
        again = await client.post(path, json=body, headers=_headers(token))
        unknown = await client.post(
            f"{MACHINES}/{'0' * 40}/isolate", json=body, headers=_headers(token)
        )
        extra = await client.post(path, json={**body, "Other": 1}, headers=_headers(token))
        short = await client.post(f"{MACHINES}/abc/isolate", json=body, headers=_headers(token))
    assert first.status_code == 201
    action = first.json()
    assert (action["type"], action["machineId"]) == ("Isolate", demo.LAPTOP_MDE_ID)
    assert suite.defender_endpoint.isolated == {demo.LAPTOP: "Selective"}
    assert len(suite.defender_endpoint.machine_actions) == 1
    assert again.status_code == 201
    assert again.json()["id"] == action["id"]
    assert len(suite.defender_endpoint.machine_actions) == 1
    assert (unknown.status_code, extra.status_code, short.status_code) == (404, 400, 400)


async def test_the_isolation_route_and_the_action_route_share_the_mock(
    provider: DevFileSecretsProvider, secrets_file: Path
) -> None:
    suite = build_suite()
    served = serve(provider, suite=suite)
    token = tokens(secrets_file)[token_ref("defender-endpoint")]
    remote = served.suite.get("defender-endpoint")
    params = IsolateParams(device_ids=[demo.LAPTOP_2], comment="Contain", isolation_type="Full")
    done = await remote.execute("endpoint.isolate", params, dry_run=False, idempotency_key="k-1")
    assert isinstance(done, ExecutionResult)
    async with served.http() as client:
        again = await client.post(
            f"{MACHINES}/{demo.LAPTOP_2_MDE_ID}/isolate",
            json={"Comment": "Contain", "IsolationType": "Full"},
            headers=_headers(token),
        )
    assert again.status_code == 201
    assert len(suite.defender_endpoint.machine_actions) == 1
    assert set(suite.defender_endpoint.isolated) == {demo.LAPTOP_2}
