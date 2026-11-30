"""The remote clients against a scripted product (``httpx.MockTransport``): the wire format,
next-link checks and the validation of every answer. End to end against the real mock
world: ``apps/mockworld/tests``."""

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from vibesoar_connector_sdk import (
    ConnectorEvent,
    DevFileSecretsProvider,
    InvalidConnectorResponseError,
    InventoryItem,
    NoParams,
)
from vibesoar_connector_sdk.http import HttpPolicy
from vibesoar_connectors_mock import ensure_dev_secrets
from vibesoar_connectors_mock.remote import (
    PROD_TENANT,
    TENANT_HEADER,
    InjectEvent,
    WorldAdmin,
)
from vibesoar_connectors_mock.remote.wire import (
    CONNECTOR_PROFILES,
    EVENT_ANNOTATION,
    ODATA,
    PROFILES,
    SOURCE_PROFILES,
    connector_profile,
    decode_event,
    entity_record,
    event_record,
)
from vibesoar_connectors_mock.sources import SOURCE_IDS
from vibesoar_connectors_mock.suite import MOCK_CLASSES
from vibesoar_contracts.enums import EntityKind

from .reference_client import RemoteConnector, connect_sources, connect_suite, world_transport

AT = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)


@pytest.fixture
def provider(tmp_path: Path) -> DevFileSecretsProvider:
    path = tmp_path / "secrets.json"
    ensure_dev_secrets(path)
    return DevFileSecretsProvider(path)


def _remote(
    provider: DevFileSecretsProvider,
    answer: httpx.Response,
    connector_id: str = "defender-endpoint",
) -> tuple[RemoteConnector, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return answer

    transport = world_transport(
        "http://mock-world",
        provider,
        policy=HttpPolicy(max_retries=0),
        transport=httpx.MockTransport(handler),
    )
    return RemoteConnector(connector_profile(connector_id), transport), seen


def test_every_mock_and_source_has_one_profile_at_a_unique_base() -> None:
    assert sorted(p.connector_id for p in CONNECTOR_PROFILES) == sorted(
        cls.connector_id for cls in MOCK_CLASSES
    )
    assert sorted(p.connector_id for p in SOURCE_PROFILES) == sorted(SOURCE_IDS)
    bases = [p.base for p in PROFILES]
    assert len(set(bases)) == len(bases)
    for one in bases:
        for other in bases:
            assert one == other or not one.startswith(f"{other}/"), (one, other)


def test_records_round_trip_losslessly() -> None:
    event = ConnectorEvent(
        id="e-1",
        kind="alert",
        occurred_at=AT,
        entity_ids=["device:laptop-zh-0001"],
        payload={"id": "x", "nested": {"a": [1, 2.5, None, True]}},
    )
    assert decode_event(event_record(event), service="s") == event
    item = InventoryItem(
        entity_id="device:laptop-zh-0001",
        kind=EntityKind.DEVICE,
        display_name="LAPTOP-ZH-0001",
        attributes={"os": "Windows 11"},
    )
    record = entity_record(item)
    assert record["os"] == "Windows 11"


async def test_requests_carry_tenant_token_and_paging(provider: DevFileSecretsProvider) -> None:
    remote, seen = _remote(provider, httpx.Response(200, json=ODATA.wrap([])))
    assert await remote.fetch_events(AT) == []
    request = seen[0]
    assert request.url.path == "/mde/api/alerts"
    assert request.url.params["since"] == AT.isoformat()
    assert request.url.params["top"] == "500"
    assert request.headers[TENANT_HEADER] == PROD_TENANT
    assert request.headers["authorization"].startswith("Bearer ")


async def test_a_next_link_must_stay_on_the_resource(provider: DevFileSecretsProvider) -> None:
    for link in (
        "http://evil.example/mde/api/alerts?skip=1",
        "/mde/api/machines?skip=1",
        "/mde/api/alerts?skip=1&token=x",
    ):
        remote, _ = _remote(provider, httpx.Response(200, json=ODATA.wrap([], link)))
        with pytest.raises(InvalidConnectorResponseError, match="next link"):
            await remote.fetch_events(AT)


async def test_answers_are_validated(provider: DevFileSecretsProvider) -> None:
    bad_answers = {
        "not the product's envelope": {"results": []},
        "records must be objects": {"value": [1, 2]},
        "no annotation": {"value": [{"no": "annotation"}]},
        "incomplete annotation": {"value": [{EVENT_ANNOTATION: {"id": "x"}}]},
    }
    for body in bad_answers.values():
        remote, _ = _remote(provider, httpx.Response(200, json=body))
        with pytest.raises(InvalidConnectorResponseError):
            await remote.fetch_events(AT)
    remote, _ = _remote(provider, httpx.Response(200, json={"state": "fine"}))
    with pytest.raises(InvalidConnectorResponseError, match="state"):
        await remote.health()
    remote, _ = _remote(provider, httpx.Response(200, json={"value": [], "@knots.truncated": 1}))
    with pytest.raises(InvalidConnectorResponseError, match="truncated"):
        await remote.query("device", {})


async def test_actions_send_the_key_the_model_and_the_dry_run_flag(
    provider: DevFileSecretsProvider,
) -> None:
    answer = httpx.Response(200, json={"dryRun": True, "targets": [], "data": {}})
    remote, seen = _remote(provider, answer, "tenable")
    result = await remote.execute("vuln.start_scan", NoParams(), dry_run=True, idempotency_key="k")
    assert result.dry_run is True
    sent = seen[0]
    assert sent.url.path == "/tenable/actions/vuln.start_scan"
    assert sent.headers["idempotency-key"] == "k"
    assert json.loads(sent.content) == {
        "parameters": {},
        "parametersType": "NoParams",
        "dryRun": True,
    }


async def test_descriptions_are_local_and_match_the_mocks() -> None:
    transport = world_transport("http://127.0.0.1:1", DevFileSecretsProvider(Path("missing")))
    remote = connect_suite(transport)
    for cls, connector in zip(MOCK_CLASSES, remote.all(), strict=True):
        assert await connector.describe() == await cls().describe()
    assert connect_sources(transport).ids() == list(SOURCE_IDS)


def test_tenant_ids_are_checked(provider: DevFileSecretsProvider) -> None:
    transport = world_transport("http://mock-world", provider)
    with pytest.raises(ValueError, match="tenant"):
        RemoteConnector(connector_profile("tenable"), transport, tenant="../prod")
    admin = WorldAdmin("http://mock-world", provider)
    with pytest.raises(ValueError, match="tenant"):
        admin.suite("NOT VALID")


async def test_admin_uses_its_own_token_and_never_retries_a_mutation(
    provider: DevFileSecretsProvider, tmp_path: Path
) -> None:
    """The product's text of a failed call stays behind (LR-11)."""
    path = tmp_path / "secrets.json"
    values = json.loads(path.read_text())
    values["mock-world/admin-token"] = "admin-" + "y" * 30
    path.write_text(json.dumps(values))
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(503, json={"error": {"code": "x", "message": "busy"}})

    admin = WorldAdmin(
        "http://mock-world", DevFileSecretsProvider(path), transport=httpx.MockTransport(handler)
    )
    with pytest.raises(Exception, match=r"HTTP 503 \(x\)") as caught:
        await admin.inject("prod", [InjectEvent(product="portal", kind="k")])
    assert "busy" not in str(caught.value)
    assert len(seen) == 1
    assert seen[0].headers["authorization"] == f"Bearer {values['mock-world/admin-token']}"


def _created(tenant_id: str, token: str) -> httpx.Response:
    return httpx.Response(
        201,
        json={
            "tenantId": tenant_id,
            "kind": "test",
            "baseline": "inventory",
            "signals": "off",
            "label": None,
            "createdAt": AT.isoformat(),
            "tokens": {"tenable": token, "sentinel": token[::-1]},
        },
    )


def _world_provider(tmp_path: Path) -> tuple[DevFileSecretsProvider, dict[str, str]]:
    values = {
        "mock-world/scenario-token": "scenario-" + "s" * 40,
        "mock-world/admin-token": "admin-" + "a" * 40,
    }
    path = tmp_path / "world-secrets.json"
    path.write_text(json.dumps(values))
    return DevFileSecretsProvider(path), values


async def test_tenant_tokens_stay_in_the_client_and_open_only_their_tenant(
    tmp_path: Path,
) -> None:
    """LR-6: the creating client keeps the tenant's tokens and uses them on that tenant
    only; a scenario client never reaches PROD; PROD reads need the connector tokens."""
    token = "tenant-" + "t" * 40
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/_world/tenants":
            return _created("t-0123456789ab", token)
        return httpx.Response(200, json={"state": "ok"})

    provider, values = _world_provider(tmp_path)
    admin = WorldAdmin(
        "http://mock-world", provider, transport=httpx.MockTransport(handler)
    ).for_scenarios()
    info = await admin.create_tenant()
    assert "tokens" not in info.model_dump()
    assert token not in repr(admin.__dict__)
    await admin.suite(info.tenant_id).get("tenable").health()
    sent = seen[-1]
    assert sent.headers["authorization"] == f"Bearer {token}"
    assert sent.headers[TENANT_HEADER] == info.tenant_id
    assert seen[0].headers["authorization"] == f"Bearer {values['mock-world/scenario-token']}"
    with pytest.raises(ValueError, match="never reaches PROD"):
        await admin.inject(PROD_TENANT, [InjectEvent(product="portal", kind="k")])
    with pytest.raises(ValueError, match="connector tokens"):
        admin.suite(PROD_TENANT)
    with pytest.raises(ValueError, match="did not create"):
        admin.sources("t-ffffffffffff")
    with pytest.raises(ValueError, match="admin or the scenario token"):
        WorldAdmin("http://mock-world", provider, token_ref="tenable/api-token")  # noqa: S106 a secret reference, not a password
    await admin.aclose()


async def test_a_tenant_answer_with_bad_tokens_is_refused(tmp_path: Path) -> None:
    provider, _ = _world_provider(tmp_path)
    for tokens in ({"tenable": "short"}, {"no-such-product": "x" * 40}, {}):
        body = _created("t-0123456789ab", "x" * 40)
        payload = json.loads(body.content)
        payload["tokens"] = tokens
        admin = WorldAdmin(
            "http://mock-world",
            provider,
            transport=httpx.MockTransport(lambda _r, p=payload: httpx.Response(201, json=p)),
        )
        with pytest.raises(InvalidConnectorResponseError) as caught:
            await admin.create_tenant()
        assert "short" not in str(caught.value)
