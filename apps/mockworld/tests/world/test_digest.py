"""CN-022: the digest of a TEST tenant and the faults of its products, both for the
scenario credential alone, on its own tenants, never on PROD; the digest carries no value."""

import json
from pathlib import Path

import httpx
import pytest

from vibesoar_connector_sdk import (
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    DevFileSecretsProvider,
    InvalidConnectorResponseError,
    PermanentConnectorError,
    RateLimitedError,
)
from vibesoar_connector_sdk.http import HttpPolicy
from vibesoar_connectors_mock.remote.admin import FaultMode, TenantDigest, WorldAdmin
from vibesoar_connectors_mock.remote.client import RemoteSuite, connect_suite, world_transport
from vibesoar_connectors_mock.remote.wire import (
    ADMIN_TOKEN_REF,
    SCENARIO_TOKEN_REF,
    TENANT_HEADER,
    token_ref,
)
from vibesoar_mockworld.world import Fault

from .conftest import BASE_URL, NO_RETRIES, Served, serve, tokens

ISOLATE = "/mde/api/actions/endpoint.isolate"
HEALTH = "/mde/api/health"
MARKER = "cn022-marker-7f3a91"
HANG_SECONDS = 2.0
TIMED_CALL = HttpPolicy(max_retries=0, timeout_seconds=0.5)
"""The deadline of the one call that must time out, far below the fault's hang. Every other
call (the set-up, the unaffected product, the answer after the fault) runs on
``NO_RETRIES``: a loaded machine must not turn a set-up call into the timeout under test
(AN-121)."""


def _bearer(value: str, tenant: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {value}"}
    if tenant is not None:
        headers[TENANT_HEADER] = tenant
    return headers


def _scenarios(served: Served, provider: DevFileSecretsProvider) -> WorldAdmin:
    return WorldAdmin(
        BASE_URL,
        provider,
        token_ref=SCENARIO_TOKEN_REF,
        policy=NO_RETRIES,
        transport=served.asgi,
    )


def _timed_suite(served: Served, scenarios: WorldAdmin, tenant: str) -> RemoteSuite:
    """The tenant's products on ``TIMED_CALL``, with the tenant's own tokens."""
    transport = world_transport(
        BASE_URL, scenarios.tenant_secrets(tenant), policy=TIMED_CALL, transport=served.asgi
    )
    return connect_suite(transport, tenant=tenant)


async def _own_tenant(served: Served, scenario_token: str) -> tuple[str, dict[str, str]]:
    async with served.http() as client:
        created = await client.post(
            "/_world/tenants", json={"baseline": "demo"}, headers=_bearer(scenario_token)
        )
    assert created.status_code == 201
    body = created.json()
    return str(body["tenantId"]), {str(k): str(v) for k, v in body["tokens"].items()}


async def test_the_digest_is_for_the_scenario_token_on_its_own_tenants_only(
    provider: DevFileSecretsProvider, secrets_file: Path, admin_file: Path
) -> None:
    """PROD with the scenario token is 403, never a digest of PROD; so is every connector
    token, PROD's and the tenant's own, and the admin token (the scenario credential only).
    No token or a wrong one is 401; a tenant the admin created is not the scenario
    credential's: 404."""
    served = serve(provider)
    values = {**tokens(secrets_file), **tokens(admin_file)}
    scenario, admin = values[SCENARIO_TOKEN_REF], values[ADMIN_TOKEN_REF]
    tenant, tenant_tokens = await _own_tenant(served, scenario)
    async with served.http() as client:
        own = await client.get(f"/_world/tenants/{tenant}/digest", headers=_bearer(scenario))
        assert own.status_code == 200
        assert own.headers["cache-control"] == "no-store"
        assert TenantDigest.model_validate(own.json()).tenant_id == tenant
        prod = await client.get("/_world/tenants/prod/digest", headers=_bearer(scenario))
        assert prod.status_code == 403
        for ref in (token_ref("defender-endpoint"), token_ref("defender-xdr")):
            refused = await client.get(
                f"/_world/tenants/{tenant}/digest", headers=_bearer(values[ref])
            )
            assert refused.status_code == 403, ref
        for value in tenant_tokens.values():
            refused = await client.get(
                f"/_world/tenants/{tenant}/digest", headers=_bearer(value, tenant)
            )
            assert refused.status_code == 403
        assert (
            await client.get(f"/_world/tenants/{tenant}/digest", headers=_bearer(admin))
        ).status_code == 403
        assert (await client.get(f"/_world/tenants/{tenant}/digest")).status_code == 401
        wrong = await client.get(f"/_world/tenants/{tenant}/digest", headers=_bearer("not-a-token"))
        assert wrong.status_code == 401
        other = await client.post("/_world/tenants", json={}, headers=_bearer(admin))
        other_id = other.json()["tenantId"]
        foreign = await client.get(f"/_world/tenants/{other_id}/digest", headers=_bearer(scenario))
        assert foreign.status_code == 404


async def test_the_digest_returns_no_value(
    provider: DevFileSecretsProvider, secrets_file: Path
) -> None:
    served = serve(provider)
    scenario = tokens(secrets_file)[SCENARIO_TOKEN_REF]
    tenant, tenant_tokens = await _own_tenant(served, scenario)
    action = {
        "parameters": {
            "deviceIds": ["device:laptop-zh-0388"],
            "isolationType": "Selective",
            "comment": f"{MARKER} precautionary isolation",
        },
        "parametersType": "IsolateParams",
        "dryRun": False,
    }
    async with served.http() as client:
        before = await client.get(f"/_world/tenants/{tenant}/digest", headers=_bearer(scenario))
        done = await client.post(
            ISOLATE,
            json=action,
            headers={
                **_bearer(tenant_tokens["defender-endpoint"], tenant),
                "Idempotency-Key": "k-1",
            },
        )
        assert done.status_code == 200
        after = await client.get(f"/_world/tenants/{tenant}/digest", headers=_bearer(scenario))
    text = after.text
    assert MARKER not in text
    for value in ("Selective", "precautionary", "computerDnsName", "Succeeded"):
        assert value not in text
    old = TenantDigest.model_validate(before.json())
    new = TenantDigest.model_validate(json.loads(text))
    changed = old.changed(new)
    assert changed
    assert {c.product for c in changed} == {"defender-endpoint"}
    assert all("device:laptop-zh-0388" in c.entity_ids for c in changed)
    for product in new.products:
        for item in product.objects:
            assert set(item.model_dump(by_alias=True)) == {"id", "sha256", "entityIds"}


async def test_a_read_leaves_the_digest_unchanged(
    provider: DevFileSecretsProvider, secrets_file: Path
) -> None:
    served = serve(provider)
    scenarios = _scenarios(served, provider)
    tenant = (await scenarios.create_tenant(baseline="demo")).tenant_id
    before = await scenarios.digest(tenant)
    async with served.http() as client:
        token = scenarios.tenant_secrets(tenant)
        value = (await token.get("defender-endpoint/api-token")).get_secret_value()
        read = await client.post(
            "/mde/api/query/device",
            json={"deviceId": "device:laptop-zh-0412"},
            headers=_bearer(value, tenant),
        )
        assert read.status_code == 200
    assert before.changed(await scenarios.digest(tenant)) == []
    await scenarios.delete_tenant(tenant)


@pytest.mark.parametrize(
    ("mode", "family"),
    [
        ("refused", PermanentConnectorError),
        ("rate_limited", RateLimitedError),
        ("unavailable", ConnectorUnavailableError),
        ("timeout", ConnectorTimeoutError),
        ("malformed", InvalidConnectorResponseError),
    ],
)
async def test_a_fault_fails_the_next_answer_of_one_product_then_it_answers(
    provider: DevFileSecretsProvider, mode: FaultMode, family: type[Exception]
) -> None:
    served = serve(provider)
    scenarios = _scenarios(served, provider)
    tenant = (await scenarios.create_tenant()).tenant_id
    product = scenarios.suite(tenant).get("defender-endpoint")
    unaffected_product = scenarios.suite(tenant).get("fortigate")
    under_test = _timed_suite(served, scenarios, tenant).get("defender-endpoint")
    result = await scenarios.inject_fault(
        tenant, "defender-endpoint", mode, hang_seconds=HANG_SECONDS
    )
    assert (result.mode, result.times) == (mode, 1)
    await unaffected_product.health()
    faulted = under_test if mode == "timeout" else product
    call = faulted.fetch_inventory() if mode == "malformed" else faulted.health()
    with pytest.raises(family):
        await call
    await product.health()


async def test_a_fault_never_reaches_prod_and_none_clears_it(
    provider: DevFileSecretsProvider, secrets_file: Path, admin_file: Path
) -> None:
    """PROD answers normally whatever a tenant's faults are."""
    served = serve(provider)
    values = {**tokens(secrets_file), **tokens(admin_file)}
    scenarios = _scenarios(served, provider)
    tenant = (await scenarios.create_tenant()).tenant_id
    body = {"product": "defender-endpoint", "mode": "unavailable", "times": 3}
    async with served.http() as client:
        prod = await client.post(
            "/_world/prod/faults", json=body, headers=_bearer(values[SCENARIO_TOKEN_REF])
        )
        assert prod.status_code == 403
        admin = await client.post(
            f"/_world/{tenant}/faults", json=body, headers=_bearer(values[ADMIN_TOKEN_REF])
        )
        assert admin.status_code == 403
        connector = await client.post(
            f"/_world/{tenant}/faults",
            json=body,
            headers=_bearer(values[token_ref("defender-endpoint")]),
        )
        assert connector.status_code == 403
        unknown = await client.post(
            f"/_world/{tenant}/faults",
            json={**body, "product": "no-such-product"},
            headers=_bearer(values[SCENARIO_TOKEN_REF]),
        )
        assert unknown.status_code == 422
        await scenarios.inject_fault(tenant, "defender-endpoint", "unavailable", times=3)
        healthy = await client.get(HEALTH, headers=_bearer(values[token_ref("defender-endpoint")]))
        assert healthy.status_code == 200
    cleared = await scenarios.inject_fault(tenant, "defender-endpoint", "none")
    assert cleared.times == 0
    await scenarios.suite(tenant).get("defender-endpoint").health()


def test_a_fault_is_used_up() -> None:
    fault = Fault("refused", 2)
    assert fault.take()
    assert fault.take()
    assert not fault.take()


async def test_the_client_refuses_digests_without_the_scenario_token(
    provider: DevFileSecretsProvider,
) -> None:
    served = serve(provider)
    with pytest.raises(ValueError, match="scenario token"):
        await served.admin.digest("t-000000000001")
    scenarios = _scenarios(served, provider)
    with pytest.raises(ValueError, match="TEST tenant"):
        await scenarios.digest("prod")
    with pytest.raises(ValueError, match="TEST tenant"):
        await scenarios.inject_fault("prod", "defender-endpoint", "refused")
    with pytest.raises(ValueError, match="unknown tenant"):
        scenarios.tenant_secrets("t-000000000001")
    assert isinstance(served.asgi, httpx.ASGITransport)
