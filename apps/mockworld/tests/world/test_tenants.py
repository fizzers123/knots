"""LR-6: tokens are bound to tenants, and the admin token has a file of its own.

Regression tests from the review's proof of concept (``mockworld/test_lr_tenants.py``):
before the fix the defender-xdr connector token plus ``X-Mock-World-Tenant`` read a TEST
tenant's alert (200), and the admin token sat in the connectors' secrets file.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connectors_mock.devsecrets import ensure_dev_secrets
from vibesoar_connectors_mock.remote import WorldAdmin
from vibesoar_connectors_mock.remote.wire import (
    ADMIN_TOKEN_REF,
    SCENARIO_TOKEN_REF,
    TENANT_HEADER,
    InjectEvent,
    token_ref,
)
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.settings import MockWorldSettings

from .conftest import BASE_URL, NO_RETRIES, Served, serve, tokens

ALERTS = "/graph/defender-xdr/v1.0/security/alerts_v2"
SINCE = {"since": "2026-01-01T00:00:00Z"}
AT = datetime(2026, 10, 30, tzinfo=UTC)


def _bearer(value: str, tenant: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {value}"}
    if tenant is not None:
        headers[TENANT_HEADER] = tenant
    return headers


async def _tenant_with_alert(served: Served) -> str:
    tenant = await served.admin.create_tenant()
    event = InjectEvent(
        product="defender-xdr", kind="alert", payload={"id": "t-only", "title": "x"}, at=AT
    )
    await served.admin.inject(tenant.tenant_id, [event])
    return tenant.tenant_id


async def _raw_tenant(served: Served, admin_token: str) -> tuple[str, dict[str, str]]:
    """A tenant created over raw HTTP, with the tokens the answer carries."""
    async with served.http() as client:
        created = await client.post("/_world/tenants", json={}, headers=_bearer(admin_token))
    assert created.status_code == 201
    assert created.headers["cache-control"] == "no-store"
    body = created.json()
    found = body["tokens"]
    assert isinstance(found, dict)
    return str(body["tenantId"]), {str(k): str(v) for k, v in found.items()}


async def test_a_connector_token_does_not_open_a_test_tenant(
    provider: DevFileSecretsProvider, secrets_file: Path
) -> None:
    """The PoC: was ``200 ['t-only']``. The connector token still opens PROD, where the
    tenant's alert is not; the creating client reads its tenant with the tenant's own
    tokens."""
    served = serve(provider)
    tenant = await _tenant_with_alert(served)
    xdr = tokens(secrets_file)[token_ref("defender-xdr")]
    async with served.http() as client:
        response = await client.get(ALERTS, params=SINCE, headers=_bearer(xdr, tenant))
        assert response.status_code == 401
        assert "t-only" not in response.text
        prod = await client.get(ALERTS, params=SINCE, headers=_bearer(xdr))
        assert prod.status_code == 200
        assert "t-only" not in prod.text
    found = await served.admin.sources(tenant).get("defender-xdr").fetch_events(AT)
    assert [e.payload.get("id") for e in found] == ["t-only"]


async def test_tenant_tokens_open_their_tenant_and_product_only(
    provider: DevFileSecretsProvider, admin_file: Path
) -> None:
    """The tokens are handed out once: the tenant list never carries them. A repeated or
    invalid tenant header is refused before any token check, and deleting the tenant
    retires its tokens."""
    served = serve(provider)
    admin_token = tokens(admin_file)[ADMIN_TOKEN_REF]
    first, first_tokens = await _raw_tenant(served, admin_token)
    second, second_tokens = await _raw_tenant(served, admin_token)
    assert set(first_tokens) >= {"defender-xdr", "defender-endpoint", "sentinel"}
    assert not set(first_tokens.values()) & set(second_tokens.values())
    own = first_tokens["defender-xdr"]
    async with served.http() as client:
        assert (
            await client.get(ALERTS, params=SINCE, headers=_bearer(own, first))
        ).status_code == 200
        on_another_tenant = _bearer(own, second)
        on_prod = (_bearer(own), _bearer(own, "prod"))
        another_products_token = _bearer(first_tokens["sentinel"], first)
        the_admin_token_opens_no_product = _bearer(admin_token, first)
        for headers in (
            on_another_tenant,
            *on_prod,
            another_products_token,
            the_admin_token_opens_no_product,
        ):
            assert (await client.get(ALERTS, params=SINCE, headers=headers)).status_code == 401
        listed = await client.get("/_world/tenants", headers=_bearer(admin_token))
        assert own not in listed.text
        assert "tokens" not in listed.text
        repeated = httpx.Headers(
            [("Authorization", f"Bearer {own}"), (TENANT_HEADER, first), (TENANT_HEADER, "prod")]
        )
        twice = await client.get(ALERTS, params=SINCE, headers=repeated)
        assert twice.status_code == 400
    async with served.http() as client:
        await client.delete(f"/_world/tenants/{first}", headers=_bearer(admin_token))
        gone = await client.get(ALERTS, params=SINCE, headers=_bearer(own, first))
        assert gone.status_code == 401


async def test_the_scenario_token_reaches_only_its_own_test_tenants(
    provider: DevFileSecretsProvider, secrets_file: Path, admin_file: Path
) -> None:
    """The admin's tenant is not the scenario's: as if it did not exist. Its own tenant it
    creates, injects into, reads with the tenant tokens and deletes."""
    served = serve(provider)
    scenario = tokens(secrets_file)[SCENARIO_TOKEN_REF]
    admins_tenant = await _tenant_with_alert(served)
    event = {"events": [{"product": "defender-xdr", "kind": "alert", "payload": {"id": "s"}}]}
    async with served.http() as client:
        refused = [
            ("GET", "/_world/tenants", None),
            ("POST", "/_world/prod/inject", event),
            ("POST", "/_world/reset", {}),
            ("POST", "/_world/plant", {"storyId": "selftest", "start": AT.isoformat()}),
            ("GET", "/_world/planters", None),
            ("DELETE", "/_world/tenants/prod", None),
        ]
        for method, path, body in refused:
            response = await client.request(method, path, json=body, headers=_bearer(scenario))
            assert response.status_code == 403, (method, path)
        foreign = await client.post(
            f"/_world/{admins_tenant}/inject", json=event, headers=_bearer(scenario)
        )
        assert foreign.status_code == 404
        kept = await client.delete(f"/_world/tenants/{admins_tenant}", headers=_bearer(scenario))
        assert kept.status_code == 404
        assert served.worlds.peek(admins_tenant) is not None
    client_admin = WorldAdmin(
        BASE_URL,
        provider,
        token_ref=SCENARIO_TOKEN_REF,
        policy=NO_RETRIES,
        transport=served.asgi,
    )
    tenant = await client_admin.create_tenant(label="scenario")
    await client_admin.inject(
        tenant.tenant_id, [InjectEvent(product="defender-xdr", kind="alert", payload={}, at=AT)]
    )
    assert await client_admin.sources(tenant.tenant_id).get("defender-xdr").fetch_events(AT)
    await client_admin.delete_tenant(tenant.tenant_id)
    assert served.worlds.peek(tenant.tenant_id) is None
    await client_admin.aclose()


def test_the_admin_token_is_not_in_the_connectors_file(
    secrets_file: Path, admin_file: Path
) -> None:
    """The PoC's second half: was ``True`` (one file for everything)."""
    connectors = tokens(secrets_file)
    assert ADMIN_TOKEN_REF not in connectors
    assert token_ref("defender-xdr") in connectors
    assert set(tokens(admin_file)) == {ADMIN_TOKEN_REF}


async def test_readyz_refuses_a_misplaced_admin_token(tmp_path: Path) -> None:
    """The misplaced copy opens nothing: only the admin file's token is the admin's."""
    connectors = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(connectors)
    values = json.loads(connectors.read_text())
    values[ADMIN_TOKEN_REF] = "misplaced-" + "a" * 32
    connectors.write_text(json.dumps(values))
    admin = tmp_path / "admin.json"
    admin.write_text(json.dumps({ADMIN_TOKEN_REF: "admin-" + "b" * 36}))
    app = create_app(
        MockWorldSettings(),
        secrets_provider=DevFileSecretsProvider(connectors),
        admin_secrets=DevFileSecretsProvider(admin),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as c:
        ready = await c.get("/readyz")
        assert ready.status_code == 503
        assert ready.json() == {"status": "admin_token_misplaced"}
        listed = await c.get("/_world/tenants", headers=_bearer(values[ADMIN_TOKEN_REF]))
        assert listed.status_code == 401
