"""Acceptance (LV-010): no route is reachable without a token, and a connector token cannot
call ``/_world/*``. One product's token never opens another product."""

import re
from pathlib import Path

import pytest
from fastapi.routing import APIRoute

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connectors_mock.remote.wire import (
    ADMIN_TOKEN_REF,
    PROFILES,
    SCENARIO_TOKEN_REF,
    ProductProfile,
    token_ref,
)
from vibesoar_mockworld.app import PROBES, create_app
from vibesoar_mockworld.settings import MockWorldSettings

from .conftest import serve, tokens

ADMIN_CALLS = [
    ("GET", "/_world/tenants", None),
    ("POST", "/_world/tenants", {}),
    ("DELETE", "/_world/tenants/t-000000000000", None),
    ("POST", "/_world/prod/inject", {"events": [{"product": "portal", "kind": "k"}]}),
    ("POST", "/_world/plant", {"storyId": "selftest", "start": "2026-10-28T10:00:00Z"}),
    ("GET", "/_world/planters", None),
    ("POST", "/_world/reset", {}),
    ("POST", "/_world/prod/native", {"products": ["defender-xdr"]}),
]


LAKEHOUSE_STATEMENT_ID = "00000000-0000-4000-8000-000000000000"
"""A sample statement id of the lakehouse's routes (LY-030)."""


def _concrete(path: str) -> str:
    """A route template with sample values for its parameters."""
    samples = {
        "kind": "device",
        "action_id": "endpoint.isolate",
        "tenant_id": "prod",
        "statement_id": LAKEHOUSE_STATEMENT_ID,
        "chunk_index": "0",
        "job": "knots-bronze-ingest",
        "machine_id": "0" * 40,
    }
    return re.sub(r"\{(\w+)\}", lambda m: samples[m.group(1)], path)


def _routes(provider: DevFileSecretsProvider) -> list[tuple[str, str]]:
    app = create_app(MockWorldSettings(), secrets_provider=provider, admin_secrets=provider)
    found = [
        (method, _concrete(route.path))
        for route in app.routes
        if isinstance(route, APIRoute)
        for method in sorted(route.methods or ())
    ]
    assert len(found) > 70
    return found


async def test_every_route_but_the_probes_needs_a_token(
    provider: DevFileSecretsProvider,
) -> None:
    served = serve(provider)
    async with served.http() as client:
        for method, path in _routes(provider):
            response = await client.request(method, path, json={} if method == "POST" else None)
            if path in PROBES:
                assert response.status_code in {200, 503}, path
                status_only_no_world_data = {"status"}
                assert set(response.json()) == status_only_no_world_data, path
            else:
                assert response.status_code == 401, (method, path)
                assert response.headers["www-authenticate"].startswith("Bearer")
            wrong = await client.request(
                method, path, headers={"Authorization": "Bearer not-a-token"}
            )
            if path not in PROBES:
                assert wrong.status_code == 401, (method, path)


async def test_no_connector_token_opens_the_admin_api(
    provider: DevFileSecretsProvider, secrets_file: Path, admin_file: Path
) -> None:
    """The admin token itself works, and does not open a product."""
    served = serve(provider)
    values = {**tokens(secrets_file), **tokens(admin_file)}
    connector_tokens = {
        ref: v for ref, v in values.items() if ref not in {ADMIN_TOKEN_REF, SCENARIO_TOKEN_REF}
    }
    assert len(connector_tokens) == len({p.connector_id for p in PROFILES})
    async with served.http() as client:
        for value in connector_tokens.values():
            for method, path, body in ADMIN_CALLS:
                response = await client.request(
                    method, path, json=body, headers={"Authorization": f"Bearer {value}"}
                )
                assert response.status_code == 401, (method, path)
        admin = {"Authorization": f"Bearer {values[ADMIN_TOKEN_REF]}"}
        assert (await client.get("/_world/tenants", headers=admin)).status_code == 200
        assert (await client.get("/mde/api/health", headers=admin)).status_code == 401


@pytest.mark.parametrize("profile", PROFILES, ids=lambda p: f"{p.role}-{p.connector_id}")
async def test_each_product_takes_only_its_own_token(
    provider: DevFileSecretsProvider, secrets_file: Path, profile: ProductProfile
) -> None:
    served = serve(provider)
    values = tokens(secrets_file)
    own = token_ref(profile.connector_id)
    async with served.http() as client:
        for ref, value in values.items():
            headers = {"Authorization": f"Bearer {value}"}
            response = await client.get(profile.health_path, headers=headers)
            assert response.status_code == (200 if ref == own else 401), ref


async def test_a_token_missing_from_the_provider_refuses_the_call(tmp_path: Path) -> None:
    provider = DevFileSecretsProvider(tmp_path / "empty.json")
    served = serve(provider)
    async with served.http() as client:
        response = await client.get("/mde/api/health", headers={"Authorization": "Bearer x"})
        assert response.status_code == 401
        ready = await client.get("/readyz")
        assert ready.status_code == 503
        assert ready.json() == {"status": "admin_token_missing"}
        assert (await client.get("/healthz")).json() == {"status": "ok"}


async def test_unknown_paths_are_404_without_a_token_check(
    provider: DevFileSecretsProvider,
) -> None:
    served = serve(provider)
    async with served.http() as client:
        for path in ("/", "/docs", "/openapi.json", "/mde", "/_world"):
            assert (await client.get(path)).status_code == 404, path
