"""Request and response limits, validation and the health probes."""

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vibesoar_connector_sdk import DevFileSecretsProvider, PermanentConnectorError
from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.remote.wire import (
    ADMIN_TOKEN_REF,
    MAX_PAGE_SIZE,
    connector_profile,
    token_ref,
)
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_mockworld.settings import MockWorldSettings

from .conftest import serve, tokens
from .reference_client import RemoteConnector


def _auth(secrets_file: Path, ref: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tokens(secrets_file)[ref]}"}


async def test_bodies_are_limited(provider: DevFileSecretsProvider, admin_file: Path) -> None:
    served = serve(provider, settings=MockWorldSettings(max_body_bytes=2048))
    headers = _auth(admin_file, ADMIN_TOKEN_REF)
    async with served.http() as client:
        big = {"events": [{"product": "portal", "kind": "k", "payload": {"x": "y" * 4096}}]}
        response = await client.post("/_world/prod/inject", json=big, headers=headers)
        assert response.status_code == 413

        async def chunked_without_content_length() -> AsyncIterator[bytes]:
            yield b"{}"

        streamed = await client.post(
            "/_world/reset", content=chunked_without_content_length(), headers=headers
        )
        assert streamed.status_code == 411


async def test_pages_are_capped(provider: DevFileSecretsProvider, secrets_file: Path) -> None:
    now = datetime(2026, 10, 28, 10, 0, tzinfo=UTC)
    served = serve(
        provider,
        sources=build_sources(now=lambda: now),
        settings=MockWorldSettings(page_size=25),
    )
    async with served.http() as client:
        response = await client.get(
            "/fortianalyzer/api/v2/logview/alerts",
            params={"since": (now - timedelta(hours=6)).isoformat(), "top": str(MAX_PAGE_SIZE)},
            headers=_auth(secrets_file, token_ref("fortianalyzer")),
        )
        body = response.json()
    assert response.status_code == 200
    assert len(body["results"]) == 25
    fortios_envelope_status = body["status"]
    assert fortios_envelope_status == "success"
    assert body["next"].startswith("/fortianalyzer/api/v2/logview/alerts?")
    found_by_following_the_pages = await served.sources.get("fortianalyzer").fetch_events(
        now - timedelta(hours=6)
    )
    assert len(found_by_following_the_pages) > 25


async def test_invalid_input_is_400_without_the_value(
    provider: DevFileSecretsProvider, secrets_file: Path
) -> None:
    """A client holds tokens only for its own tenants, and the PROD connector token on a
    tenant that does not exist is unauthorized."""
    served = serve(provider)
    async with served.http() as client:
        response = await client.get(
            "/mde/api/alerts",
            params={"since": "not-a-time-SECRETVALUE"},
            headers=_auth(secrets_file, token_ref("defender-endpoint")),
        )
        assert response.status_code == 400
        assert "SECRETVALUE" not in response.text
        bad_tenant = await client.get(
            "/mde/api/health",
            headers={
                **_auth(secrets_file, token_ref("defender-endpoint")),
                "X-Mock-World-Tenant": "NOT valid",
            },
        )
        assert bad_tenant.status_code == 400
    with pytest.raises(ValueError, match="unknown tenant"):
        served.admin.suite("t-unknown")
    prod_token_on_an_unknown_tenant = RemoteConnector(
        connector_profile("tenable"), served.transport, tenant="t-unknown"
    )
    with pytest.raises(PermanentConnectorError, match=r"HTTP 401 \(unauthorized\)"):
        await prod_token_on_an_unknown_tenant.health()


async def test_vendor_envelopes(provider: DevFileSecretsProvider, secrets_file: Path) -> None:
    served = serve(provider, suite=build_suite())
    async with served.http() as client:
        graph = await client.get(
            "/mde/api/machines", headers=_auth(secrets_file, token_ref("defender-endpoint"))
        )
        snow = await client.get(
            "/servicenow/api/now/table/cmdb_ci",
            params={"top": "3"},
            headers=_auth(secrets_file, token_ref("servicenow-cmdb")),
        )
    machine = graph.json()["value"][0]
    assert machine["@knots.entity"]["entityId"].startswith("device:")
    assert "computerDnsName" in machine
    assert len(snow.json()["result"]) == 3
    assert "skip=3" in snow.json()["next"]


async def test_probes(provider: DevFileSecretsProvider) -> None:
    served = serve(provider)
    async with served.http() as client:
        assert (await client.get("/healthz")).json() == {"status": "ok"}
        assert (await client.get("/readyz")).json() == {"status": "ok"}
