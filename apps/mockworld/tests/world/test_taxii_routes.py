"""The TAXII 2.1 servers in the mock world (AN-031): served under ``/taxii`` through the
mock world's guard, tokens bound to tenants and products (LR-6), faults as TAXII errors,
a fresh content on reset and on deletion, and the dev secrets.

The protocol itself is tested on the module (``packages/connectors-mock/tests/test_taxii.py``).
"""

import json
from pathlib import Path

import pytest

from vibesoar_connectors_mock import taxii
from vibesoar_connectors_mock.remote.wire import (
    ADMIN_TOKEN_REF,
    SCENARIO_TOKEN_REF,
    TAXII_CREDENTIALS,
    TENANT_HEADER,
    TenantCreated,
    token_ref,
)
from vibesoar_mockworld.cli import main
from vibesoar_mockworld.settings import MockWorldSettings

from .conftest import Served, WorldProviders, serve, tokens

DISCOVERY = taxii.STANDARD.discovery
FEED = (
    f"{taxii.STANDARD.api_root}collections/"
    f"{taxii.collection_id('standard', taxii.FEED_ALIAS)}/objects/"
)
SIGHTINGS = (
    f"{taxii.STANDARD.api_root}collections/"
    f"{taxii.collection_id('standard', taxii.SIGHTINGS_ALIAS)}/objects/"
)
OPENCTI_FEED = (
    f"{taxii.OPENCTI.api_root}collections/"
    f"{taxii.collection_id('opencti', taxii.FEED_ALIAS)}/objects/"
)
IDENTITY: dict[str, object] = {
    "type": "identity",
    "spec_version": "2.1",
    "id": "identity--5b0f7d6e-2a4c-4e1b-9d3f-8c7a6b5e4d32",
    "created": "2026-11-16T10:00:00.000Z",
    "modified": "2026-11-16T10:00:00.000Z",
    "name": "Fictional poster",
}


def _headers(token: str, tenant: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}", "Accept": taxii.MEDIA_TYPE}
    if tenant is not None:
        headers[TENANT_HEADER] = tenant
    return headers


@pytest.fixture
def taxii_file(secrets_file: Path) -> Path:
    taxii.ensure_secrets(secrets_file)
    return secrets_file


@pytest.fixture
def served(provider: WorldProviders, taxii_file: Path) -> Served:
    return serve(provider)


async def _scenario_tenant(served: Served, scenario: str) -> str:
    async with served.http() as client:
        made = await client.post(
            "/_world/tenants", json={}, headers={"Authorization": f"Bearer {scenario}"}
        )
    assert made.status_code == 201
    return str(made.json()["tenantId"])


async def test_prod_serves_both_servers_with_the_dev_secrets(
    served: Served, taxii_file: Path
) -> None:
    reader = tokens(taxii_file)[taxii.READER_REF]
    async with served.http() as client:
        found = await client.get(DISCOVERY, headers=_headers(reader))
        assert found.status_code == 200
        assert found.headers["content-type"] == taxii.MEDIA_TYPE
        assert found.json()["default"] == taxii.STANDARD.api_root
        page = await client.get(FEED, params={"limit": "3"}, headers=_headers(reader))
        assert page.status_code == 200
        assert len(page.json()["objects"]) == 3
        assert page.headers["x-taxii-date-added-first"] <= page.headers["x-taxii-date-added-last"]
        opencti = await client.get(OPENCTI_FEED, headers=_headers(reader))
        assert opencti.headers["content-type"] == taxii.OPENCTI_CONTENT_TYPE
        basic = await client.get(
            FEED,
            headers={
                "Authorization": taxii.basic(taxii.READER_USER, reader),
                "Accept": taxii.MEDIA_TYPE,
            },
        )
        assert basic.status_code == 200


async def test_taxii_takes_its_own_tokens_only(served: Served, taxii_file: Path) -> None:
    """The TAXII reader's token opens no other product and not the admin API."""
    values = tokens(taxii_file)
    reader = values[taxii.READER_REF]
    async with served.http() as client:
        none = await client.get(FEED, headers={"Accept": taxii.MEDIA_TYPE})
        assert none.status_code == 401
        assert none.headers["content-type"] == taxii.MEDIA_TYPE
        assert set(none.json()) == {"title", "error_code", "http_status"}
        for other in (token_ref("threat-intel"), token_ref("defender-xdr"), SCENARIO_TOKEN_REF):
            refused = await client.get(FEED, headers=_headers(values[other]))
            assert refused.status_code == 401
        intel = await client.get("/ti/api/v1/health", headers=_headers(reader))
        assert intel.status_code == 401
        admin = await client.get("/_world/tenants", headers=_headers(reader))
        assert admin.status_code == 401
        twice = await client.get(
            FEED,
            headers=[
                ("Authorization", f"Bearer {reader}"),
                ("Accept", taxii.MEDIA_TYPE),
                (TENANT_HEADER, "prod"),
                (TENANT_HEADER, "prod"),
            ],
        )
        assert twice.status_code == 400
        assert twice.headers["content-type"] == taxii.MEDIA_TYPE


async def test_a_test_tenant_takes_its_own_tokens_only(served: Served, taxii_file: Path) -> None:
    """The tenant's reader token is set as a tenant's tokens carry it (contract diff)."""
    values = tokens(taxii_file)
    tenant = await _scenario_tenant(served, values[SCENARIO_TOKEN_REF])
    world = served.worlds.get(tenant)
    own = "an031-synthetic-tenant-reader-token-000000000"
    world.tokens[taxii.READER_CREDENTIAL] = own
    async with served.http() as client:
        assert (await client.get(FEED, headers=_headers(own, tenant))).status_code == 200
        prod = await client.get(FEED, headers=_headers(values[taxii.READER_REF], tenant))
        assert prod.status_code == 401
        assert (await client.get(FEED, headers=_headers(own))).status_code == 401
        xdr = world.tokens["defender-xdr"]
        assert (await client.get(FEED, headers=_headers(xdr, tenant))).status_code == 401


async def test_a_fault_answers_as_a_taxii_error_on_the_scenario_tenant(
    served: Served, taxii_file: Path
) -> None:
    values = tokens(taxii_file)
    scenario = values[SCENARIO_TOKEN_REF]
    tenant = await _scenario_tenant(served, scenario)
    served.worlds.get(tenant).tokens[taxii.READER_CREDENTIAL] = "an031-synthetic-fault-reader-00000"
    async with served.http() as client:
        fault = await client.post(
            f"/_world/{tenant}/faults",
            json={"product": taxii.TAXII_ID, "mode": "unavailable", "times": 1},
            headers={"Authorization": f"Bearer {scenario}"},
        )
        assert fault.status_code == 200
        headers = _headers("an031-synthetic-fault-reader-00000", tenant)
        first = await client.get(FEED, headers=headers)
        assert first.status_code == 503
        assert first.headers["content-type"] == taxii.MEDIA_TYPE
        assert first.json()["http_status"] == "503"
        assert (await client.get(FEED, headers=headers)).status_code == 200
        on_prod = await client.post(
            "/_world/prod/faults",
            json={"product": taxii.TAXII_ID, "mode": "unavailable"},
            headers={"Authorization": f"Bearer {scenario}"},
        )
        assert on_prod.status_code == 403


async def test_reset_and_deletion_start_the_content_afresh(
    served: Served, taxii_file: Path, admin_file: Path
) -> None:
    values = tokens(taxii_file)
    writer = values[taxii.WRITER_REF]
    admin = tokens(admin_file)[ADMIN_TOKEN_REF]
    post_headers = {**_headers(writer), "Content-Type": taxii.MEDIA_TYPE}
    async with served.http() as client:
        posted = await client.post(
            SIGHTINGS, content=json.dumps({"objects": [IDENTITY]}), headers=post_headers
        )
        assert posted.status_code == 202
        listed = await client.get(SIGHTINGS, headers=_headers(writer))
        assert len(listed.json()["objects"]) == 1
        reset = await client.post(
            "/_world/reset", json={}, headers={"Authorization": f"Bearer {admin}"}
        )
        assert reset.status_code == 200
        after = await client.get(SIGHTINGS, headers=_headers(writer))
        assert after.json()["objects"] == []

        tenant = await _scenario_tenant(served, values[SCENARIO_TOKEN_REF])
        tenant_writer = "an031-synthetic-tenant-writer-token-00000"
        served.worlds.get(tenant).tokens[taxii.WRITER_CREDENTIAL] = tenant_writer
        on_tenant = {**_headers(tenant_writer, tenant), "Content-Type": taxii.MEDIA_TYPE}
        made = await client.post(
            SIGHTINGS, content=json.dumps({"objects": [IDENTITY]}), headers=on_tenant
        )
        assert made.status_code == 202
        deleted = await client.delete(
            f"/_world/tenants/{tenant}",
            headers={"Authorization": f"Bearer {values[SCENARIO_TOKEN_REF]}"},
        )
        assert deleted.status_code == 204
        gone = await client.get(SIGHTINGS, headers=_headers(tenant_writer, tenant))
        assert gone.status_code == 401
    assert served.worlds.peek(tenant) is None


async def test_bodies_over_the_limit_are_refused_before_parsing(
    provider: WorldProviders, taxii_file: Path
) -> None:
    served = serve(provider, settings=MockWorldSettings(max_body_bytes=2048))
    writer = tokens(taxii_file)[taxii.WRITER_REF]
    headers = {**_headers(writer), "Content-Type": taxii.MEDIA_TYPE}
    async with served.http() as client:
        big = await client.post(SIGHTINGS, content=b"{" + b" " * 4096 + b"}", headers=headers)
    assert big.status_code == 413
    assert big.headers["content-type"] == taxii.MEDIA_TYPE


def test_dev_secrets_adds_the_taxii_secrets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "secrets" / "dev-secrets.json"
    admin = tmp_path / "secrets" / "mock-world-admin.json"
    assert main(["dev-secrets", "--file", str(path), "--admin-file", str(admin)]) == 0
    values = json.loads(path.read_text(encoding="utf-8"))
    assert {taxii.READER_REF, taxii.WRITER_REF} <= set(values)
    out = capsys.readouterr().out
    assert "TAXII secrets added" in out
    assert values[taxii.READER_REF] not in out
    assert values[taxii.WRITER_REF] not in out
    assert main(["dev-secrets", "--file", str(path), "--admin-file", str(admin)]) == 0
    assert "TAXII secrets present" in capsys.readouterr().out


async def test_a_test_tenant_is_created_with_its_taxii_tokens(
    served: Served, taxii_file: Path
) -> None:
    """The tenant's own reader and writer tokens come back once, at creation (LR-6), and the
    admin client's model of the answer (``TenantCreated``) takes them."""
    assert TAXII_CREDENTIALS == taxii.CREDENTIALS
    scenario = tokens(taxii_file)[SCENARIO_TOKEN_REF]
    async with served.http() as client:
        made = await client.post(
            "/_world/tenants", json={}, headers={"Authorization": f"Bearer {scenario}"}
        )
        assert made.status_code == 201
        body = made.json()
        tenant, own = str(body["tenantId"]), body["tokens"]
        assert set(TAXII_CREDENTIALS) <= set(own)
        reader = str(own[taxii.READER_CREDENTIAL])
        assert (await client.get(FEED, headers=_headers(reader, tenant))).status_code == 200
        assert (await client.get(FEED, headers=_headers(reader))).status_code == 401
    assert set(TAXII_CREDENTIALS) <= set(TenantCreated.model_validate(body).tokens)
