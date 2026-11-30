"""``getSourceConnection``: platform admins only; the base URL, the egress entry and the
slot names with whether they are mapped, never a secret or the reference a slot maps to."""

import uuid

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.connector_content import ConnectorActivationKind, ConnectorVersionStatus
from vibesoar_contracts.notebooks import CapabilityPage, SourceConnection
from vibesoar_db import models as db

from .conftest import NOW, AsOwner, Caller

SLOT_REFERENCE = "/api-token"
"""The reference a slot maps to: never shown."""


async def _connection(client: httpx.AsyncClient, path: str) -> SourceConnection:
    response = await client.get(path)
    assert response.status_code == 200, response.text
    assert SLOT_REFERENCE not in response.text
    return SourceConnection.model_validate(response.json())


async def test_a_platform_admin_reads_the_connection(
    client: httpx.AsyncClient, world: AsyncSession
) -> None:
    found = await _connection(client, "/capabilities/detection/sources/sentinel/connection")
    assert found.base_url == "https://world.privatbank.example:8443"
    assert found.tls is True
    assert found.egress == ["world.privatbank.example:8443"]
    assert [(s.slot, s.configured) for s in found.slots] == [("api-token", True)]
    assert found.enabled is True
    assert found.stopped is False
    assert found.instance_id == "prod"
    assert found.capability.value == "detection"


async def test_plain_http_is_not_tls(
    client: httpx.AsyncClient, world: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VIBESOAR_MOCK_WORLD_URL", "http://world.privatbank.example")
    found = await _connection(client, "/capabilities/identity/sources/entra-id/connection")
    assert (found.base_url, found.tls) == ("http://world.privatbank.example", False)
    assert found.egress == ["world.privatbank.example:80"]


async def test_a_url_with_credentials_is_not_shown(
    client: httpx.AsyncClient, world: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VIBESOAR_MOCK_WORLD_URL", "https://user:pw@world.privatbank.example/")
    response = await client.get("/capabilities/detection/sources/sentinel/connection")
    assert response.status_code == 200
    assert "pw@" not in response.text
    assert "user:" not in response.text
    assert response.json()["baseUrl"] is None


async def test_only_platform_admins(
    client: httpx.AsyncClient, caller: Caller, world: AsyncSession
) -> None:
    for who in ("slead", "aweber", "rkeller", "sbrunner"):
        caller.use(who)
        response = await client.get("/capabilities/detection/sources/sentinel/connection")
        assert response.status_code == 403, who
        assert response.json()["details"]["reason"] == "no_rule"


async def test_unknown_or_foreign_sources_are_not_found(
    client: httpx.AsyncClient, world: AsyncSession
) -> None:
    """Sentinel is not Identity's home, CyberArk is a code connector (K3), the portal is
    KNOTS itself; Orchestration is not Sentinel's home either, and the last is unknown."""
    for path in (
        "/capabilities/identity/sources/sentinel/connection",
        "/capabilities/identity/sources/cyberark/connection",
        "/capabilities/detection/sources/portal/connection",
        "/capabilities/orchestration/sources/sentinel/connection",
        "/capabilities/detection/sources/nosuch-source/connection",
    ):
        response = await client.get(path)
        assert response.status_code == 404, path


async def test_without_a_definition_there_is_no_connection(client: httpx.AsyncClient) -> None:
    response = await client.get("/capabilities/detection/sources/sentinel/connection")
    assert response.status_code == 404


async def test_a_stopped_source(client: httpx.AsyncClient, world: AsyncSession) -> None:
    prod = await world.scalar(
        select(db.ConnectorVersion).where(
            db.ConnectorVersion.connector_id == "sentinel",
            db.ConnectorVersion.status == ConnectorVersionStatus.IN_PROD,
        )
    )
    assert prod is not None
    async with AsOwner(world) as s:
        s.add(
            db.ConnectorActivation(
                id=uuid.uuid4(),
                connector_id="sentinel",
                version_id=prod.id,
                kind=ConnectorActivationKind.STOP,
                activated_by="admin1",
                activated_at=NOW,
                reason="Product answers with garbage, stopped while the vendor looks at it.",
            )
        )
    found = await _connection(client, "/capabilities/detection/sources/sentinel/connection")
    assert (found.enabled, found.stopped) == (False, True)
    page = CapabilityPage.model_validate((await client.get("/capabilities/detection")).json())
    assert "sentinel" in page.summary.degraded_source_ids
    assert page.pipeline is not None
    card = next(c for c in page.pipeline.bronze if c.source_id == "sentinel")
    assert card.stopped
    assert card.intake is not None
    assert card.intake.stopped
