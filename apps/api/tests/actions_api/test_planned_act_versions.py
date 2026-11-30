"""NB-050b: under ``VIBESOAR_CONNECTOR_SOURCE=notebooks`` the API plans a run of an action
with an Act notebook in PROD on that Act version (its chain and number), the version that
executes it (NB-050); without one, and under every other source, on the connector
definition's version as before. The worker answers the same (``act_versions`` is one file
in both apps). Synthetic data only."""

import hashlib
import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api import connector_runtime
from vibesoar_api.connector_runtime import act_versions
from vibesoar_api.connector_runtime.activation import ApiActivationRuntime
from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connectors_mock import ensure_dev_secrets
from vibesoar_contracts.actions import ActionRun
from vibesoar_contracts.connector_content import (
    ConnectorActivationKind,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_db import models as db
from vibesoar_worker.connectors import act_versions as worker_act_versions

from .conftest import INCIDENT, outbox_count, outbox_since

CONNECTOR: Final = "fake-edr"
ACTION: Final = "fake.isolate_device"
CHAIN: Final = "detection--act-fake-edr-fake-isolate-device"
DEVICES: Final = {"deviceIds": ["device:laptop-zh-0412"]}
BASE: Final = connector_runtime.DefinitionVersion(CONNECTOR, 1, "a" * 64, "b" * 64)


def _loader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: connector_runtime.ConnectorSource
) -> connector_runtime.ConnectorLoader:
    """A loader of ``source`` whose base connector runs version 1 (no database read)."""
    secrets = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(secrets)

    def no_database() -> AsyncSession:
        raise AssertionError("the loader reads no table here")

    built = connector_runtime.ConnectorLoader(
        DevFileSecretsProvider(secrets),
        source=source,
        runtime=ApiActivationRuntime(sessions=no_database, secrets=DevFileSecretsProvider(secrets)),
    )

    def version_of(connector_id: str) -> connector_runtime.DefinitionVersion | None:
        return BASE if connector_id == CONNECTOR else None

    monkeypatch.setattr(built, "version_of", version_of)
    return built


@pytest.fixture
def notebooks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    connector_runtime.activate(
        _loader(tmp_path, monkeypatch, connector_runtime.ConnectorSource.NOTEBOOKS)
    )
    yield
    connector_runtime.activate(None)


@pytest.fixture
def content(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    connector_runtime.activate(
        _loader(tmp_path, monkeypatch, connector_runtime.ConnectorSource.CONTENT)
    )
    yield
    connector_runtime.activate(None)


async def act_in_prod(
    session: AsyncSession,
    version: int,
    *,
    status: ConnectorVersionStatus = ConnectorVersionStatus.IN_PROD,
) -> None:
    """An Act notebook version of ``fake.isolate_device`` and its switch, as the owner.
    A ``status`` other than ``in_prod`` is a version that left PROD after its switch."""
    await session.execute(text("RESET ROLE"))
    try:
        compiled = {"id": CONNECTOR, "version": version}
        digest = hashlib.sha256(json.dumps(compiled).encode()).hexdigest()
        now = await session.scalar(text("SELECT clock_timestamp()"))
        assert now is not None
        row = db.ConnectorVersion(
            id=uuid.uuid4(),
            connector_id=CHAIN,
            version=version,
            origin=ConnectorVersionOrigin.BASELINE,
            commit_sha=None,
            content_sha256=hashlib.sha256(f"notebook {version}".encode()).hexdigest(),
            compiled=compiled,
            compiled_sha256=digest,
            script_hashes=[],
            schema_version=1,
            reads_changed=False,
            actions_changed=False,
            owner_approval_required=False,
            status=ConnectorVersionStatus.IN_PROD,
            author_id="knots",
            contributor_ids=[],
            committed_at=now,
            synced_at=now,
        )
        session.add(row)
        await session.flush()
        session.add(
            db.ConnectorActivation(
                id=uuid.uuid4(),
                connector_id=CHAIN,
                version_id=row.id,
                kind=ConnectorActivationKind.BASELINE,
                activated_by="knots",
                activated_at=now,
            )
        )
        await session.flush()
        if status is not ConnectorVersionStatus.IN_PROD:
            row.status = status
            await session.flush()
    finally:
        await session.execute(text("SET LOCAL ROLE app_rw"))


async def _request(client: httpx.AsyncClient, key: str) -> ActionRun:
    response = await client.post(
        f"/tickets/{INCIDENT}/action-runs",
        json={"actionId": ACTION, "params": DEVICES, "dryRun": False, "idempotencyKey": key},
    )
    assert response.status_code == 202, response.text
    return ActionRun.model_validate(response.json())


@pytest.mark.usefixtures("notebooks")
async def test_a_run_is_planned_on_the_prod_act_version(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await act_in_prod(session, 2)
    before = await outbox_count(session)
    run = await _request(client, "nb050b-api-0001")
    assert run.planned_connector_version == 2, "the Act v2 in PROD, not the base v1"
    assert run.planned_connector_chain == CHAIN
    [event] = await outbox_since(session, before)
    assert event.event_type == "action_run.requested"
    assert event.payload["plannedConnectorVersion"] == 2
    assert event.payload["plannedConnectorChain"] == CHAIN


@pytest.mark.usefixtures("notebooks")
async def test_without_an_act_in_prod_the_run_is_planned_on_the_base_connector(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    run = await _request(client, "nb050b-api-0002")
    assert run.planned_connector_version == 1
    assert run.planned_connector_chain == CONNECTOR
    [event] = await outbox_since(session, before)
    assert event.payload["plannedConnectorChain"] == CONNECTOR
    await act_in_prod(session, 2, status=ConnectorVersionStatus.RETIRED)
    assert (await _request(client, "nb050b-api-0003")).planned_connector_version == 1


@pytest.mark.usefixtures("content")
async def test_other_sources_plan_on_the_base_connector_with_an_act_in_prod(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await act_in_prod(session, 2)
    assert (await _request(client, "nb050b-api-0004")).planned_connector_version == 1


@pytest.mark.usefixtures("notebooks")
async def test_the_api_and_the_worker_give_the_same_answer(session: AsyncSession) -> None:
    for version in (None, 2):
        if version is not None:
            await act_in_prod(session, version)
        api = await connector_runtime.planned_version(session, CONNECTOR, ACTION)
        worker = await worker_act_versions.planned_version(
            session, CONNECTOR, ACTION, act_notebooks=True, base_version=1
        )
        assert api is not None
        assert worker is not None
        assert (api.chain, api.version) == (worker.chain, worker.version)
        assert api.act_notebook is (version is not None)
    assert await connector_runtime.planned_version(session, "cyberark", ACTION) is None
    assert act_versions.act_chains(CONNECTOR, ACTION) == worker_act_versions.act_chains(
        CONNECTOR, ACTION
    )
