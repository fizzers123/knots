"""NB-080: a stopped source gets no canary request (K18, runbook section 18).

The runbook's sequence for a misbehaving version is "stop the source at once, diagnose
afterwards", then a rollback. A connector switch (a promotion, a rollback, a baseline
activation) starts a canary round: dry runs and lookups against the product. While the
source is stopped the round waits and sends nothing; once another person has resumed the
source, the round runs (within the lookback)."""

import uuid
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import text

from vibesoar_connectors_mock.remote.wire import ADMIN_TOKEN_REF, PROD_TENANT, PROFILES, token_ref
from vibesoar_connectors_mock.scenario import build_demo_suite
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.connector_content import ConnectorActivationKind
from vibesoar_db import models as db
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World as MockWorld
from vibesoar_mockworld.world import Worlds
from vibesoar_worker.canary.connectors import AUDIT_CONNECTOR_CANARIES
from vibesoar_worker.connectors.replay import MemorySecrets

from .conftest import Sessions
from .test_connector_canaries import RESET, Prod, Recording, add_baseline, events, rounds_of

SOURCE = "defender-endpoint"


@pytest.fixture
def world_prod() -> Prod:
    """The mock world's PROD tenant over ASGI, every request recorded (as the round tests)."""
    secrets = MemorySecrets(
        {token_ref(p.connector_id): f"canary-test-{uuid.uuid4().hex}" for p in PROFILES}
    )
    world = MockWorld(
        PROD_TENANT,
        build_demo_suite(),
        build_sources(generate=False, scheduled_outages=False),
        "demo",
        "off",
    )
    app = create_app(
        MockWorldSettings(),
        secrets_provider=secrets,
        admin_secrets=MemorySecrets({ADMIN_TOKEN_REF: uuid.uuid4().hex}),
        worlds=Worlds(world),
        load_planters=False,
    )
    return Prod(world, secrets, Recording(httpx.ASGITransport(app=app)))


@pytest.fixture
async def emptied(owner: Sessions) -> None:
    async with owner() as session, session.begin():
        for statement in RESET:
            await session.execute(text(statement))


async def _activation(
    owner: Sessions,
    version: db.ConnectorVersion,
    kind: ConnectorActivationKind,
    ends: uuid.UUID | None = None,
) -> uuid.UUID:
    found = uuid.uuid4()
    async with owner() as session, session.begin():
        session.add(
            db.ConnectorActivation(
                id=found,
                connector_id=SOURCE,
                version_id=version.id,
                kind=kind,
                ends_activation_id=ends,
                activated_by="soclead1" if kind is ConnectorActivationKind.STOP else "admin2",
                activated_at=datetime.now(UTC),
                reason="A canary round of a stopped source (test, fictional)",
            )
        )
    return found


async def test_a_round_of_a_stopped_source_sends_nothing_until_it_is_resumed(
    owner: Sessions, sessions: Sessions, emptied: None, world_prod: Prod
) -> None:
    """Stopped, the source gets no request at all: not a dry run, not a lookup."""
    version = await add_baseline(owner, SOURCE)
    stop = await _activation(owner, version, ConnectorActivationKind.STOP)

    assert await rounds_of(sessions, world_prod).run_due() == []
    assert world_prod.transport.requests == []
    assert await events(owner, AUDIT_CONNECTOR_CANARIES) == []

    await _activation(owner, version, ConnectorActivationKind.RESUME, ends=stop)
    [found] = await rounds_of(sessions, world_prod).run_due()
    assert found.switch.connector_id == SOURCE
    assert world_prod.transport.requests != []
    assert len(await events(owner, AUDIT_CONNECTOR_CANARIES)) == 1
