"""BD-011: a source stop and its resume are committed before the answer leaves.

The request's session commits after the response is sent (``kernel/db.py``), so a page
that reads the source again right after the answer could still see the state before it:
the notebook said stopped while the connector definitions had no stopper yet (the NB-092
proofs of ``18-capabilities``). Each stop and resume route commits inside the route.

Unlike the other tests here, these requests commit for real (the production
``get_session`` on its own scratch database), and the routes run without the app's
middleware, so the order is exact: while the last body chunk is being sent, before the
session's own commit could run, a second connection reads the stop.
"""

from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.connector_content import routes as connector_routes
from vibesoar_api.connector_content import store as connector_store
from vibesoar_api.connector_content.activation import ensure_baseline
from vibesoar_api.kernel import db as kernel_db
from vibesoar_api.kernel.errors import install_error_handlers
from vibesoar_api.kernel.principal import get_principal
from vibesoar_api.notebooks import routes as notebook_routes
from vibesoar_api.tickets.deps import get_now
from vibesoar_db.models import User
from vibesoar_db.settings import sqlalchemy_url

from .committing import Read, as_dict, post_and_read, value_at
from .conftest import JUSTIFICATION, NOW, Caller, scratch_database, seed


@pytest.fixture(scope="module")
def committing_url() -> Iterator[str]:
    yield from scratch_database("bd011")


@pytest.fixture
async def engine(
    committing_url: str, connector_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[AsyncEngine]:
    """The production session dependency on its own database, seeded once."""
    created = create_async_engine(sqlalchemy_url(committing_url), poolclass=NullPool)
    monkeypatch.setattr(kernel_db, "_engine", created)
    try:
        async with AsyncSession(created, expire_on_commit=False) as s:
            if await s.scalar(select(User.id).where(User.id == "admin1")) is None:
                await seed(s)
                await ensure_baseline(s, NOW - timedelta(days=30), connector_dir)
                await s.commit()
        yield created
    finally:
        await created.dispose()


@pytest.fixture
def routes_only(engine: AsyncEngine, caller: Caller) -> FastAPI:
    application = FastAPI()
    install_error_handlers(application)
    application.include_router(notebook_routes.router)
    application.include_router(connector_routes.router)
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    return application


def stop_reader(engine: AsyncEngine, connector_id: str) -> Read:
    """Read on a new connection each time (the engine has no pool), as the next request."""

    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            stop = await connector_store.open_stop(other, connector_id)
            return None if stop is None else str(stop.id)

    return read


def _activation(answer: object, key: str) -> str:
    activation = value_at(answer, key, "activationId")
    assert isinstance(activation, str)
    return activation


async def test_the_source_stop_and_resume_are_read_back_at_once(
    routes_only: FastAPI, engine: AsyncEngine, caller: Caller
) -> None:
    read = stop_reader(engine, "defender-xdr")
    base = "/capabilities/detection/sources/defender-xdr"
    caller.use("pfrei")
    status, answer, seen = await post_and_read(
        routes_only, f"{base}/stop", {"justification": JUSTIFICATION}, read
    )
    assert status == 200, answer
    activation = _activation(answer, "stop")
    assert seen == activation
    caller.use("pkeller")
    status, answer, seen = await post_and_read(
        routes_only,
        f"{base}/resume",
        {"stopActivationId": activation, "justification": JUSTIFICATION},
        read,
    )
    assert (status, as_dict(answer)["stopped"]) == (200, False), answer
    assert seen is None


async def test_the_connector_stop_and_resume_are_read_back_at_once(
    routes_only: FastAPI, engine: AsyncEngine, caller: Caller
) -> None:
    read = stop_reader(engine, "defender-endpoint")
    base = "/connectors/defender-endpoint"
    caller.use("pfrei")
    status, answer, seen = await post_and_read(
        routes_only, f"{base}/emergency-stop", {"reason": "suspected tampering"}, read
    )
    assert status == 200, answer
    activation = _activation(answer, "stopped")
    assert seen == activation
    caller.use("pkeller")
    status, answer, seen = await post_and_read(
        routes_only,
        f"{base}/resume",
        {"stopActivationId": activation, "reason": "the product is fine"},
        read,
    )
    assert (status, as_dict(answer)["stopped"]) == (200, None), answer
    assert seen is None
