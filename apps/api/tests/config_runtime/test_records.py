"""CF-021: every audit record a request writes names the loaded version, the sign-in too.

Before CF-021 only requests with a bound caller were stamped (CF-001); the snapshot
middleware now binds the version for **every** request, so an event written before any
session exists (a sign-in, an unauthenticated portal call) carries it as well.
"""

import httpx
from fastapi import FastAPI

from vibesoar_api.config_runtime import install
from vibesoar_api.config_runtime.core.content import NoContent
from vibesoar_api.config_runtime.core.loader import ConfigLoader
from vibesoar_api.config_runtime.core.settings import ConfigRuntimeSettings
from vibesoar_api.kernel.events import emit
from vibesoar_contracts.config import POLICY_VERSION_KEY, ConfigProcessKind
from vibesoar_policy.config.compiler import compile_baseline

from .conftest import World


async def test_an_event_written_without_a_caller_carries_the_loaded_version(
    world: World,
) -> None:
    world.baseline(compile_baseline())
    sessions = world.sessions()
    loader = ConfigLoader(
        sessions=sessions,
        kind=ConfigProcessKind.API,
        settings=ConfigRuntimeSettings(),
        content=NoContent(),
        instance="api:records:1",
    )
    app = FastAPI()

    @app.post("/auth/sign-in")
    async def sign_in() -> dict[str, bool]:
        async with sessions() as session:
            emit(
                session,
                event_type="auth.signed_in",
                aggregate_type="user",
                aggregate_id="lmeier",
                actor_id="lmeier",
                payload={POLICY_VERSION_KEY: "forged"},
            )
            await session.commit()
        return {"ok": True}

    install(app, lambda _: loader)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.post("/auth/sign-in")).status_code == 200
    (record,) = world.audit("auth.signed_in")
    details = record.details
    assert isinstance(details, dict)
    payload = details["payload"]
    assert isinstance(payload, dict)
    assert payload[POLICY_VERSION_KEY] == "rbac:1", "bound per request, never claimed"
