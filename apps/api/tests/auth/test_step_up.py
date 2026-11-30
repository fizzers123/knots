"""Step-up re-authentication and the ``require_step_up`` dependency."""

from datetime import UTC, datetime, timedelta
from typing import Annotated
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi import Depends, FastAPI

from vibesoar_api.auth import require_step_up
from vibesoar_api.auth.events import AuthEventType
from vibesoar_api.kernel.errors import install_error_handlers
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_contracts.enums import Role

from .fakes import WEB, Harness

STEP_UP = "/api/v1/auth/step-up"
SESSION = "__Host-vibesoar_session"


async def _step_up(harness: Harness, claims: dict[str, object] | None = None) -> httpx.Response:
    harness.clock.advance(seconds=30)
    return await harness.login(claims, path=STEP_UP, returnTo="/tickets/SEC-INC-48213")


async def test_privileged_action_without_step_up_is_refused(harness: Harness) -> None:
    await harness.login()

    response = await harness.client.post("/probe/privileged")

    assert response.status_code == 401
    assert response.json() == {
        "code": "step_up_required",
        "message": "This action requires a fresh multi-factor sign-in",
        "details": {"stepUpUrl": STEP_UP, "maxAgeSeconds": 300},
    }


async def test_privileged_action_without_login_is_unauthenticated(harness: Harness) -> None:
    response = await harness.client.post("/probe/privileged")

    assert response.json()["code"] == "unauthenticated"


async def test_step_up_endpoint_requires_a_session(harness: Harness) -> None:
    response = await harness.client.get(STEP_UP)

    assert response.status_code == 401


async def test_step_up_forces_reauthentication_at_idp(harness: Harness) -> None:
    await harness.login()

    url = await harness.start(STEP_UP)

    query = parse_qs(urlsplit(url).query)
    assert query["prompt"] == ["login"]
    assert query["max_age"] == ["0"]


async def test_step_up_stamps_session_and_allows_privileged_action(harness: Harness) -> None:
    """The token rotates on privilege change; the pre-step-up cookie is dead."""
    await harness.login()
    before = harness.session_cookie()

    response = await _step_up(harness)

    assert response.status_code == 303
    assert response.headers["location"] == f"{WEB}/tickets/SEC-INC-48213"
    me = (await harness.client.get("/api/v1/me")).json()
    assert datetime.fromisoformat(me["stepUpAt"]) == harness.clock.now
    assert (await harness.client.post("/probe/privileged")).json() == {"userId": "rkeller"}
    assert harness.sink.events[-1].type is AuthEventType.STEP_UP_SUCCEEDED
    assert before is not None
    assert harness.session_cookie() != before
    harness.client.cookies.clear()
    harness.client.cookies.update({SESSION: before})
    stale = await harness.client.get("/probe/whoami")
    assert stale.status_code == 401


async def test_step_up_expires_after_max_age(harness: Harness) -> None:
    await harness.login()
    await _step_up(harness)
    harness.clock.advance(seconds=300)
    assert (await harness.client.post("/probe/privileged")).status_code == 200

    harness.clock.advance(seconds=1)
    response = await harness.client.post("/probe/privileged")

    assert response.status_code == 401
    assert response.json()["code"] == "step_up_required"


async def test_step_up_keeps_absolute_session_limit(harness: Harness) -> None:
    await harness.login()
    await _step_up(harness)

    body = (await harness.client.get("/api/v1/me")).json()

    assert datetime.fromisoformat(body["expiresAt"]) == datetime(2026, 10, 29, 16, 0, tzinfo=UTC)


async def test_step_up_by_another_user_is_rejected(harness: Harness) -> None:
    await harness.login()

    response = await _step_up(harness, {"sub": "someone-else", "preferred_username": "avogel"})

    assert response.status_code == 403
    assert harness.sink.events[-1].reason == "subject_mismatch"
    assert (await harness.client.post("/probe/privileged")).status_code == 401
    assert (await harness.client.get("/probe/whoami")).json() == {"userId": "rkeller"}


async def test_step_up_without_fresh_authentication_is_rejected(harness: Harness) -> None:
    await harness.login()
    login_time = int(harness.clock.now.timestamp())
    harness.clock.advance(minutes=5)

    response = await _step_up(harness, {"auth_time": login_time})

    assert response.status_code == 401
    assert response.json()["code"] == "step_up_required"
    assert (await harness.client.post("/probe/privileged")).status_code == 401


async def test_step_up_without_auth_time_is_rejected(harness: Harness) -> None:
    await harness.login()
    harness.clock.advance(seconds=30)

    response = await harness.login(drop=("auth_time",), path=STEP_UP)

    assert response.status_code == 401


async def test_step_up_without_mfa_is_rejected(harness: Harness) -> None:
    await harness.login()

    response = await _step_up(harness, {"amr": ["pwd"]})

    assert response.status_code == 401
    assert response.json()["code"] == "mfa_required"
    assert harness.sink.events[-1].type is AuthEventType.STEP_UP_REJECTED


async def test_step_up_after_logout_is_rejected(harness: Harness) -> None:
    await harness.login()
    url = await harness.start(STEP_UP)
    cookie = harness.session_cookie()
    await harness.client.post("/api/v1/auth/logout")
    assert cookie is not None

    response = await harness.callback(url, harness.idp.approve(url))

    assert response.status_code == 401
    assert harness.sink.events[-1].reason == "session_ended"


def test_require_step_up_rejects_non_positive_max_age() -> None:
    with pytest.raises(ValueError, match="positive"):
        require_step_up(0)


@pytest.mark.parametrize(("age", "status"), [(timedelta(seconds=10), 200), (None, 401)])
async def test_require_step_up_works_with_overridden_principal(
    age: timedelta | None, status: int
) -> None:
    """Other modules override ``get_principal`` in tests without installing auth."""
    app = FastAPI()
    install_error_handlers(app)

    @app.post("/act")
    async def act(p: Annotated[Principal, Depends(require_step_up(60))]) -> dict[str, str]:
        return {"userId": p.user_id}

    step_up_at = datetime.now(UTC) - age if age is not None else None
    app.dependency_overrides[get_principal] = lambda: Principal(
        "rkeller", "R. Keller", frozenset({Role.ANALYST_L2}), step_up_at=step_up_at
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://t") as client:
        response = await client.post("/act")

    assert response.status_code == status
