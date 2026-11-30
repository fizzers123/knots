"""The local-development switch that accepts password-only logins (no TOTP)."""

from collections.abc import AsyncIterator
from datetime import timedelta

import httpx
import pytest
from pydantic import ValidationError
from pydantic_settings import SettingsConfigDict

from vibesoar_api.auth import AuthRuntime, AuthSettings
from vibesoar_api.auth.oidc import OidcClient
from vibesoar_api.auth.sessions import InMemoryPendingLoginStore, InMemorySessionStore

from .fakes import FakeClock, FakeIdp, Harness, RecordingSink, build_app, make_settings

LOCAL = {
    "oidc_issuer": "http://127.0.0.1:8080/realms/vibesoar",
    "oidc_redirect_uri": "http://127.0.0.1:8000/api/v1/auth/callback",
    "oidc_post_logout_redirect_uri": "http://127.0.0.1:5173/",
    "auth_web_base_url": "http://127.0.0.1:5173",
}


@pytest.fixture(autouse=True)
def _no_developer_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ignore the developer's environment; ``make dev-mfa-off`` writes these keys."""
    for key in ("VIBESOAR_ENVIRONMENT", "VIBESOAR_AUTH_LOCAL_DEV_SKIP_MFA"):
        monkeypatch.delenv(key, raising=False)


class IsolatedSettings(AuthSettings):
    """Same validation, but never reads the developer's ``.env``."""

    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=None, extra="ignore")


def settings_from(values: dict[str, str]) -> AuthSettings:
    return IsolatedSettings.model_validate(values)


def test_skip_is_off_by_default() -> None:
    assert settings_from(LOCAL).auth_local_dev_skip_mfa is False


def test_skip_is_allowed_only_locally() -> None:
    settings = settings_from(LOCAL | {"environment": "local", "auth_local_dev_skip_mfa": "true"})
    assert settings.auth_local_dev_skip_mfa is True


@pytest.mark.parametrize("environment", [None, "production", "staging"])
def test_skip_is_refused_outside_the_local_profile(environment: str | None) -> None:
    values: dict[str, str] = LOCAL | {"auth_local_dev_skip_mfa": "true"}
    if environment is not None:
        values["environment"] = environment
    with pytest.raises(ValidationError, match="only allowed"):
        settings_from(values)


def test_skip_is_refused_with_non_local_urls() -> None:
    with pytest.raises(ValidationError, match="only allowed"):
        make_settings(environment="local", auth_local_dev_skip_mfa="true")


@pytest.fixture
async def skipping_harness() -> AsyncIterator[Harness]:
    """The fake IdP uses non-local URLs, so the flag is set without re-validation here;
    the validator itself is covered by the tests above."""
    clock = FakeClock()
    idp = FakeIdp(clock)
    settings = make_settings().model_copy(update={"auth_local_dev_skip_mfa": True})
    sink = RecordingSink()
    runtime = AuthRuntime(
        settings=settings,
        oidc=OidcClient(settings, transport=httpx.MockTransport(idp.handle)),
        sessions=InMemorySessionStore(),
        pending=InMemoryPendingLoginStore(ttl=timedelta(minutes=10), max_items=100),
        events=sink,
        clock=clock,
    )
    transport = httpx.ASGITransport(app=build_app(runtime))
    async with httpx.AsyncClient(
        transport=transport, base_url="https://testserver", follow_redirects=False
    ) as client:
        yield Harness(client, idp, clock, sink, runtime)


async def test_password_only_login_succeeds_when_skipping(skipping_harness: Harness) -> None:
    response = await skipping_harness.login({"amr": ["pwd"], "acr": "1"}, ())

    assert response.status_code == 303
    assert skipping_harness.session_cookie() is not None
    assert (await skipping_harness.client.get("/api/v1/me")).status_code == 200


async def test_password_only_login_still_fails_by_default(harness: Harness) -> None:
    response = await harness.login({"amr": ["pwd"], "acr": "1"}, ())

    assert response.status_code == 401
    assert response.json()["code"] == "mfa_required"
