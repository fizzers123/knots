"""``VIBESOAR_AUTH_DEMO_PASSWORD_ONLY``: password-only sign-in on a demo stack (LV-050).

Only with the acknowledgement ``VIBESOAR_AUTH_DEMO_PASSWORD_ONLY_ACK=mfa-off-demo-only``
and URLs on demo hosts (review RR-2), in any environment (the homelab kit runs
``production`` on ``knots.home.arpa``). Every such session and its audit events are
marked ``demo-no-mfa``; ``/readyz``, a metric and ``getMe`` show the mode for every
session; a step-up still forces a fresh password at the IdP and then satisfies the
step-up of privileged role activation (R2).
"""

from collections.abc import AsyncIterator
from datetime import timedelta

import httpx
import pytest
import structlog
from prometheus_client import REGISTRY
from pydantic import ValidationError
from pydantic_settings import SettingsConfigDict

from vibesoar_api.auth import AuthRuntime, AuthSettings, warn_demo_password_only
from vibesoar_api.auth.events import AuthEventType
from vibesoar_api.auth.oidc import OidcClient
from vibesoar_api.auth.sessions import InMemoryPendingLoginStore, InMemorySessionStore
from vibesoar_contracts.org import Session

from .fakes import FakeClock, FakeIdp, Harness, RecordingSink, build_app, make_settings

PASSWORD_ONLY: dict[str, object] = {"amr": ["pwd"], "acr": "1"}
STEP_UP = "/api/v1/auth/step-up"
SWITCH = "auth_demo_password_only"
"""The setting's name (a flag, not a secret)."""
ACK = "auth_demo_password_only_ack"
ON: dict[str, str] = {SWITCH: "true", ACK: "mfa-off-demo-only"}
HOMELAB: dict[str, str] = {
    "oidc_issuer": "https://knots.home.arpa/realms/vibesoar",
    "oidc_redirect_uri": "https://knots.home.arpa/api/v1/auth/callback",
    "oidc_post_logout_redirect_uri": "https://knots.home.arpa/",
    "auth_web_base_url": "https://knots.home.arpa",
    "environment": "production",
}
"""The homelab kit (LV-050): ``KNOTS_HOSTNAME=knots.home.arpa``, production profile."""


class IsolatedSettings(AuthSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=None, extra="ignore")


@pytest.fixture
async def demo(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Harness]:
    monkeypatch.delenv("VIBESOAR_AUTH_DEMO_PASSWORD_ONLY", raising=False)
    clock = FakeClock()
    idp = FakeIdp(clock)
    settings = make_settings(**ON, environment="production")
    sink = RecordingSink()
    runtime = AuthRuntime(
        settings=settings,
        oidc=OidcClient(settings, transport=httpx.MockTransport(idp.handle)),
        sessions=InMemorySessionStore(),
        pending=InMemoryPendingLoginStore(ttl=timedelta(minutes=10), max_items=100),
        events=sink,
        clock=clock,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=build_app(runtime)),
        base_url="https://testserver",
        follow_redirects=False,
    ) as client:
        yield Harness(client, idp, clock, sink, runtime)


def test_off_by_default() -> None:
    assert IsolatedSettings.model_validate(HOMELAB).auth_demo_password_only is False


def test_the_homelab_kit_can_switch_it_on_in_production() -> None:
    on = IsolatedSettings.model_validate(HOMELAB | ON)
    assert on.auth_demo_password_only is True
    assert on.environment == "production"


def test_the_switch_alone_is_refused() -> None:
    """RR-2: one environment variable set by accident never turns MFA off."""
    with pytest.raises(ValidationError, match="ACK"):
        IsolatedSettings.model_validate(HOMELAB | {SWITCH: "true"})
    with pytest.raises(ValidationError, match="ACK"):
        IsolatedSettings.model_validate(HOMELAB | {SWITCH: "true", ACK: "yes"})


@pytest.mark.parametrize(
    "url",
    [
        "https://knots.example",
        "https://idp.bank.example.com",
        "https://knots.home.arpa.example.com",
        "https://knots.lan.example",
        "https://knotshome.arpa",
    ],
)
def test_refused_on_a_public_host_name(url: str) -> None:
    for field in ("oidc_issuer", "auth_web_base_url", "oidc_post_logout_redirect_uri"):
        values = (
            HOMELAB | ON | {field: url + ("/realms/vibesoar" if field == "oidc_issuer" else "")}
        )
        with pytest.raises(ValidationError, match="public host name"):
            IsolatedSettings.model_validate(values)


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "knots.localhost",
        "knots.home.arpa",
        "knots.internal",
        "knots.lan",
        "web.test",
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.10",
        "[fd00::1]",
    ],
)
def test_accepted_on_demo_hosts(host: str) -> None:
    values = {
        "oidc_issuer": f"https://{host}/realms/vibesoar",
        "oidc_redirect_uri": f"https://{host}/api/v1/auth/callback",
        "oidc_post_logout_redirect_uri": f"https://{host}/",
        "auth_web_base_url": f"https://{host}",
    }
    assert IsolatedSettings.model_validate(values | ON).auth_demo_password_only is True


def test_the_host_allowlist_is_configurable() -> None:
    values = HOMELAB | {"auth_web_base_url": "https://knots.ts.example"}
    with pytest.raises(ValidationError):
        IsolatedSettings.model_validate(values | ON)
    hosts = {"auth_demo_password_only_hosts": ["*.home.arpa", "knots.ts.example"]}
    assert IsolatedSettings.model_validate(values | ON | hosts).auth_demo_password_only


def test_start_up_warns_and_sets_the_metric() -> None:
    with structlog.testing.capture_logs() as logs:
        warn_demo_password_only(make_settings(**ON))
        assert REGISTRY.get_sample_value("vibesoar_auth_demo_password_only") == 1
        warn_demo_password_only(make_settings())
        assert REGISTRY.get_sample_value("vibesoar_auth_demo_password_only") == 0
    assert [(e["event"], e["log_level"]) for e in logs] == [("auth.demo_password_only", "warning")]


async def test_readyz_shows_the_mode(demo: Harness) -> None:
    body = (await demo.client.get("/readyz")).json()
    assert body["demoPasswordOnly"] is True
    assert body["status"] == "ok"


async def test_readyz_is_unchanged_without_the_switch(harness: Harness) -> None:
    body = (await harness.client.get("/readyz")).json()
    assert "demoPasswordOnly" not in body


async def test_password_only_sign_in_is_marked(demo: Harness) -> None:
    response = await demo.login(PASSWORD_ONLY)
    assert response.status_code == 303

    me = Session.model_validate_json((await demo.client.get("/api/v1/me")).content)
    assert me.demo_password_only is True
    (login,) = [e for e in demo.sink.events if e.type is AuthEventType.LOGIN_SUCCEEDED]
    assert login.reason == "demo_no_mfa"


async def test_a_real_second_factor_is_not_marked_but_sees_the_mode(demo: Harness) -> None:
    """RR-2: the event is not marked, but ``getMe`` reports the stack's mode to every
    session, so the 'Demo: no MFA' notice always shows."""
    await demo.login()
    me = Session.model_validate_json((await demo.client.get("/api/v1/me")).content)
    assert me.demo_password_only is True
    (login,) = [e for e in demo.sink.events if e.type is AuthEventType.LOGIN_SUCCEEDED]
    assert login.reason is None


async def test_password_only_step_up_is_fresh_and_marked(demo: Harness) -> None:
    await demo.login(PASSWORD_ONLY)
    refused = await demo.client.post("/probe/privileged")
    assert refused.status_code == 401

    demo.clock.advance(seconds=30)
    step_up = await demo.login(PASSWORD_ONLY, path=STEP_UP)
    assert step_up.status_code == 303
    assert (await demo.client.post("/probe/privileged")).status_code == 200
    (event,) = [e for e in demo.sink.events if e.type is AuthEventType.STEP_UP_SUCCEEDED]
    assert event.reason == "demo_no_mfa"


async def test_the_step_up_still_needs_a_fresh_password(demo: Harness) -> None:
    """Only the second factor is waived: an SSO cookie without re-entry is refused."""
    await demo.login(PASSWORD_ONLY)
    demo.clock.advance(seconds=30)
    stale = await demo.login(
        PASSWORD_ONLY | {"auth_time": int((demo.clock.now - timedelta(minutes=5)).timestamp())},
        path=STEP_UP,
    )
    assert stale.status_code == 401
    assert stale.json()["details"] == {"reason": "not_reauthenticated"}


async def test_without_the_switch_password_only_is_still_refused(harness: Harness) -> None:
    response = await harness.login(PASSWORD_ONLY)
    assert response.status_code == 401
    assert response.json()["code"] == "mfa_required"
