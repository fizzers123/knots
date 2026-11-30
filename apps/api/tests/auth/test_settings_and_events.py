"""Settings validation, outbox events and wiring into ``create_app``."""

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.auth import AuthSettings
from vibesoar_api.auth.events import AuthEvent, AuthEventType, add_to_outbox
from vibesoar_api.auth.runtime import STATE_KEY, AuthRuntime
from vibesoar_api.main import create_app
from vibesoar_db.models import OutboxEvent

from .fakes import make_settings


def test_defaults_match_nfr_03() -> None:
    settings = AuthSettings.model_validate({})

    assert settings.auth_session_idle_seconds == 900
    assert settings.auth_session_absolute_seconds == 28800
    assert settings.oidc_issuer == "http://127.0.0.1:8080/realms/vibesoar"


def test_settings_read_vibesoar_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_OIDC_ISSUER", "https://sso.privatbank.example/realms/vibesoar")
    monkeypatch.setenv("VIBESOAR_AUTH_SESSION_IDLE_SECONDS", "600")

    settings = AuthSettings()

    assert settings.oidc_issuer == "https://sso.privatbank.example/realms/vibesoar"
    assert settings.auth_session_idle_seconds == 600


@pytest.mark.parametrize(
    "field",
    ["oidc_issuer", "oidc_redirect_uri", "oidc_post_logout_redirect_uri", "auth_web_base_url"],
)
def test_plain_http_is_refused_outside_local_setups(field: str) -> None:
    with pytest.raises(ValidationError, match="https"):
        make_settings(**{field: "http://sso.privatbank.example/x"})


def test_client_secret_is_never_shown() -> None:
    value = "-".join(["not", "a", "real", "secret"])
    settings = make_settings(oidc_client_secret=value)

    assert value not in repr(settings)
    assert value not in str(settings.model_dump())


def test_auth_events_go_to_the_outbox() -> None:
    session = AsyncSession()
    event = AuthEvent(AuthEventType.LOGIN_SUCCEEDED, "rkeller", "sid-1")

    add_to_outbox(session, event)

    (row,) = list(session.new)
    assert isinstance(row, OutboxEvent)
    assert row.event_type == "auth.login_succeeded"
    assert (row.aggregate_type, row.aggregate_id, row.actor_id) == ("user", "rkeller", "rkeller")
    assert row.payload == {"sessionId": "sid-1"}


def test_rejected_login_without_user_has_no_actor() -> None:
    session = AsyncSession()

    add_to_outbox(session, AuthEvent(AuthEventType.LOGIN_REJECTED, None, reason="mfa_required"))

    (row,) = list(session.new)
    assert isinstance(row, OutboxEvent)
    assert (row.aggregate_id, row.actor_id, row.payload) == (
        "unknown",
        None,
        {"reason": "mfa_required"},
    )


async def test_create_app_installs_auth() -> None:
    app = create_app()

    assert isinstance(getattr(app.state, STATE_KEY), AuthRuntime)
    assert app.url_path_for("login") == "/api/v1/auth/login"
    assert app.url_path_for("callback") == "/api/v1/auth/callback"
    assert app.url_path_for("step_up") == "/api/v1/auth/step-up"
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as client:
        response = await client.get("/api/v1/me")
    assert response.status_code == 401
    assert response.json()["code"] == "unauthenticated"


def test_browser_endpoints_stay_out_of_the_contract_schema() -> None:
    schema = create_app().openapi()

    assert "/api/v1/me" in schema["paths"]
    assert schema["paths"]["/api/v1/me"]["get"]["operationId"] == "getMe"
    assert not [p for p in schema["paths"] if p.startswith("/api/v1/auth/")]
