"""Role routes without a session: CSRF, authentication, cursors, the justification text.

The full flow with a signed-in session and PostgreSQL is in
``apps/api/tests/auth/test_role_activation.py``.
"""

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.roles.service import decode_cursor, encode_cursor, justification_text
from vibesoar_contracts.enums import Role
from vibesoar_contracts.roles import RoleActivation, RoleActivationReason

EVIL = "https://evil.example"
BODY = {"role": "analyst_l1", "justification": "Covering the late shift"}


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(), raise_server_exceptions=False)


@pytest.mark.parametrize(
    ("method", "path"), [("POST", "/api/v1/me/roles"), ("DELETE", "/api/v1/me/roles/auditor")]
)
def test_cross_site_role_changes_are_refused(client: TestClient, method: str, path: str) -> None:
    response = client.request(method, path, json=BODY, headers={"Origin": EVIL})
    assert response.status_code == 403
    assert response.json()["message"] == "Cross-origin request refused"
    site = client.request(method, path, json=BODY, headers={"Sec-Fetch-Site": "cross-site"})
    assert site.status_code == 403


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/v1/me/roles"),
        ("DELETE", "/api/v1/me/roles/auditor"),
        ("GET", "/api/v1/role-activations"),
    ],
)
def test_anonymous_is_unauthenticated(client: TestClient, method: str, path: str) -> None:
    response = client.request(method, path, json=BODY if method == "POST" else None)
    assert response.status_code == 401


def test_a_principal_without_a_browser_session_cannot_switch_roles(client: TestClient) -> None:
    """Only a signed-in session activates: a test override or service principal cannot."""
    app = client.app
    assert hasattr(app, "dependency_overrides")
    app.dependency_overrides[get_principal] = lambda: Principal(
        user_id="rkeller", display_name="R. Keller", roles=frozenset({Role.ANALYST_L2})
    )
    response = client.post("/api/v1/me/roles", json=BODY)
    assert response.status_code == 401


def test_cursor_round_trip() -> None:
    item = RoleActivation(
        id="3d6f0a2b-7c1e-4f5a-9b8d-2c4e6a8b0d1f",
        user_id="rkeller",
        role=Role.ANALYST_L2,
        reason=RoleActivationReason.DEFAULT,
        session_id="5b9d1f3a-2c4e-4d6f-8a0b-1c3e5a7b9d2f",
        started_at=datetime(2026, 10, 31, 8, tzinfo=UTC),
        expires_at=datetime(2026, 10, 31, 16, tzinfo=UTC),
    )
    started, row_id = decode_cursor(encode_cursor(item))
    assert (started, str(row_id)) == (item.started_at, item.id)


@pytest.mark.parametrize("cursor", ["%%%", "bm9waXBl", "MjAyNi0xMC0zMXx4"])
def test_bad_cursors_are_422(cursor: str) -> None:
    with pytest.raises(ApiError) as caught:
        decode_cursor(cursor)
    assert caught.value.status == 422


def test_justification_is_one_plain_line() -> None:
    assert justification_text("  Covering\nthe   late shift ") == "Covering the late shift"
    assert justification_text("see https://wiki.example/x") == "see hxxps[://]wiki.example/x"


@pytest.mark.parametrize(
    "text",
    ["Refund CH93 0076 2011 6238 5295 7", "card 4111 1111 1111 1111", "AHV 756.1234.5678.97"],
)
def test_justification_refuses_client_data(text: str) -> None:
    with pytest.raises(ApiError) as caught:
        justification_text(text)
    assert caught.value.details["reason"] == "possible_client_data"
