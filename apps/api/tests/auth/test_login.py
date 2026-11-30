"""Authorization code flow with PKCE, MFA enforcement and callback hardening."""

import base64
import json
from urllib.parse import parse_qs, urlsplit

import pytest
from joserfc.jwk import RSAKey

from vibesoar_api.auth.claims import IdTokenClaims, identity_from_claims
from vibesoar_api.auth.events import AuthEventType
from vibesoar_contracts.enums import Classification, Role

from .fakes import CLIENT_ID, ISSUER, REDIRECT_URI, SUBJECT, WEB, Harness, _challenge

SESSION = "__Host-vibesoar_session"
LOGIN = "__Host-vibesoar_login"


def _set_cookie(headers: list[str], name: str) -> str:
    matches = [h for h in headers if h.startswith(f"{name}=")]
    assert len(matches) == 1, headers
    return matches[0]


async def test_login_redirects_to_idp_with_pkce_state_and_nonce(harness: Harness) -> None:
    response = await harness.client.get("/api/v1/auth/login")

    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == (
        f"{ISSUER}/protocol/openid-connect/auth"
    )
    query = {k: v[0] for k, v in parse_qs(location.query).items()}
    assert query["response_type"] == "code"
    assert query["client_id"] == CLIENT_ID
    assert query["redirect_uri"] == REDIRECT_URI
    assert query["code_challenge_method"] == "S256"
    assert len(query["code_challenge"]) == 43
    assert len(query["state"]) >= 43
    assert len(query["nonce"]) >= 43
    assert "openid" in query["scope"].split()
    assert "prompt" not in query
    assert response.headers["cache-control"] == "no-store"
    cookie = _set_cookie(response.headers.get_list("set-cookie"), LOGIN).lower()
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=lax" in cookie


async def test_successful_login_creates_strict_session_cookie(harness: Harness) -> None:
    response = await harness.login(returnTo="/tickets/SEC-INC-48213")

    assert response.status_code == 303
    assert response.headers["location"] == f"{WEB}/tickets/SEC-INC-48213"
    headers = response.headers.get_list("set-cookie")
    cookie = _set_cookie(headers, SESSION).lower()
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=strict" in cookie
    assert "path=/" in cookie
    assert "domain=" not in cookie
    assert "max-age=28800" in cookie
    cleared_login_cookie = _set_cookie(headers, LOGIN).lower()
    assert "max-age=0" in cleared_login_cookie

    me = await harness.client.get("/api/v1/me")
    assert me.status_code == 200
    body = me.json()
    assert body["user"] == {
        "id": "rkeller",
        "displayName": "R. Keller",
        "roles": ["analyst_l2"],
        "groupIds": ["soc-l2"],
    }
    assert body["stepUpAt"] is None
    assert [e.type for e in harness.sink.events] == [AuthEventType.LOGIN_SUCCEEDED]
    assert harness.sink.events[0].user_id == "rkeller"


async def test_principal_is_attached_to_request_state(harness: Harness) -> None:
    await harness.login()

    response = await harness.client.get("/probe/whoami")

    assert response.json() == {"userId": "rkeller"}


async def test_token_request_proves_pkce(harness: Harness) -> None:
    url = await harness.start()
    code = harness.idp.approve(url)
    grant = harness.idp.grants[code]
    pending_challenge = parse_qs(urlsplit(url).query)["code_challenge"][0]

    response = await harness.callback(url, code)

    assert response.status_code == 303
    assert grant.code_challenge == pending_challenge
    redeemed_with_the_verifier = code not in harness.idp.grants
    assert redeemed_with_the_verifier
    assert _challenge("wrong") != pending_challenge


@pytest.mark.parametrize(
    ("claims", "drop"),
    [
        ({"amr": ["pwd"], "acr": "1"}, ()),
        ({"amr": ["pwd"], "acr": "0"}, ()),
        ({}, ("amr", "acr")),
        ({"amr": [], "acr": "pwd"}, ()),
    ],
    ids=["password-only", "sso-cookie", "no-claims", "unknown-acr"],
)
async def test_login_without_mfa_fails_with_clear_error(
    harness: Harness, claims: dict[str, object], drop: tuple[str, ...]
) -> None:
    response = await harness.login(claims, drop)

    assert response.status_code == 401
    body = response.json()
    assert body["code"] == "mfa_required"
    assert "multi-factor authentication is required" in body["message"]
    assert body["details"] == {"loginUrl": "/api/v1/auth/login"}
    assert SESSION not in " ".join(response.headers.get_list("set-cookie"))
    assert harness.session_cookie() is None
    assert (await harness.client.get("/api/v1/me")).status_code == 401
    event = harness.sink.events[-1]
    assert (event.type, event.reason, event.user_id) == (
        AuthEventType.LOGIN_REJECTED,
        "mfa_required",
        "rkeller",
    )


@pytest.mark.parametrize(
    "claims",
    [{"amr": ["otp"], "acr": "1"}, {"amr": ["pwd"], "acr": "mfa"}, {"amr": ["pwd", "hwk"]}],
    ids=["amr-otp", "acr-mfa", "amr-hardware-key"],
)
async def test_mfa_is_accepted_from_amr_or_acr(harness: Harness, claims: dict[str, object]) -> None:
    response = await harness.login(claims)

    assert response.status_code == 303


async def test_callback_with_unknown_state_is_rejected(harness: Harness) -> None:
    await harness.start()

    response = await harness.client.get(
        "/api/v1/auth/callback", params={"code": "x", "state": "forged"}
    )

    assert response.status_code == 400
    assert response.json()["code"] == "bad_request"


async def test_callback_without_state_is_rejected(harness: Harness) -> None:
    response = await harness.client.get("/api/v1/auth/callback", params={"code": "x"})

    assert response.status_code == 400


async def test_state_is_single_use(harness: Harness) -> None:
    url = await harness.start()
    first = await harness.callback(url, harness.idp.approve(url))
    assert first.status_code == 303

    replay = await harness.callback(url, harness.idp.approve(url))

    assert replay.status_code == 400


async def test_callback_from_another_browser_is_rejected(harness: Harness) -> None:
    """Login CSRF: a callback URL started by an attacker does not work in the victim browser."""
    url = await harness.start()
    harness.client.cookies.delete(LOGIN)

    response = await harness.callback(url, harness.idp.approve(url))

    assert response.status_code == 400
    assert harness.session_cookie() is None


async def test_expired_login_attempt_is_rejected(harness: Harness) -> None:
    url = await harness.start()
    harness.clock.advance(minutes=11)

    response = await harness.callback(url, harness.idp.approve(url))

    assert response.status_code == 400


async def test_idp_error_is_reported(harness: Harness) -> None:
    url = await harness.start()
    state = parse_qs(urlsplit(url).query)["state"][0]

    response = await harness.client.get(
        "/api/v1/auth/callback",
        params={"state": state, "error": "access_denied", "error_description": "<b>x</b>"},
    )

    assert response.status_code == 401
    assert response.json()["details"] == {"reason": "access_denied"}
    assert "<b>" not in response.text


async def test_unsafe_idp_error_code_is_not_echoed(harness: Harness) -> None:
    url = await harness.start()
    state = parse_qs(urlsplit(url).query)["state"][0]

    response = await harness.client.get(
        "/api/v1/auth/callback", params={"state": state, "error": "<script>"}
    )

    assert response.json()["details"] == {"reason": "idp_error"}


async def test_callback_from_wrong_issuer_is_rejected(harness: Harness) -> None:
    url = await harness.start()
    state = parse_qs(urlsplit(url).query)["state"][0]
    code = harness.idp.approve(url)

    response = await harness.client.get(
        "/api/v1/auth/callback",
        params={"state": state, "code": code, "iss": "https://evil.example/realms/x"},
    )

    assert response.status_code == 401


async def test_callback_without_code_is_rejected(harness: Harness) -> None:
    url = await harness.start()
    state = parse_qs(urlsplit(url).query)["state"][0]

    response = await harness.client.get("/api/v1/auth/callback", params={"state": state})

    assert response.status_code == 400


@pytest.mark.parametrize(
    ("claims", "drop"),
    [
        ({"nonce": "replayed-nonce"}, ()),
        ({}, ("nonce",)),
        ({"aud": "another-client"}, ()),
        ({"aud": [CLIENT_ID, "other"], "azp": "other"}, ()),
        ({"iss": "https://evil.example/realms/vibesoar"}, ()),
        ({"exp": 1_700_000_000}, ()),
        ({"iat": 2_000_000_000}, ()),
        ({}, ("sub",)),
        ({"amr": "otp"}, ()),
    ],
    ids=[
        "wrong-nonce",
        "no-nonce",
        "wrong-aud",
        "wrong-azp",
        "wrong-iss",
        "expired",
        "issued-in-future",
        "no-sub",
        "malformed-amr",
    ],
)
async def test_invalid_id_tokens_are_rejected(
    harness: Harness, claims: dict[str, object], drop: tuple[str, ...]
) -> None:
    response = await harness.login(claims, drop)

    assert response.status_code == 401
    assert response.json()["details"]["reason"] == "invalid_id_token"
    assert harness.session_cookie() is None


async def test_token_signed_by_unknown_key_is_rejected(harness: Harness) -> None:
    attacker = RSAKey.generate_key(2048, parameters={"kid": "k1"})
    harness.idp.forge = lambda claims: harness.idp.sign(claims, attacker)

    response = await harness.login()

    assert response.status_code == 401
    assert response.json()["details"]["reason"] == "invalid_id_token"


async def test_unsigned_token_is_rejected(harness: Harness) -> None:
    def unsigned(claims: dict[str, object]) -> str:
        def part(data: dict[str, object]) -> str:
            raw = json.dumps(data).encode()
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

        return f"{part({'alg': 'none', 'typ': 'JWT'})}.{part(claims)}."

    harness.idp.forge = unsigned

    response = await harness.login()

    assert response.status_code == 401


async def test_rotated_signing_key_is_fetched_again(harness: Harness) -> None:
    assert (await harness.login()).status_code == 303
    harness.idp.key = RSAKey.generate_key(2048, parameters={"kid": "k2"})

    response = await harness.login()

    assert response.status_code == 303
    assert harness.idp.jwks_fetches == 2


async def test_token_endpoint_error_is_rejected(harness: Harness) -> None:
    harness.idp.reject_code_with = "invalid_grant"

    response = await harness.login()

    assert response.status_code == 401
    assert response.json()["details"] == {"reason": "token_exchange_failed"}
    assert "invalid_grant" in response.json()["message"]


async def test_unreachable_idp_answers_503(harness: Harness) -> None:
    harness.idp.down = True

    response = await harness.client.get("/api/v1/auth/login")

    assert response.status_code == 503
    assert response.json()["details"] == {"reason": "idp_unavailable"}


@pytest.mark.parametrize(
    "return_to",
    ["//evil.example/x", "https://evil.example", "/\\evil.example", "javascript:alert(1)", "x"],
)
async def test_return_to_cannot_redirect_off_site(harness: Harness, return_to: str) -> None:
    response = await harness.login(returnTo=return_to)

    assert response.headers["location"] == f"{WEB}/"


async def test_invalid_user_id_is_forbidden(harness: Harness) -> None:
    response = await harness.login({"preferred_username": "Robert Keller; DROP"})

    assert response.status_code == 403
    assert harness.session_cookie() is None
    assert harness.sink.events[-1].reason == "unknown_user"
    assert harness.sink.events[-1].user_id is None


async def test_planted_cookie_is_never_promoted(harness: Harness) -> None:
    """Session fixation: a cookie set before login is replaced by a fresh random one."""
    planted = {SESSION: "attacker-chosen-value"}
    harness.client.cookies.update(planted)
    assert (await harness.client.get("/probe/whoami")).status_code == 401

    response = await harness.login()

    issued = _set_cookie(response.headers.get_list("set-cookie"), SESSION)
    assert "attacker-chosen-value" not in issued
    harness.client.cookies.clear()
    harness.client.cookies.update(planted)
    stale = await harness.client.get("/probe/whoami")
    assert stale.status_code == 401


def test_identity_mapping_drops_unknown_roles_and_bad_groups() -> None:
    claims = IdTokenClaims.model_validate(
        {
            "iss": ISSUER,
            "sub": SUBJECT,
            "aud": CLIENT_ID,
            "exp": 1,
            "iat": 1,
            "preferred_username": "MSteiner",
            "roles": ["approver", "superuser"],
            "realm_access": {"roles": ["auditor", "default-roles-vibesoar"]},
            "groups": ["/network-security", "Not A Slug", "finance"],
            "clearance": "top-secret",
        }
    )

    identity = identity_from_claims(claims)

    assert identity.user_id == "msteiner"
    assert identity.display_name == "msteiner"
    assert identity.roles == frozenset({Role.APPROVER, Role.AUDITOR})
    assert identity.group_ids == frozenset({"network-security", "finance"})
    assert identity.max_classification is Classification.INTERNAL
