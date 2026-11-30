"""``oidc_internal_url``: back-channel calls go to the container name, the issuer stays."""

import httpx
import pytest
from pydantic import ValidationError

from vibesoar_api.auth.oidc import IdpLogout, OidcClient

from .fakes import ISSUER, make_settings

INTERNAL = "http://keycloak:8080"
PATH = "/realms/vibesoar"


def _metadata() -> dict[str, str]:
    base = f"{ISSUER}/protocol/openid-connect"
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{base}/auth",
        "token_endpoint": f"{base}/token",
        "jwks_uri": f"{base}/certs",
        "end_session_endpoint": f"{base}/logout",
    }


async def test_discovery_token_and_keys_use_the_internal_origin() -> None:
    requested: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if str(request.url) == f"{INTERNAL}{PATH}/.well-known/openid-configuration":
            return httpx.Response(200, json=_metadata())
        return httpx.Response(404)

    client = OidcClient(
        make_settings(oidc_internal_url=INTERNAL), transport=httpx.MockTransport(handle)
    )
    metadata = await client.metadata()

    assert requested == [f"{INTERNAL}{PATH}/.well-known/openid-configuration"]
    assert metadata.issuer == ISSUER
    assert metadata.token_endpoint == f"{INTERNAL}{PATH}/protocol/openid-connect/token"
    assert metadata.jwks_uri == f"{INTERNAL}{PATH}/protocol/openid-connect/certs"
    browser_endpoint = metadata.authorization_endpoint
    assert browser_endpoint == f"{ISSUER}/protocol/openid-connect/auth"


async def test_back_channel_logout_uses_the_internal_origin() -> None:
    requested: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if str(request.url) == f"{INTERNAL}{PATH}/.well-known/openid-configuration":
            return httpx.Response(200, json=_metadata())
        return httpx.Response(204)

    client = OidcClient(
        make_settings(oidc_internal_url=INTERNAL), transport=httpx.MockTransport(handle)
    )

    assert await client.end_idp_session("rt-test") is IdpLogout.ENDED
    assert requested[-1] == f"{INTERNAL}{PATH}/protocol/openid-connect/logout"


async def test_endpoints_on_another_origin_are_not_rewritten() -> None:
    other = {**_metadata(), "jwks_uri": "https://keys.privatbank.example/certs"}

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=other)

    client = OidcClient(
        make_settings(oidc_internal_url=INTERNAL), transport=httpx.MockTransport(handle)
    )
    assert (await client.metadata()).jwks_uri == "https://keys.privatbank.example/certs"


async def test_without_internal_url_nothing_changes() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        assert str(request.url).startswith(ISSUER)
        return httpx.Response(200, json=_metadata())

    client = OidcClient(make_settings(), transport=httpx.MockTransport(handle))
    assert (await client.metadata()).token_endpoint == _metadata()["token_endpoint"]


@pytest.mark.parametrize(
    "url", ["http://sso.privatbank.example", "http://keycloak.internal:8080", "ftp://keycloak"]
)
def test_internal_url_needs_tls_unless_it_is_a_container_name(url: str) -> None:
    with pytest.raises(ValidationError):
        make_settings(oidc_internal_url=url)


@pytest.mark.parametrize("url", [INTERNAL, "https://sso.privatbank.example", "http://127.0.0.1"])
def test_internal_url_accepts_tls_local_and_container_names(url: str) -> None:
    assert make_settings(oidc_internal_url=url).oidc_internal_url == url
