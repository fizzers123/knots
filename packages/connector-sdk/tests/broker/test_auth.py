"""The authentication schemes (CG1) and the transport's auth hook: content names a slot,
the instance maps it to a reference, the broker resolves and attaches the value."""

import json
from collections.abc import Mapping
from urllib.parse import parse_qs

import httpx
import pytest

from vibesoar_connector_sdk import (
    ConnectorUnavailableError,
    DevFileSecretsProvider,
    PermanentConnectorError,
    RateLimitedError,
)
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    EgressPolicy,
    Inputs,
    OAuthClient,
    RequestBroker,
)
from vibesoar_connector_sdk.broker.auth import build_auth
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.plan import AuthScheme, AuthSpec

from .conftest import (
    ACCESS_TOKEN,
    CLIENT_SECRET,
    EGRESS,
    TOKEN,
    XDR_BASE,
    Product,
    broker,
    instance,
    transport,
    xdr_definition,
)

TOKEN_URL = "https://auth.bank.example/oauth2/v2.0/token"  # noqa: S105 - a URL
OAUTH = AuthSpec(scheme=AuthScheme.OAUTH2_CLIENT_CREDENTIALS, slot="api-token")
HEALTHY = httpx.Response(200, json={"state": "ok"})
REF = "defender-xdr/api-token"


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class TokenEndpoint:
    def __init__(self, *statuses: int, expires_in: int = 3600) -> None:
        self.statuses = list(statuses) or [200]
        self.expires_in = expires_in
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        if status != 200:
            return httpx.Response(status, json={"error": "invalid_client", "secret": CLIENT_SECRET})
        return httpx.Response(
            200,
            json={
                "access_token": ACCESS_TOKEN,
                "token_type": "Bearer",
                "expires_in": self.expires_in,
            },
        )

    def form(self, index: int = 0) -> Mapping[str, list[str]]:
        return parse_qs(self.requests[index].content.decode())


def oauth_broker(
    provider: DevFileSecretsProvider, product: Product, endpoint: TokenEndpoint, clock: Clock
) -> RequestBroker:
    definition = xdr_definition().model_copy(update={"auth": OAUTH})
    return RequestBroker(
        instance(
            "defender-xdr",
            secret_refs={"api-token": "edr/client-secret"},
            oauth=OAuthClient(
                token_url=TOKEN_URL, client_id="knots-edr", scope="api://edr/.default"
            ),
        ),
        definition,
        provider,
        transport(provider, product),
        token_transport=httpx.MockTransport(endpoint),
        clock=clock,
    )


async def test_bearer_is_todays_header(provider: DevFileSecretsProvider) -> None:
    product = Product(HEALTHY)
    await (
        broker(xdr_definition(), provider, product)
        .reader()
        .send("health", Inputs(), base_path=XDR_BASE)
    )
    assert product.requests[0].headers["authorization"] == f"Bearer {TOKEN}"


async def test_an_api_key_goes_into_its_x_header(provider: DevFileSecretsProvider) -> None:
    definition = xdr_definition().model_copy(
        update={
            "auth": AuthSpec(scheme=AuthScheme.API_KEY_HEADER, slot="api-token", header="X-Api-Key")
        }
    )
    product = Product(HEALTHY)
    await (
        broker(definition, provider, product).reader().send("health", Inputs(), base_path=XDR_BASE)
    )
    sent = product.requests[0]
    assert sent.headers["x-api-key"] == TOKEN
    assert "authorization" not in sent.headers
    assert TOKEN not in str(sent.url)


@pytest.mark.parametrize("header", ["Cookie", "Host", "X-Forwarded-For", "Api-Key"])
def test_an_api_key_header_outside_x_is_refused(
    provider: DevFileSecretsProvider, header: str
) -> None:
    with pytest.raises(BrokerRefusedError) as caught:
        build_auth(
            AuthSpec(scheme=AuthScheme.API_KEY_HEADER, slot="api-token", header=header),
            instance("defender-xdr"),
            provider,
            egress=EGRESS,
            policy=HttpPolicy(),
        )
    assert caught.value.code is BrokerRefusal.HEADER_REFUSED


async def test_client_credentials_fetch_once_and_cache(provider: DevFileSecretsProvider) -> None:
    endpoint, clock, product = TokenEndpoint(), Clock(), Product(HEALTHY)
    edr = oauth_broker(provider, product, endpoint, clock)
    for _ in range(3):
        await edr.reader().send("health", Inputs(), base_path=XDR_BASE)
    assert len(endpoint.requests) == 1
    assert endpoint.requests[0].url == TOKEN_URL
    assert endpoint.form() == {
        "grant_type": ["client_credentials"],
        "client_id": ["knots-edr"],
        "scope": ["api://edr/.default"],
        "client_secret": [CLIENT_SECRET],
    }
    assert {r.headers["authorization"] for r in product.requests} == {f"Bearer {ACCESS_TOKEN}"}
    seconds_until_expired_with_the_margin = 3600
    clock.now += seconds_until_expired_with_the_margin
    await edr.reader().send("health", Inputs(), base_path=XDR_BASE)
    assert len(endpoint.requests) == 2


async def test_a_json_grant_carries_the_same_fields(provider: DevFileSecretsProvider) -> None:
    """FT-021: a product that documents only a JSON token request (Exabeam's
    ``POST /auth/v1/token``) gets the same four fields as a JSON object."""
    endpoint, clock, product = TokenEndpoint(), Clock(), Product(HEALTHY)
    definition = xdr_definition().model_copy(update={"auth": OAUTH})
    edr = RequestBroker(
        instance(
            "defender-xdr",
            secret_refs={"api-token": "edr/client-secret"},
            oauth=OAuthClient(token_url=TOKEN_URL, client_id="knots-edr", grant_encoding="json"),
        ),
        definition,
        provider,
        transport(provider, product),
        token_transport=httpx.MockTransport(endpoint),
        clock=clock,
    )
    await edr.reader().send("health", Inputs(), base_path=XDR_BASE)
    [sent] = endpoint.requests
    assert sent.headers["content-type"] == "application/json"
    assert json.loads(sent.content) == {
        "grant_type": "client_credentials",
        "client_id": "knots-edr",
        "client_secret": CLIENT_SECRET,
    }
    assert {r.headers["authorization"] for r in product.requests} == {f"Bearer {ACCESS_TOKEN}"}


async def test_a_401_drops_the_cached_token(provider: DevFileSecretsProvider) -> None:
    endpoint, clock = TokenEndpoint(), Clock()
    product = Product(httpx.Response(401), HEALTHY)
    edr = oauth_broker(provider, product, endpoint, clock)
    with pytest.raises(PermanentConnectorError):
        await edr.reader().send("health", Inputs(), base_path=XDR_BASE)
    await edr.reader().send("health", Inputs(), base_path=XDR_BASE)
    assert len(endpoint.requests) == 2


async def test_a_token_error_names_the_status_only(provider: DevFileSecretsProvider) -> None:
    endpoint, clock, product = TokenEndpoint(401), Clock(), Product(HEALTHY)
    edr = oauth_broker(provider, product, endpoint, clock)
    with pytest.raises(PermanentConnectorError) as caught:
        await edr.reader().send("health", Inputs(), base_path=XDR_BASE)
    assert "HTTP 401" in str(caught.value)
    assert "MARKERSECRET" not in str(caught.value)
    assert "invalid_client" not in str(caught.value)
    assert product.requests == []


async def test_a_token_route_that_rate_limits_is_rate_limited(
    provider: DevFileSecretsProvider,
) -> None:
    for status, family in ((429, RateLimitedError), (503, ConnectorUnavailableError)):
        endpoint, clock, product = TokenEndpoint(status), Clock(), Product(HEALTHY)
        edr = oauth_broker(provider, product, endpoint, clock)
        with pytest.raises(family) as caught:
            await edr.reader().send("health", Inputs(), base_path=XDR_BASE)
        assert type(caught.value) is family
        assert product.requests == []


def test_the_token_url_must_be_on_the_allowlist(provider: DevFileSecretsProvider) -> None:
    for url in ("https://login.evil.example/token", "http://auth.bank.example/token"):
        with pytest.raises(BrokerRefusedError) as caught:
            build_auth(
                OAUTH,
                instance(
                    "defender-xdr",
                    secret_refs={"api-token": "edr/client-secret"},
                    oauth=OAuthClient(token_url=url, client_id="knots"),
                ),
                provider,
                egress=EgressPolicy(["auth.bank.example", "login.bank.example"]),
                policy=HttpPolicy(),
            )
        assert caught.value.code is BrokerRefusal.EGRESS_DENIED


def test_an_unmapped_slot_is_secret_unavailable(provider: DevFileSecretsProvider) -> None:
    instance_without_an_oauth_client = instance("defender-xdr")
    for spec, unmapped in (
        (AuthSpec(scheme=AuthScheme.BEARER, slot="other-slot"), instance("defender-xdr")),
        (OAUTH, instance_without_an_oauth_client),
    ):
        with pytest.raises(BrokerRefusedError) as caught:
            build_auth(spec, unmapped, provider, egress=EGRESS, policy=HttpPolicy())
        assert caught.value.code is BrokerRefusal.SECRET_UNAVAILABLE
        assert "defender-xdr/api-token" not in str(caught.value)


async def test_a_missing_reference_names_no_reference(provider: DevFileSecretsProvider) -> None:
    product = Product(HEALTHY)
    edr = broker(
        xdr_definition(), provider, product, secret_refs={"api-token": "nowhere/api-token"}
    )
    with pytest.raises(BrokerRefusedError) as caught:
        await edr.reader().send("health", Inputs(), base_path=XDR_BASE)
    assert caught.value.code is BrokerRefusal.SECRET_UNAVAILABLE
    assert "nowhere" not in str(caught.value)
    assert product.requests == []


class Hook:
    def __init__(self) -> None:
        self.rejections = 0

    async def headers(self) -> Mapping[str, str]:
        return {"X-Api-Key": "hook-value"}

    def rejected(self) -> None:
        self.rejections += 1


async def test_the_hook_attaches_its_headers_and_hears_a_401(
    provider: DevFileSecretsProvider,
) -> None:
    product = Product(httpx.Response(401), HEALTHY)
    http = HttpTransport(
        "http://mock-world",
        provider,
        policy=HttpPolicy(max_retries=0),
        transport=httpx.MockTransport(product),
    )
    hook = Hook()
    with pytest.raises(PermanentConnectorError):
        await http.request("GET", "/x", auth=hook)
    assert hook.rejections == 1
    assert await http.request("GET", "/x", auth=hook) == {"state": "ok"}
    assert product.requests[-1].headers["x-api-key"] == "hook-value"
    assert "authorization" not in product.requests[-1].headers


async def test_a_request_takes_exactly_one_credential(provider: DevFileSecretsProvider) -> None:
    http = HttpTransport(
        "http://mock-world", provider, transport=httpx.MockTransport(Product(HEALTHY))
    )
    with pytest.raises(ValueError, match="exactly one"):
        await http.request("GET", "/x")
    with pytest.raises(ValueError, match="exactly one"):
        await http.request("GET", "/x", token_ref=REF, auth=Hook())
