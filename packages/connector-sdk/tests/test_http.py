"""The HTTP transport: auth from the provider, retries, the host breaker, limits, errors."""

import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from pydantic import BaseModel

from vibesoar_connector_sdk import (
    CircuitOpenError,
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    DevFileSecretsProvider,
    InvalidConnectorResponseError,
    PermanentConnectorError,
    RateLimitedError,
    SecretNotFoundError,
)
from vibesoar_connector_sdk.http import (
    HttpPolicy,
    HttpTransport,
    check_base_url,
    json_depth_exceeds,
    parse_response,
)

TOKEN = "tok-" + "x" * 28
REF = "product/api-token"
PRODUCT = frozenset({"product"})
"""The test's product is a service name on the plain-http allowlist."""
Handler = Callable[[httpx.Request], httpx.Response]


class Recorder:
    def __init__(self, *responses: httpx.Response | Exception) -> None:
        self.responses = list(responses)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(answer, Exception):
            raise answer
        return answer


@pytest.fixture
def provider(tmp_path: Path) -> DevFileSecretsProvider:
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps({"product/api-token": TOKEN}))
    return DevFileSecretsProvider(path)


def transport(
    provider: DevFileSecretsProvider, handler: Handler, policy: HttpPolicy | None = None
) -> tuple[HttpTransport, list[float]]:
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)

    http = HttpTransport(
        "http://product",
        provider,
        service="product",
        policy=replace(policy or HttpPolicy(), plain_http_hosts=PRODUCT),
        transport=httpx.MockTransport(handler),
        sleep=sleep,
    )
    return http, slept


def ok(body: object) -> httpx.Response:
    return httpx.Response(200, json=body)


def failure(status: int, message: str, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(
        status, json={"error": {"code": "x", "message": message}}, headers=headers
    )


async def test_the_token_comes_from_the_provider_on_every_call(
    provider: DevFileSecretsProvider,
) -> None:
    recorder = Recorder(ok({"a": 1}))
    http, _ = transport(provider, recorder)
    assert await http.request("GET", "/x", token_ref=REF) == {"a": 1}
    sent = recorder.requests[0]
    assert sent.headers["authorization"] == f"Bearer {TOKEN}"
    assert TOKEN not in repr(http)
    with pytest.raises(SecretNotFoundError):
        await http.request("GET", "/x", token_ref=REF.replace("product", "other"))


async def test_get_is_retried_with_backoff_then_succeeds(
    provider: DevFileSecretsProvider,
) -> None:
    recorder = Recorder(failure(503, "busy"), failure(500, "HTTP 500"), ok([1]))
    http, slept = transport(provider, recorder)
    assert await http.request("GET", "/x", token_ref=REF) == [1]
    assert len(recorder.requests) == 3
    assert slept == [0.2, 0.4]


async def test_a_post_without_key_is_not_retried(provider: DevFileSecretsProvider) -> None:
    recorder = Recorder(failure(503, "busy"), ok({}))
    http, _ = transport(provider, recorder)
    with pytest.raises(ConnectorUnavailableError, match="product: HTTP 503"):
        await http.request("POST", "/x", token_ref=REF, body={})
    assert len(recorder.requests) == 1


async def test_a_post_with_an_idempotency_key_is_retried_with_the_same_key(
    provider: DevFileSecretsProvider,
) -> None:
    recorder = Recorder(httpx.ConnectError("refused"), ok({"done": True}))
    http, _ = transport(provider, recorder)
    answer = await http.request("POST", "/x", token_ref=REF, body={"a": 1}, idempotency_key="run-1")
    assert answer == {"done": True}
    assert [r.headers["idempotency-key"] for r in recorder.requests] == ["run-1", "run-1"]
    assert json.loads(recorder.requests[1].content) == {"a": 1}


async def test_retry_after_is_honoured_up_to_the_cap(provider: DevFileSecretsProvider) -> None:
    recorder = Recorder(failure(429, "slow down", {"Retry-After": "1.5"}), ok({}))
    http, slept = transport(provider, recorder)
    await http.request("GET", "/x", token_ref=REF)
    assert slept == [1.5]

    too_long = Recorder(failure(429, "slow down", {"Retry-After": "60"}))
    http, slept = transport(provider, too_long)
    with pytest.raises(RateLimitedError) as caught:
        await http.request("GET", "/x", token_ref=REF)
    assert caught.value.retry_after_seconds == 60
    assert slept == []
    assert len(too_long.requests) == 1


async def test_errors_map_to_the_sdk_families(provider: DevFileSecretsProvider) -> None:
    cases: list[tuple[httpx.Response, type[Exception], str]] = [
        (failure(404, "HTTP 404 Not Found: device"), PermanentConnectorError, r"HTTP 404 \(x\)"),
        (failure(409, "HTTP 409 Conflict"), PermanentConnectorError, "409"),
        (httpx.Response(400, text="<html>no json</html>"), PermanentConnectorError, "HTTP 400$"),
        (failure(504, "did not answer"), ConnectorTimeoutError, "product: HTTP 504"),
        (failure(502, "bad gateway"), ConnectorUnavailableError, "product: HTTP 502"),
    ]
    for response, error, text in cases:
        http, _ = transport(provider, Recorder(response), HttpPolicy(max_retries=0))
        with pytest.raises(error, match=text):
            await http.request("GET", "/x", token_ref=REF)


async def test_only_unreachable_hosts_open_the_host_breaker(
    provider: DevFileSecretsProvider,
) -> None:
    """A product that answers with errors leaves the host breaker closed.

    A host that is not reached opens it, and then nothing goes out."""
    policy = HttpPolicy(max_retries=0, breaker_failure_threshold=2)
    http, _ = transport(provider, Recorder(failure(500, "HTTP 500")), policy)
    for _ in range(3):
        with pytest.raises(ConnectorUnavailableError):
            await http.request("GET", "/x", token_ref=REF)
    assert http.breaker.state.value == "closed"
    recorder = Recorder(httpx.ConnectError("refused"))
    http, _ = transport(provider, recorder, policy)
    for _ in range(2):
        with pytest.raises(ConnectorUnavailableError, match="connection failed"):
            await http.request("GET", "/x", token_ref=REF)
    with pytest.raises(CircuitOpenError):
        await http.request("GET", "/x", token_ref=REF)
    assert len(recorder.requests) == 2


async def test_a_read_timeout_is_a_timeout(provider: DevFileSecretsProvider) -> None:
    http, _ = transport(provider, Recorder(httpx.ReadTimeout("slow")), HttpPolicy(max_retries=0))
    with pytest.raises(ConnectorTimeoutError, match="product: timed out"):
        await http.request("GET", "/x", token_ref=REF)
    assert http.breaker.state.value == "closed"


async def test_response_size_and_depth_are_limited(provider: DevFileSecretsProvider) -> None:
    policy = HttpPolicy(max_retries=0, max_response_bytes=1024, max_json_depth=4)
    http, _ = transport(provider, Recorder(ok({"x": "y" * 2000})), policy)
    with pytest.raises(InvalidConnectorResponseError, match="larger than 1024"):
        await http.request("GET", "/x", token_ref=REF)
    http, _ = transport(provider, Recorder(ok({"a": {"b": {"c": {"d": {"e": 1}}}}})), policy)
    with pytest.raises(InvalidConnectorResponseError, match="deeper than 4"):
        await http.request("GET", "/x", token_ref=REF)
    http, _ = transport(provider, Recorder(httpx.Response(200, text="{not json")), policy)
    with pytest.raises(InvalidConnectorResponseError, match="not valid JSON"):
        await http.request("GET", "/x", token_ref=REF)
    deep = "[" * 5000 + "]" * 5000
    http, _ = transport(provider, Recorder(httpx.Response(200, text=deep)), HttpPolicy())
    with pytest.raises(InvalidConnectorResponseError):
        await http.request("GET", "/x", token_ref=REF)


async def test_messages_never_carry_the_url_or_the_token(
    provider: DevFileSecretsProvider,
) -> None:
    http, _ = transport(
        provider,
        Recorder(httpx.ConnectError(f"http://product/x?token={TOKEN}")),
        HttpPolicy(max_retries=0),
    )
    with pytest.raises(ConnectorUnavailableError) as caught:
        await http.request("GET", "/x", token_ref=REF, params={"q": "secret"})
    assert TOKEN not in str(caught.value)
    assert "secret" not in str(caught.value)
    assert caught.value.__cause__ is None


@pytest.mark.parametrize(
    "url",
    [
        "ftp://product",
        "http://user:pw@127.0.0.1",
        pytest.param("http://products.bank.example", id="plain-http-to-a-non-local-host"),
        "http://127.0.0.1/?q=1",
        "product",
        pytest.param("http://134744072:8010", id="8.8.8.8-as-one-decimal-number"),
        pytest.param("http://0x08080808", id="8.8.8.8-in-hex"),
        "http://0X8080808:1",
        pytest.param("http://017700000001", id="octal"),
        pytest.param("http://0177.0.0.1", id="octal-dotted-not-a-loopback-literal"),
        pytest.param("http://127.1", id="shortened-ipv4"),
        pytest.param("http://2130706433", id="127.0.0.1-as-a-number-only-literals-pass"),
        pytest.param("http://product", id="a-single-label-not-on-the-allowlist"),
        pytest.param("http://localhost.", id="a-trailing-dot-leaves-the-hosts-file"),
        "http://mock-world.:8010",
    ],
)
def test_base_urls_are_checked(url: str) -> None:
    """LR-10: single labels the resolver reads as numbers, or names outside the allowlist,
    are refused too."""
    with pytest.raises(ValueError, match=r"base URL|plain http"):
        check_base_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8010",
        "http://localhost:8010/",
        "http://mock-world:8010",
        "http://MOCK-WORLD:8010",
        "http://[::1]:1",
        "http://127.0.0.2",
    ],
)
def test_local_and_https_urls_are_accepted(url: str) -> None:
    assert not check_base_url(url).endswith("/")
    assert check_base_url("https://products.bank.example/api") == (
        "https://products.bank.example/api"
    )
    tls_checks_the_name = "https://134744072"
    assert check_base_url(tls_checks_the_name) == tls_checks_the_name


def test_the_plain_http_allowlist_is_configurable_and_checked() -> None:
    assert check_base_url("http://edr-sim:9", plain_http_hosts=frozenset({"edr-sim"}))
    with pytest.raises(ValueError, match="plain http"):
        check_base_url("http://mock-world:8010", plain_http_hosts=frozenset({"edr-sim"}))
    for bad in ("134744072", "0x08080808", "edr.bank.example", "Edr", "-edr", ""):
        with pytest.raises(ValueError, match="service names"):
            HttpPolicy(plain_http_hosts=frozenset({bad}))
    with pytest.raises(ValueError, match="plain http"):
        HttpTransport(
            "http://edr-sim",
            DevFileSecretsProvider(Path("missing.json")),
            policy=HttpPolicy(plain_http_hosts=frozenset({"other"})),
        )


async def test_product_error_text_never_reaches_the_error(
    provider: DevFileSecretsProvider,
) -> None:
    """LR-11: only the service, the status and a bounded code slug; never the message."""
    leaky = "device LAPTOP-ZH-0412 at https://edr.bank.example/x?id=SECRETVALUE not found"
    cases: list[tuple[dict[str, object], str]] = [
        (
            {"error": {"code": "ResourceNotFound", "message": leaky}},
            "product: HTTP 404 (ResourceNotFound)",
        ),
        ({"error": {"code": "not a slug: SECRETVALUE", "message": leaky}}, "product: HTTP 404"),
        ({"error": {"code": "x" * 65, "message": leaky}}, "product: HTTP 404"),
        ({"error": {"message": leaky}}, "product: HTTP 404"),
        ({"error": {"code": "a.b-c_9", "message": "y" * 5000}}, "product: HTTP 404 (a.b-c_9)"),
        ({"message": leaky}, "product: HTTP 404"),
    ]
    for body, expected in cases:
        http, _ = transport(
            provider, Recorder(httpx.Response(404, json=body)), HttpPolicy(max_retries=0)
        )
        with pytest.raises(PermanentConnectorError) as caught:
            await http.request("GET", "/x", token_ref=REF)
        assert str(caught.value) == expected
    for status, family in ((429, RateLimitedError), (503, ConnectorUnavailableError)):
        body = {"error": {"code": "busy", "message": leaky}}
        http, _ = transport(
            provider, Recorder(httpx.Response(status, json=body)), HttpPolicy(max_retries=0)
        )
        with pytest.raises(family) as raised:
            await http.request("GET", "/x", token_ref=REF)
        assert str(raised.value) == f"product: HTTP {status} (busy)"


async def test_paths_cannot_leave_the_host(provider: DevFileSecretsProvider) -> None:
    http, _ = transport(provider, Recorder(ok({})))
    for path in ("x", "http://evil.example/x", "/a/../b", "/x?y=1"):
        with pytest.raises(ValueError, match="path"):
            await http.request("GET", path, token_ref=REF)


def test_parse_response_and_depth() -> None:
    class Shape(BaseModel):
        n: int

    assert parse_response(Shape, {"n": 1}, service="s").n == 1
    with pytest.raises(InvalidConnectorResponseError, match="s: invalid response: n"):
        parse_response(Shape, {"n": "SECRETVALUE"}, service="s")
    assert not json_depth_exceeds([1, [2]], 2)
    assert json_depth_exceeds([1, [2, [3]]], 2)


def test_the_policy_refuses_nonsense() -> None:
    with pytest.raises(ValueError, match="positive"):
        HttpPolicy(timeout_seconds=0)
    with pytest.raises(ValueError, match="negative"):
        HttpPolicy(max_retries=-1)
    with pytest.raises(ValueError, match="1024"):
        HttpPolicy(max_response_bytes=10)
