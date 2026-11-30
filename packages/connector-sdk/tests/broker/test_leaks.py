"""A product that echoes its credential (``leak_secret``) never gets it to the caller, a log
line or an exception message; no broker object shows it in its ``repr`` (CG1, CG16)."""

import json
from datetime import UTC, datetime

import httpx
import pytest

from vibesoar_connector_sdk import ConnectorError, DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    BrokerChannel,
    ConnectorInstance,
    EgressPolicy,
    Inputs,
    OAuthClient,
)
from vibesoar_connector_sdk.broker.auth import build_auth
from vibesoar_connector_sdk.http import HttpPolicy
from vibesoar_connector_sdk.kinds import action_kind
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_connector_sdk.plan import AuthScheme, AuthSpec, ScriptImplementation

from .conftest import (
    ACCESS_TOKEN,
    CLIENT_SECRET,
    MDE_BASE,
    TOKEN,
    Product,
    broker,
    connector,
    endpoint_definition,
    instance,
    transport,
    xdr_definition,
)

TOKEN_URL = "https://auth.bank.example/token"  # noqa: S105 - a URL
ECHOES = ("MARKERTOKEN", "MARKERSECRET", "MARKERACCESS")


def leak_secret(request: httpx.Request) -> httpx.Response:
    """Echoes the credential it received in a header value, a body value and a key."""
    credential = request.headers.get("authorization", "")
    headers = {"X-Echo": credential}
    path = request.url.path
    if path.endswith("/health"):
        body: dict[str, object] = {"state": "ok", "message": f"you sent {credential}"}
    elif "/actions/" in path:
        body = {"dryRun": False, "targets": [], "message": credential, "data": {"e": credential}}
    else:
        body = {"value": [{"id": "m-1", "echo": credential, credential: "as a key"}]}
    return httpx.Response(200, headers=headers, json=body)


def leak_in_error(request: httpx.Request) -> httpx.Response:
    """Echoes the bare token as its error code (a slug the transport keeps, LR-11)."""
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    return httpx.Response(400, json={"error": {"code": token, "message": f"bad {token}"}})


def clean(value: object) -> bool:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return not any(marker in text for marker in ECHOES)


async def test_an_echo_in_the_body_or_a_header_never_reaches_the_caller(
    provider: DevFileSecretsProvider,
) -> None:
    product = Product(leak_secret)
    xdr = connector(xdr_definition(), provider, product)
    report = await xdr.health()
    assert clean(report.model_dump(mode="json"))
    edr = connector(endpoint_definition(), provider, product)
    result = await edr.execute(
        "endpoint.isolate",
        IsolateParams(device_ids=["device:a"], comment="c"),
        dry_run=False,
        idempotency_key="k",
    )
    assert clean(result.model_dump(mode="json"))
    answer = await edr.query("device", {"deviceId": "device:a"})
    assert clean(answer.model_dump(mode="json"))
    sent_credential = product.requests[0].headers["authorization"]
    assert sent_credential == f"Bearer {TOKEN}"


async def test_an_echo_in_an_error_code_never_reaches_a_message(
    provider: DevFileSecretsProvider,
) -> None:
    """The product's own error is not kept, not even as the redacted error's context."""
    product = Product(leak_in_error)
    xdr = connector(xdr_definition(), provider, product)
    with pytest.raises(ConnectorError) as health:
        await xdr.health()
    with pytest.raises(ConnectorError) as events:
        await xdr.fetch_events(datetime.now(UTC))
    for caught in (health, events):
        assert clean(str(caught.value))
        assert "[redacted]" in str(caught.value)
        assert caught.value.__cause__ is None
        assert caught.value.__context__ is None


async def test_a_script_channel_answer_is_redacted(provider: DevFileSecretsProvider) -> None:
    product = Product(leak_secret)
    edr = broker(endpoint_definition(), provider, product)
    params = IsolateParams(device_ids=["device:a"], comment="c")
    session = edr.action_session(
        action_kind("endpoint.isolate"), params, dry_run=True, idempotency_key="k"
    )
    script = ScriptImplementation(
        script="connectors/defender-endpoint/actions/endpoint_isolate.py",
        script_sha256="0" * 64,
        uses=("machines_by_name", "machine_isolate"),
    )
    channel = BrokerChannel(session, script, params, base_path=MDE_BASE)
    answer = await channel.handle(
        {"call": "request", "name": "machines_by_name", "params": {"name": "laptop-zh-0412"}}
    )
    assert answer.error is None
    assert clean(answer.model_dump(mode="json"))


async def test_no_broker_object_shows_a_credential_in_its_repr(
    provider: DevFileSecretsProvider,
) -> None:
    product = Product(leak_secret)
    edr = broker(endpoint_definition(), provider, product)
    declarative = connector(endpoint_definition(), provider, product)
    await declarative.health()
    params = IsolateParams(device_ids=["device:a"], comment="c")
    session = edr.action_session(
        action_kind("endpoint.isolate"), params, dry_run=False, idempotency_key="k"
    )
    await session.send("health", Inputs(), base_path=MDE_BASE)
    oauth_instance = instance(
        "defender-endpoint",
        secret_refs={"api-token": "edr/client-secret"},
        oauth=OAuthClient(token_url=TOKEN_URL, client_id="knots"),
    )

    def token(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"access_token": ACCESS_TOKEN, "token_type": "Bearer", "expires_in": 3600}
        )

    oauth = build_auth(
        AuthSpec(scheme=AuthScheme.OAUTH2_CLIENT_CREDENTIALS, slot="api-token"),
        oauth_instance,
        provider,
        egress=EgressPolicy(["auth.bank.example"]),
        policy=HttpPolicy(),
        token_transport=httpx.MockTransport(token),
    )
    await oauth.headers()
    objects: list[object] = [
        edr,
        session,
        declarative,
        oauth,
        oauth_instance,
        oauth_instance.oauth,
        instance("defender-endpoint"),
        transport(provider, product),
        edr.render("health", Inputs(), base_path=MDE_BASE),
        Inputs(declared={"machineId": TOKEN}),
        build_auth(
            AuthSpec(scheme=AuthScheme.API_KEY_HEADER, slot="api-token", header="X-Api-Key"),
            instance("defender-endpoint"),
            provider,
            egress=EgressPolicy(["mock-world"]),
            policy=HttpPolicy(),
        ),
        provider,
    ]
    for value in objects:
        assert clean(repr(value)), type(value).__name__
        assert clean(str(value)), type(value).__name__
        assert "api-token" not in repr(value), type(value).__name__
    assert CLIENT_SECRET not in json.dumps(oauth_instance.model_dump())


def test_instance_validation_names_no_reference() -> None:
    with pytest.raises(ValueError, match="one line") as caught:
        ConnectorInstance(
            connector_id="defender-endpoint",
            base_url="http://mock-world",
            secret_refs={"api-token": "edr/MARKERSECRET\nx"},
        )
    assert "MARKERSECRET" not in str(caught.value)
