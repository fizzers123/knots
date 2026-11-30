"""The broker against a scripted TAXII 2.1 server (AN-030, ADR 0030 CT1): the TAXII media
type sent and checked, the ``taxii`` paging loop with the cursor from
``X-TAXII-Date-Added-Last``, errors read from TAXII or plain JSON, and Basic auth."""

import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Final
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from vibesoar_connector_sdk import ConnectorError, DevFileSecretsProvider, PermanentConnectorError
from vibesoar_connector_sdk.broker import BrokerRefusal, BrokerRefusedError, BrokerResponseError
from vibesoar_connector_sdk.broker.render import Inputs
from vibesoar_connector_sdk.plan import (
    AuthScheme,
    AuthSpec,
    CompiledDefinition,
    ConnectorPlan,
    Envelope,
    Limits,
    MediaType,
    Method,
    Paging,
    PagingStrategy,
    RequestSpec,
    ResponseSpec,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import RequestEffect
from vibesoar_contracts.enums import Capability

from .conftest import Product, broker, tpl

MEDIA: Final = "application/taxii+json;version=2.1"
CURSOR: Final = datetime(2026, 10, 27, 8, 0, tzinfo=UTC)
BASE: Final = "/taxii/root"
READER: Final = "cti-reader:MARKERSECRET-" + "p" * 16


def objects_request() -> RequestSpec:
    return RequestSpec(
        name="objects",
        effect=RequestEffect.READ,
        method=Method.GET,
        path=tpl("/collections/indicators/objects/"),
        query={"match[type]": tpl("indicator")},
        response=ResponseSpec(envelope=Envelope(items_field="objects", next_link_field="next")),
        paging=Paging(strategy=PagingStrategy.TAXII),
        media_type=MediaType.TAXII,
    )


def definition(scheme: AuthScheme = AuthScheme.BEARER, max_pages: int = 200) -> CompiledDefinition:
    return CompiledDefinition(
        id="taxii-cti",
        product="TAXII 2.1",
        capabilities=(Capability.DETECTION,),
        auth=AuthSpec(scheme=scheme, slot="api-token"),
        requests={"objects": objects_request()},
        connector=ConnectorPlan(base_path=BASE, queries={"objects": "objects"}),
        limits=Limits(page_size=2, max_pages=max_pages),
    )


@pytest.fixture
def taxii_provider(tmp_path: Path) -> DevFileSecretsProvider:
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps({"taxii-cti/api-token": READER}))
    return DevFileSecretsProvider(path)


def page(
    items: int,
    *,
    more: bool,
    follow: str | None = None,
    added: str | None = None,
    content_type: str = MEDIA,
) -> httpx.Response:
    body: dict[str, JsonValue] = {
        "more": more,
        "objects": [
            {"type": "indicator", "id": f"indicator--00000000-0000-4000-8000-{n:012x}"}
            for n in range(items)
        ],
    }
    if follow is not None:
        body["next"] = follow
    headers = {"Content-Type": content_type}
    if added is not None:
        headers["X-TAXII-Date-Added-Last"] = added
    return httpx.Response(200, content=json.dumps(body).encode(), headers=headers)


def query_of(request: httpx.Request) -> dict[str, list[str]]:
    return parse_qs(urlsplit(str(request.url)).query)


async def collect(
    provider: DevFileSecretsProvider, product: Product, compiled: CompiledDefinition | None = None
) -> tuple[int, int, datetime | None]:
    reader = broker(compiled or definition(), provider, product).reader()
    collected = await reader.collect("objects", Inputs(cursor_since=CURSOR), base_path=BASE)
    return len(collected.items), collected.pages, collected.cursor


async def test_pages_follow_more_and_the_opaque_next(
    taxii_provider: DevFileSecretsProvider,
) -> None:
    product = Product(
        page(2, more=True, follow="b3BhcXVlLTI=", added="2026-10-27T08:01:00.000Z"),
        page(1, more=False, added="2026-10-27T08:02:00.500Z"),
    )
    items, pages, cursor = await collect(taxii_provider, product)
    assert (items, pages) == (3, 2)
    assert cursor == datetime(2026, 10, 27, 8, 2, 0, 500000, tzinfo=UTC)
    first, second = product.requests
    assert first.headers["Accept"] == MEDIA
    assert query_of(first) == {
        "match[type]": ["indicator"],
        "limit": ["2"],
        "added_after": ["2026-10-27T08:00:00.000000Z"],
    }
    assert query_of(second)["next"] == ["b3BhcXVlLTI="]
    assert query_of(second)["added_after"] == ["2026-10-27T08:00:00.000000Z"]
    assert first.url.path == "/taxii/root/collections/indicators/objects/"


async def test_a_final_empty_page_and_a_short_page_with_more(
    taxii_provider: DevFileSecretsProvider,
) -> None:
    product = Product(
        page(1, more=True, follow="cDI=", added="2026-10-27T08:01:00Z"),
        page(2, more=True, follow="cDM=", added="2026-10-27T08:03:00Z"),
        page(0, more=False),
    )
    items, pages, cursor = await collect(taxii_provider, product)
    assert (items, pages) == (3, 3)
    assert cursor == datetime(2026, 10, 27, 8, 3, tzinfo=UTC)


async def test_a_missing_next_continues_after_the_date_added(
    taxii_provider: DevFileSecretsProvider,
) -> None:
    product = Product(
        page(2, more=True, added="2026-10-27T08:05:00Z"), page(1, more=False, added=None)
    )
    items, _pages, cursor = await collect(taxii_provider, product)
    assert items == 3
    assert query_of(product.requests[1])["added_after"] == ["2026-10-27T08:05:00.000000Z"]
    assert "next" not in query_of(product.requests[1])
    assert cursor == datetime(2026, 10, 27, 8, 5, tzinfo=UTC)


async def test_charset_is_accepted_and_another_version_refused(
    taxii_provider: DevFileSecretsProvider,
) -> None:
    charset = Product(page(1, more=False, content_type=MEDIA + ";charset=utf-8"))
    assert (await collect(taxii_provider, charset))[0] == 1
    for content_type in ("application/taxii+json;version=2.0", "application/json"):
        product = Product(page(1, more=False, content_type=content_type))
        with pytest.raises(BrokerResponseError) as caught:
            await collect(taxii_provider, product)
        assert caught.value.code is BrokerRefusal.ENVELOPE_INVALID
        assert "media_type_refused" in str(caught.value)


async def test_stalled_paging_and_too_many_pages(taxii_provider: DevFileSecretsProvider) -> None:
    with pytest.raises(BrokerResponseError) as stalled:
        await collect(taxii_provider, Product(page(1, more=True)))
    assert stalled.value.code is BrokerRefusal.ENVELOPE_INVALID
    assert "paging_stalled" in str(stalled.value)
    tokens = (page(0, more=True, follow=f"n{n}") for n in range(10))
    with pytest.raises(BrokerResponseError) as many:
        await collect(taxii_provider, Product(*tokens), definition(max_pages=3))
    assert many.value.code is BrokerRefusal.TOO_MANY_PAGES


async def test_a_plain_json_error_is_read_by_its_code(
    taxii_provider: DevFileSecretsProvider,
) -> None:
    error = {"title": "Collection 203.0.113.47 not found", "error_code": "COLLECTION_NOT_FOUND"}
    product = Product(
        httpx.Response(
            403,
            content=json.dumps(error).encode(),
            headers={"Content-Type": "application/json; charset=utf-8"},
        )
    )
    with pytest.raises(PermanentConnectorError) as caught:
        await collect(taxii_provider, product)
    message = str(caught.value)
    assert "HTTP 403" in message
    assert "COLLECTION_NOT_FOUND" in message
    assert "203.0.113.47" not in message


async def test_basic_auth_sends_the_pair_and_refuses_a_value_without_a_colon(
    taxii_provider: DevFileSecretsProvider, tmp_path: Path
) -> None:
    product = Product(page(0, more=False))
    await collect(taxii_provider, product, definition(AuthScheme.BASIC))
    sent = product.requests[0].headers["Authorization"]
    assert sent == "Basic " + base64.b64encode(READER.encode()).decode()
    path = tmp_path / "plain.json"
    path.write_text(json.dumps({"taxii-cti/api-token": "no-colon-MARKERSECRET"}))
    with pytest.raises(BrokerRefusedError) as caught:
        await collect(DevFileSecretsProvider(path), Product(), definition(AuthScheme.BASIC))
    assert caught.value.code is BrokerRefusal.SECRET_UNAVAILABLE


BASIC_TOKEN: Final = base64.b64encode(READER.encode()).decode()
PASSWORD: Final = READER.partition(":")[2]


def echo(status: int, value: str) -> httpx.Response:
    """A product that echoes a credential: in a TAXII envelope, or in an error body."""
    if status == 200:
        body: dict[str, JsonValue] = {
            "more": False,
            "objects": [
                {
                    "type": "note",
                    "id": "note--00000000-0000-4000-8000-000000000001",
                    "content": f"seen Authorization: Basic {value}",
                    "abstract": value,
                }
            ],
        }
        return httpx.Response(
            200, content=json.dumps(body).encode(), headers={"Content-Type": MEDIA}
        )
    error = {"title": f"bad credentials {value}", "error_code": value, "description": value}
    return httpx.Response(
        status, content=json.dumps(error).encode(), headers={"Content-Type": "application/json"}
    )


@pytest.mark.parametrize("value", [BASIC_TOKEN, PASSWORD], ids=["token", "password"])
async def test_basic_credentials_echoed_in_an_answer_are_redacted(
    taxii_provider: DevFileSecretsProvider, value: str, caplog: pytest.LogCaptureFixture
) -> None:
    reader = broker(
        definition(AuthScheme.BASIC), taxii_provider, Product(echo(200, value))
    ).reader()
    collected = await reader.collect("objects", Inputs(cursor_since=CURSOR), base_path=BASE)
    answer = json.dumps(collected.items)
    assert value not in answer
    assert "MARKERSECRET" not in answer
    assert value not in caplog.text


@pytest.mark.parametrize("status", [401, 500])
@pytest.mark.parametrize("value", [BASIC_TOKEN, PASSWORD], ids=["token", "password"])
async def test_basic_credentials_echoed_in_an_error_are_redacted(
    taxii_provider: DevFileSecretsProvider,
    value: str,
    status: int,
    caplog: pytest.LogCaptureFixture,
) -> None:
    reader = broker(
        definition(AuthScheme.BASIC), taxii_provider, Product(echo(status, value))
    ).reader()
    with pytest.raises(ConnectorError) as caught:
        await reader.collect("objects", Inputs(cursor_since=CURSOR), base_path=BASE)
    for text in (str(caught.value), repr(caught.value), caplog.text):
        assert value not in text
        assert "MARKERSECRET" not in text


async def test_an_answer_that_is_not_a_json_object_is_refused(
    taxii_provider: DevFileSecretsProvider,
) -> None:
    """AN-032: every TAXII 2.1 resource is a JSON object, so a list (the mock world's
    malformed fault) is no TAXII answer, also for a health request read as ``status_ok``."""
    malformed = httpx.Response(
        200, content=b'[{"@knots.fault":"malformed"}]', headers={"Content-Type": MEDIA}
    )
    with pytest.raises(BrokerResponseError) as refused:
        await collect(taxii_provider, Product(malformed))
    assert refused.value.code is BrokerRefusal.ENVELOPE_INVALID
