"""The broker's TAXII status (AN-034, ADR 0030 CT6) against a scripted TAXII 2.1 server:

- ``cti.publish_objects`` answering ``taxii_status``: the run's result carries the status's
  id, state and counts, never an object id or a message; an invalid status is
  ``envelope_invalid``; a dry run and a ``testing`` run send nothing;
- the query ``cti.status``: one item, the same summary, without a list envelope; every
  other list read without an envelope stays ``definition_unsupported``;
- a TAXII read's ``added_after`` from the query's params: only under ``taxii`` paging,
  never before the epoch, never another key.
"""

import json
from pathlib import Path
from typing import Final
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    BrokerResponseError,
    DeclarativeConnector,
    run_marks,
)
from vibesoar_connector_sdk.content import compile_definition
from vibesoar_connector_sdk.kinds.cti import PublishObjectsParams
from vibesoar_connector_sdk.plan import (
    CompiledDefinition,
    Paging,
    PagingStrategy,
    ResponseModel,
    ResponseSpec,
)
from vibesoar_contracts.base import JsonValue

from .conftest import Product, broker

MEDIA: Final = "application/taxii+json;version=2.1"
COLLECTION: Final = "f2f265ab-38aa-5470-bad4-875f14209a37"
SIGHTING: Final = "sighting--3c1f9a2e-7b3d-5e60-8a1c-2d4e6f8a0b13"
WRITER: Final = "tok-MARKERTOKEN-writer-" + "w" * 16
PUBLISH: Final = """\
schemaVersion: 1
id: taxii-cti-publish
product: "TAXII 2.1 server (sightings)"
capabilities: [detection]
auth: { scheme: bearer, slot: api-token }
connector:
  basePath: /taxii/api1
  health: { request: health }
  actions:
    cti.publish_objects: { request: publish }
  queries:
    status: { request: status }
requests:
  health:
    effect: read
    method: GET
    path: /
    response: { model: status_ok }
    mediaType: taxii
  publish:
    effect: write
    method: POST
    path: "/collections/{{ params.collectionId | segment }}/objects/"
    body: { objects: "{{ params.objects | json }}" }
    response: { model: taxii_status }
    mediaType: taxii
    idempotency: none
  status:
    effect: read
    method: GET
    path: "/status/{{ params.statusId | segment }}/"
    response: { model: taxii_status }
    mediaType: taxii
limits: { pageSize: 500, maxPages: 200 }
"""
READ: Final = """\
schemaVersion: 1
id: taxii-cti
product: "TAXII 2.1 server"
capabilities: [detection]
auth: { scheme: bearer, slot: api-token }
connector:
  basePath: /taxii/api1
  queries:
    objects: { request: objects }
requests:
  objects:
    effect: read
    method: GET
    path: "/collections/{{ params.collectionId | segment }}/objects/"
    query: { "match[type]": sighting }
    response: { envelope: { list: objects, next: next } }
    paging: { strategy: taxii }
    mediaType: taxii
limits: { pageSize: 100, maxPages: 10 }
"""


def compiled(text: str) -> CompiledDefinition:
    return compile_definition(text.encode()).compiled


@pytest.fixture
def secrets(tmp_path: Path) -> DevFileSecretsProvider:
    path = tmp_path / "secrets.json"
    path.write_text(
        json.dumps({"taxii-cti-publish/api-token": WRITER, "taxii-cti/api-token": WRITER})
    )
    return DevFileSecretsProvider(path)


def connector(
    definition: CompiledDefinition, secrets: DevFileSecretsProvider, product: Product
) -> DeclarativeConnector:
    return DeclarativeConnector(definition, broker(definition, secrets, product))


def status(**changes: JsonValue) -> httpx.Response:
    body: dict[str, JsonValue] = {
        "id": "2d6c1f4a-8b3e-4a7d-9c52-6e1f0b8a3d47",
        "status": "pending",
        "request_timestamp": "2026-11-17T12:00:00.000Z",
        "total_count": 2,
        "success_count": 1,
        "successes": [{"id": SIGHTING, "version": "2026-11-17T12:00:00.000Z", "message": "x"}],
        "failure_count": 1,
        "failures": [{"id": "identity--x", "message": "a product's own text"}],
        "pending_count": 0,
        "pendings": [],
    }
    body.update(changes)
    return httpx.Response(
        202, content=json.dumps(body).encode(), headers={"Content-Type": f"{MEDIA}; charset=utf-8"}
    )


def params() -> PublishObjectsParams:
    sighting: dict[str, JsonValue] = {
        "type": "sighting",
        "spec_version": "2.1",
        "id": SIGHTING,
        "object_marking_refs": ["marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"],
    }
    return PublishObjectsParams(collection_id=COLLECTION, objects=[sighting])


SUMMARY: Final[dict[str, JsonValue]] = {
    "statusId": "2d6c1f4a-8b3e-4a7d-9c52-6e1f0b8a3d47",
    "status": "pending",
    "totalCount": 2,
    "successCount": 1,
    "failureCount": 1,
    "pendingCount": 0,
}


async def test_the_publish_result_is_the_status_summary_and_nothing_else(
    secrets: DevFileSecretsProvider,
) -> None:
    product = Product(status())

    result = await connector(compiled(PUBLISH), secrets, product).execute(
        "cti.publish_objects", params(), dry_run=False, idempotency_key="cti-sighting:k"
    )

    assert result.data == SUMMARY
    assert SIGHTING not in json.dumps(result.model_dump(mode="json"))
    assert "a product's own text" not in json.dumps(result.model_dump(mode="json"))
    assert result.targets == [f"share:taxii.{COLLECTION}"]
    [request] = product.requests
    assert request.method == "POST"
    assert request.url.path == f"/taxii/api1/collections/{COLLECTION}/objects/"
    assert request.headers["Content-Type"] == MEDIA
    assert request.headers["Accept"] == MEDIA
    assert json.loads(request.content) == {"objects": params().model_dump(mode="json")["objects"]}
    assert "idempotency-key" not in request.headers


@pytest.mark.parametrize(
    "answer",
    [
        status(status="done"),
        status(total_count=-1),
        status(id="a/b"),
        httpx.Response(202, content=b"[]", headers={"Content-Type": MEDIA}),
    ],
)
async def test_an_invalid_status_is_envelope_invalid(
    secrets: DevFileSecretsProvider, answer: httpx.Response
) -> None:
    with pytest.raises(BrokerResponseError) as failed:
        await connector(compiled(PUBLISH), secrets, Product(answer)).execute(
            "cti.publish_objects", params(), dry_run=False, idempotency_key="cti-sighting:k"
        )
    assert failed.value.code is BrokerRefusal.ENVELOPE_INVALID


async def test_a_dry_run_and_a_testing_run_send_nothing(
    secrets: DevFileSecretsProvider,
) -> None:
    product = Product(status())
    publisher = connector(compiled(PUBLISH), secrets, product)

    preview = await publisher.execute(
        "cti.publish_objects", params(), dry_run=True, idempotency_key="cti-sighting:k"
    )
    with run_marks(testing=True), pytest.raises(BrokerRefusedError) as refused:
        await publisher.execute(
            "cti.publish_objects", params(), dry_run=False, idempotency_key="cti-sighting:k"
        )

    assert preview.dry_run
    assert refused.value.code is BrokerRefusal.TESTING_DRY_RUN_ONLY
    assert product.requests == []


async def test_the_status_query_answers_one_summary(secrets: DevFileSecretsProvider) -> None:
    product = Product(status(status="complete", success_count=2, failure_count=0))

    result = await connector(compiled(PUBLISH), secrets, product).query(
        "status", {"statusId": SUMMARY["statusId"]}
    )

    assert result.items == [{**SUMMARY, "status": "complete", "successCount": 2, "failureCount": 0}]
    [request] = product.requests
    assert request.method == "GET"
    assert request.url.path == f"/taxii/api1/status/{SUMMARY['statusId']}/"
    assert request.url.query == b""


async def test_a_status_id_that_is_not_a_segment_is_refused(
    secrets: DevFileSecretsProvider,
) -> None:
    product = Product(status())
    with pytest.raises(BrokerRefusedError) as refused:
        await connector(compiled(PUBLISH), secrets, product).query("status", {"statusId": "../x"})
    assert refused.value.code is BrokerRefusal.PARAMS_REFUSED
    assert product.requests == []


def test_every_other_list_read_without_an_envelope_stays_unsupported(
    secrets: DevFileSecretsProvider,
) -> None:
    """Built past the compiler (as a tampered value would be): the load check refuses."""
    definition = compiled(READ)
    objects = definition.requests["objects"].model_copy(
        update={
            "response": ResponseSpec(model=ResponseModel.TAXII_STATUS),
            "paging": Paging(strategy=PagingStrategy.NONE),
        }
    )
    tampered = definition.model_copy(update={"requests": {"objects": objects}})

    with pytest.raises(BrokerRefusedError) as refused:
        connector(tampered, secrets, Product())
    assert refused.value.code is BrokerRefusal.DEFINITION_UNSUPPORTED

    executed = objects.model_copy(
        update={"response": ResponseSpec(model=ResponseModel.EXECUTION_RESULT)}
    )
    with pytest.raises(BrokerRefusedError) as again:
        connector(
            definition.model_copy(update={"requests": {"objects": executed}}), secrets, Product()
        )
    assert again.value.code is BrokerRefusal.DEFINITION_UNSUPPORTED


def empty() -> httpx.Response:
    return httpx.Response(
        200,
        content=json.dumps({"more": False, "objects": []}).encode(),
        headers={"Content-Type": MEDIA},
    )


def query_of(request: httpx.Request) -> dict[str, list[str]]:
    return parse_qs(urlsplit(str(request.url)).query)


async def test_a_taxii_read_starts_after_the_querys_added_after(
    secrets: DevFileSecretsProvider,
) -> None:
    product = Product(empty())
    reader = connector(compiled(READ), secrets, product)

    await reader.query(
        "objects", {"collectionId": COLLECTION, "addedAfter": "2026-11-17T11:59:55Z"}
    )
    await reader.query("objects", {"collectionId": COLLECTION})

    with_since, without = product.requests
    assert query_of(with_since) == {
        "match[type]": ["sighting"],
        "limit": ["100"],
        "added_after": ["2026-11-17T11:59:55.000000Z"],
    }
    assert query_of(without) == {"match[type]": ["sighting"], "limit": ["100"]}


@pytest.mark.parametrize("since", ["1969-12-31T23:59:59Z", "yesterday", "2026-11-17T12:00:00"])
async def test_an_added_after_before_the_epoch_or_not_a_time_is_refused(
    secrets: DevFileSecretsProvider, since: str
) -> None:
    product = Product(empty())
    with pytest.raises(BrokerRefusedError) as refused:
        await connector(compiled(READ), secrets, product).query(
            "objects", {"collectionId": COLLECTION, "addedAfter": since}
        )
    assert refused.value.code in {BrokerRefusal.INPUT_REFUSED, BrokerRefusal.PARAMS_REFUSED}
    assert product.requests == []


async def test_added_after_reaches_only_a_taxii_pager(secrets: DevFileSecretsProvider) -> None:
    """Without ``taxii`` paging the param goes nowhere: no free-form query."""
    definition = compiled(READ)
    objects = definition.requests["objects"].model_copy(
        update={"paging": Paging(strategy=PagingStrategy.NONE)}
    )
    product = Product(empty())

    await connector(
        definition.model_copy(update={"requests": {"objects": objects}}), secrets, product
    ).query("objects", {"collectionId": COLLECTION, "addedAfter": "2026-11-17T11:59:55Z"})

    [request] = product.requests
    assert "added_after" not in query_of(request)
