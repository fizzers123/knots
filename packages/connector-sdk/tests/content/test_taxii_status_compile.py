"""``taxii_status`` (AN-034, ADR 0030 CT6): the TAXII status answers only the write request
of ``cti.publish_objects`` and the ``GET`` of the query ``cti.status``, each with the TAXII
media type and no paging. Every other position is ``taxii_status_not_allowed`` (CG10)."""

from typing import Final

import pytest

from vibesoar_connector_sdk.content import DefinitionRefusedError, compile_definition
from vibesoar_connector_sdk.content.guardrails import check_taxii_status
from vibesoar_connector_sdk.content.refusals import RefusalReason
from vibesoar_connector_sdk.plan import (
    CompiledDefinition,
    IdempotencyKind,
    MediaType,
    ResponseModel,
    ScriptImplementation,
)

NOT_ALLOWED: Final = RefusalReason.TAXII_STATUS_NOT_ALLOWED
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


def _compile(text: str) -> CompiledDefinition:
    return compile_definition(text.encode()).compiled


def _refused(text: str) -> set[tuple[str, RefusalReason]]:
    with pytest.raises(DefinitionRefusedError) as refused:
        _compile(text)
    return refused.value.reasons()


def test_the_publish_post_and_the_status_read_compile() -> None:
    compiled = _compile(PUBLISH)

    publish, status = compiled.requests["publish"], compiled.requests["status"]
    assert publish.response is not None
    assert publish.response.model is ResponseModel.TAXII_STATUS
    assert publish.media_type is MediaType.TAXII
    assert publish.idempotency.kind is IdempotencyKind.NONE
    assert status.response is not None
    assert status.response.model is ResponseModel.TAXII_STATUS
    assert check_taxii_status(compiled) == []


def test_a_health_request_may_not_answer_a_status() -> None:
    text = PUBLISH.replace(
        "    response: { model: status_ok }", "    response: { model: taxii_status }"
    )

    assert ("connector.health", NOT_ALLOWED) in _refused(text)


def test_another_query_kind_may_not_answer_a_status() -> None:
    text = PUBLISH.replace("    status: { request: status }", "    objects: { request: status }")

    assert ("connector.queries.objects", NOT_ALLOWED) in _refused(text)


def test_another_action_kind_may_not_answer_a_status() -> None:
    text = PUBLISH.replace(
        "    cti.publish_objects: { request: publish }",
        "    cti.publish_objects: { request: publish }\n    endpoint.isolate: { request: publish }",
    )

    assert ("connector.actions.endpoint.isolate", NOT_ALLOWED) in _refused(text)


def test_one_request_per_item_may_not_answer_a_status() -> None:
    text = PUBLISH.replace(
        "    cti.publish_objects: { request: publish }",
        "    cti.publish_objects: { request: publish, forEach: params.objects }",
    )

    assert ("connector.actions.cti.publish_objects", NOT_ALLOWED) in _refused(text)


def test_a_status_without_the_taxii_media_type_is_refused() -> None:
    text = PUBLISH.replace(
        '    path: "/status/{{ params.statusId | segment }}/"\n'
        "    response: { model: taxii_status }\n"
        "    mediaType: taxii\n",
        '    path: "/status/{{ params.statusId | segment }}/"\n'
        "    response: { model: taxii_status }\n",
    )

    refusals = _refused(text)
    assert ("requests.status.response", NOT_ALLOWED) in refusals
    assert ("connector.queries.status", NOT_ALLOWED) in refusals


def test_a_status_read_by_a_write_is_refused() -> None:
    text = PUBLISH.replace(
        '    path: "/status/{{ params.statusId | segment }}/"',
        '    path: "/status/{{ params.statusId | segment }}/"\n    idempotency: none',
    ).replace(
        "  status:\n    effect: read\n    method: GET",
        "  status:\n    effect: write\n    method: POST",
    )

    assert ("connector.queries.status", NOT_ALLOWED) in _refused(text)


def test_a_script_may_not_use_a_status_request() -> None:
    compiled = _compile(PUBLISH)
    assert compiled.connector is not None
    script = ScriptImplementation(
        script="connectors/taxii-cti-publish/actions/cti_publish_objects.py",
        script_sha256="0" * 64,
        uses=("status",),
    )
    connector = compiled.connector.model_copy(update={"actions": {"cti.publish_objects": script}})
    tampered = compiled.model_copy(update={"connector": connector})

    refusals = {(r.path, r.reason) for r in check_taxii_status(tampered)}
    assert refusals == {("connector.actions.cti.publish_objects", NOT_ALLOWED)}


def test_definitions_without_a_status_are_unchanged() -> None:
    text = PUBLISH.replace(
        "    response: { model: taxii_status }\n    mediaType: taxii\n    idempotency: none",
        "    mediaType: taxii\n    idempotency: none",
    )
    compiled = _compile(text)

    assert compiled.requests["publish"].response is None
    assert "taxii_status" not in compiled.requests["health"].model_dump_json()
