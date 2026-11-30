"""CG4's closed list of instance attributes a request path may name (AN-038): the shipped
``taxii-cti`` definition with its read collection taken from the instance compiles; every
other attribute in a path, and ``readCollections`` anywhere but one path segment (a query,
a body, a request header, a definition header, without ``| segment``), is refused. At
render the value must be one plain segment: ``..``, an encoded dot or slash, a slash and a
control character are refused, never escaped into the path."""

from pathlib import Path
from typing import Final

import pytest

from vibesoar_connector_sdk.broker import BrokerRefusal, Inputs
from vibesoar_connector_sdk.broker.render import RenderRefused, render_path
from vibesoar_connector_sdk.content import (
    DefinitionRefusedError,
    Guardrail,
    RefusalReason,
    compile_definition,
)
from vibesoar_connector_sdk.content.guardrails import INSTANCE_ATTRIBUTES, INSTANCE_PATH_ATTRIBUTES
from vibesoar_connector_sdk.plan import Template

ROOT: Final = Path(__file__).resolve().parents[4]
TAXII: Final = ROOT / "connectors" / "taxii-cti" / "connector.yaml"
FEED_PATH: Final = "path: /collections/ebc76be2-9180-5b2d-810d-269de39a3b17/objects/"
ROOT_RELATIVE: Final = (
    ("basePath: /taxii/api1", 'basePath: ""'),
    (FEED_PATH, 'path: "/collections/{{ instance.readCollections | segment }}/objects/"'),
)


def taxii(*replacements: tuple[str, str]) -> bytes:
    text = TAXII.read_text(encoding="utf-8")
    for old, new in replacements:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text.encode("utf-8")


def refused(data: bytes) -> set[tuple[str, RefusalReason, Guardrail | None]]:
    with pytest.raises(DefinitionRefusedError) as caught:
        compile_definition(data)
    return {(r.path, r.reason, r.guardrail) for r in caught.value.refusals}


def test_the_list_is_closed_and_holds_the_read_collection_only() -> None:
    assert frozenset({"readCollections"}) == INSTANCE_PATH_ATTRIBUTES
    assert not INSTANCE_PATH_ATTRIBUTES & INSTANCE_ATTRIBUTES


def test_a_root_relative_read_names_the_instances_collection_as_one_segment() -> None:
    compiled = compile_definition(taxii(*ROOT_RELATIVE)).compiled
    assert compiled.connector is not None
    assert compiled.connector.base_path == ""
    feed = compiled.requests["feed"].path
    [placeholder] = feed.placeholders()
    assert placeholder.ref == ("instance", "readCollections")
    assert placeholder.filter is not None
    assert placeholder.filter.value == "segment"


@pytest.mark.parametrize(
    "attribute", ["instanceId", "apiRoot", "advisoryCollections", "publishCollections", "token"]
)
def test_any_other_attribute_in_a_path_is_refused(attribute: str) -> None:
    data = taxii(
        (FEED_PATH, f'path: "/collections/{{{{ instance.{attribute} | segment }}}}/objects/"')
    )
    assert refused(data) == {
        ("requests.feed.path", RefusalReason.INSTANCE_ATTRIBUTE_UNKNOWN, Guardrail.CG4)
    }


def test_without_segment_the_read_collection_is_refused() -> None:
    data = taxii((FEED_PATH, 'path: "/collections/{{ instance.readCollections }}/objects/"'))
    assert refused(data) == {
        (
            "requests.feed.path",
            RefusalReason.PATH_PLACEHOLDER_WITHOUT_SEGMENT,
            Guardrail.CG3,
        )
    }


def test_cg4_alone_refuses_it_for_a_compiled_value_written_past_cg3() -> None:
    from vibesoar_connector_sdk.content.guardrails import _instance_attribute_allowed
    from vibesoar_connector_sdk.plan import Placeholder

    bare = Placeholder(ref=("instance", "readCollections"))
    assert not _instance_attribute_allowed(bare, "path")


def test_the_read_collection_in_a_query_is_refused() -> None:
    data = taxii(
        (
            '"match[type]": identity,',
            '"match[id]": "{{ instance.readCollections }}"\n      "match[type]": identity,',
        )
    )
    assert refused(data) == {
        ("requests.feed.query.match_id_", RefusalReason.INSTANCE_ATTRIBUTE_UNKNOWN, Guardrail.CG4)
    }


def test_the_read_collection_in_a_body_is_refused() -> None:
    publish = ROOT / "connectors" / "taxii-cti-publish" / "connector.yaml"
    text = publish.read_text(encoding="utf-8")
    old = 'body: { objects: "{{ params.objects | json }}" }'
    assert text.count(old) == 1
    new = 'body: { objects: "{{ params.objects | json }}", c: "{{ instance.readCollections }}" }'
    assert refused(text.replace(old, new).encode("utf-8")) == {
        ("requests.publish.body.c", RefusalReason.INSTANCE_ATTRIBUTE_UNKNOWN, Guardrail.CG4)
    }


def test_the_read_collection_in_a_request_header_is_refused() -> None:
    data = taxii(
        (
            "    paging: { strategy: taxii }\n    mediaType: taxii\n  objects:",
            "    paging: { strategy: taxii }\n    mediaType: taxii\n"
            '    headers: { X-Collection: "{{ instance.readCollections }}" }\n  objects:',
        )
    )
    assert refused(data) == {
        (
            "requests.feed.headers.X-Collection",
            RefusalReason.INSTANCE_ATTRIBUTE_UNKNOWN,
            Guardrail.CG4,
        )
    }


def test_the_read_collection_in_a_definition_header_is_refused() -> None:
    data = taxii(
        (
            'X-Mock-World-Tenant: "{{ instance.tenant }}" # an instance attribute (CG4)',
            'X-Mock-World-Tenant: "{{ instance.readCollections }}"',
        )
    )
    assert refused(data) == {
        ("headers.X-Mock-World-Tenant", RefusalReason.INSTANCE_ATTRIBUTE_UNKNOWN, Guardrail.CG4)
    }


def test_the_tenant_header_of_every_shipped_definition_still_compiles() -> None:
    """The header rule now names :data:`INSTANCE_ATTRIBUTES` too; content uses ``tenant``."""
    for path in sorted((ROOT / "connectors").glob("*/connector.yaml")):
        compile_definition(path.read_bytes())


def feed_template() -> Template:
    return compile_definition(taxii(*ROOT_RELATIVE)).compiled.requests["feed"].path


def test_the_instances_collection_renders_below_the_root() -> None:
    collection = "11111111-2222-4333-8444-555555555555"
    inputs = Inputs(instance={"tenant": "prod", "readCollections": collection})
    assert render_path(feed_template(), "", inputs) == f"/collections/{collection}/objects/"


@pytest.mark.parametrize(
    "value",
    [
        "..",
        ".",
        ".hidden",
        "%2e%2e",
        "%2E%2E",
        "a/b",
        "/",
        "a\\b",
        "a%2Fb",
        "x\ny",
        "x\x00",
        "",
        "a b",
    ],
)
def test_a_value_that_is_not_one_plain_segment_is_refused(value: str) -> None:
    inputs = Inputs(instance={"tenant": "prod", "readCollections": value})
    with pytest.raises(RenderRefused) as caught:
        render_path(feed_template(), "", inputs)
    assert caught.value.code is BrokerRefusal.PATH_REFUSED


def test_without_the_attribute_the_read_is_refused() -> None:
    with pytest.raises(RenderRefused) as caught:
        render_path(feed_template(), "", Inputs(instance={"tenant": "prod"}))
    assert caught.value.code is BrokerRefusal.INPUT_REFUSED
