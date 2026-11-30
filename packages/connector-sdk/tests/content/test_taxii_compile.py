"""A TAXII 2.1 read compiles (AN-030, ADR 0030 CT1): ``mediaType: taxii``, ``taxii``
paging, a ``match[type]`` filter and Basic auth; ``match[...]`` outside a TAXII read and
``taxii`` paging without the media type are refused."""

from typing import Protocol

import pytest

from vibesoar_connector_sdk.content import DefinitionRefusedError, compile_definition
from vibesoar_connector_sdk.plan import AuthScheme, MediaType, PagingStrategy


class Variant(Protocol):
    def __call__(self, name: str, *replacements: str) -> bytes: ...


XDR = "defender-xdr-v1"
TAXII_ALERTS = (
    "path: /alerts_v2\n"
    '    query: { since: "{{ cursor.since | iso8601 }}", top: "{{ page.size }}" }\n'
    '    response: { envelope: { list: value, next: "@odata.nextLink" } }\n'
    "    paging: { strategy: next_link, keep: [since, until, skip, top] }",
    "path: /collections/indicators/objects/\n"
    '    query: { "match[type]": "indicator" }\n'
    "    response: { envelope: { list: objects, next: next } }\n"
    "    paging: { strategy: taxii }\n"
    "    mediaType: taxii",
)


def test_a_taxii_read_compiles(variant: Variant) -> None:
    data = variant(XDR, *TAXII_ALERTS, "scheme: bearer", "scheme: basic")
    compiled = compile_definition(data).compiled
    alerts = compiled.requests["alerts"]
    assert alerts.paging.strategy is PagingStrategy.TAXII
    assert alerts.media_type is MediaType.TAXII
    assert set(alerts.query) == {"match[type]"}
    assert compiled.auth.scheme is AuthScheme.BASIC


def test_taxii_paging_needs_the_media_type(variant: Variant) -> None:
    old, new = TAXII_ALERTS
    data = variant(XDR, old, new.replace("\n    mediaType: taxii", ""))
    with pytest.raises(DefinitionRefusedError):
        compile_definition(data)


def test_a_match_filter_outside_a_taxii_read_is_refused(variant: Variant) -> None:
    data = variant(XDR, 'top: "{{ page.size }}" }', 'top: "{{ page.size }}", "match[type]": "x" }')
    with pytest.raises(DefinitionRefusedError):
        compile_definition(data)
