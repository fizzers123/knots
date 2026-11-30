"""``connectors/taxii-cti`` and its Bronze notebooks under the broker's rules (AN-032, ADR
0030 CT1, ADR 0021 ND1 to ND3):

- the definition compiles, only reads, sends the TAXII media type and leaves
  ``added_after``, ``limit`` and ``next`` to the broker;
- each notebook's declared requests compile with the capability's manifest to exactly the
  definition's requests (one source, one declaration of each request);
- the declared-request rules hold for the new source: a write in a Bronze notebook and an
  undeclared request are refused;
- sealing: every object of every page is sealed before anything is delivered; an object
  without ``modified`` and an oversize one are sealed as transport rejects and never
  delivered.
"""

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Final
from uuid import NAMESPACE_URL, uuid5

import pytest
from knots.notebook import Notebook

from vibesoar_connector_sdk.broker import DeclarativeConnector, Sealer
from vibesoar_connector_sdk.broker.seal import (
    SealCandidate,
    SealContext,
    SealReceipt,
    SealState,
    TransportReject,
)
from vibesoar_connector_sdk.content.capability import read_capability, read_capability_directory
from vibesoar_connector_sdk.content.notebooks import NotebookRefusedError
from vibesoar_connector_sdk.plan import CompiledDefinition, MediaType, Method, PagingStrategy
from vibesoar_connectors_mock import taxii
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import OPTIONAL_CONNECTORS, RequestEffect
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import NotebookRefusal

from .taxii_world import ROOT, World, definition

FOLDER: Final = ROOT / "capabilities" / "detection"
INTAKE: Final = "detection/bronze-taxii-cti"
REQUESTS: Final = "detection/bronze-taxii-cti-requests"
SEALED_AT: Final = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)


def compiled_notebooks() -> dict[str, CompiledDefinition | None]:
    compilation = read_capability_directory(FOLDER).compile()
    compilation.raise_if_refused()
    return {n.notebook_id: n.compiled for n in compilation.notebooks.values()}


def test_the_definition_reads_only_with_the_taxii_media_type() -> None:
    """The connector is optional: it is never activated at first start."""
    compiled = definition()
    assert compiled.id == "taxii-cti" == taxii.TAXII_ID
    assert "taxii-cti" in OPTIONAL_CONNECTORS
    assert {r.effect for r in compiled.requests.values()} == {RequestEffect.READ}
    assert {r.media_type for r in compiled.requests.values()} == {MediaType.TAXII}
    for name in ("feed", "objects"):
        request = compiled.requests[name]
        assert request.paging.strategy is PagingStrategy.TAXII
        assert not {"added_after", "limit", "next"} & set(request.query)
    assert set(compiled.requests["feed"].query) == {"match[type]"}
    assert {r.method for r in compiled.requests.values()} == {Method.GET}


def test_each_notebook_declares_exactly_the_definitions_requests() -> None:
    """AN-034 added the ``object`` request, for the query kind ``cti.object``."""
    notebooks = compiled_notebooks()
    expected = definition().requests
    for notebook_id, names in (
        (INTAKE, ("health", "feed")),
        (REQUESTS, ("health", "feed", "objects", "object")),
    ):
        compiled = notebooks[notebook_id]
        assert compiled is not None
        requests = compiled.requests
        assert set(requests) == set(names)
        for name in names:
            assert requests[name] == expected[name], (notebook_id, name)


def _files() -> dict[str, bytes]:
    return {
        str(p.relative_to(FOLDER)): p.read_bytes()
        for p in FOLDER.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    }


def _with_meta(
    files: dict[str, bytes], path: str, change: Callable[[dict[str, JsonValue]], None]
) -> dict[str, bytes]:
    notebook: dict[str, JsonValue] = json.loads(files[path])
    metadata = notebook["metadata"]
    assert isinstance(metadata, dict)
    knots = metadata["knots"]
    assert isinstance(knots, dict)
    change(knots)
    return {**files, path: json.dumps(notebook).encode()}


def test_a_write_in_a_bronze_notebook_is_refused() -> None:
    path = "bronze/bronze-taxii-cti.ipynb"

    def write(knots: dict[str, JsonValue]) -> None:
        requests = knots["requests"]
        assert isinstance(requests, dict)
        feed = requests["feed"]
        assert isinstance(feed, dict)
        feed.update(effect="write", method="POST")

    files = _with_meta(_files(), path, write)
    compilation = read_capability(Capability.DETECTION, files).compile()
    with pytest.raises(NotebookRefusedError) as refused:
        compilation.raise_if_refused()
    assert NotebookRefusal.WRITE_IN_READ_MODE in {r for _, r in refused.value.reasons()}


def test_an_undeclared_request_is_refused() -> None:
    notebook: dict[str, JsonValue] = json.loads(
        (FOLDER / "bronze" / "bronze-taxii-cti.ipynb").read_bytes()
    )
    cells = notebook["cells"]
    assert isinstance(cells, list)
    read = cells[3]
    assert isinstance(read, dict)
    read["source"] = ['knots.fetch("objects", since=knots.cursor())']
    problems = Notebook.parse(json.dumps(notebook).encode()).problems("bronze-taxii-cti")
    assert "request_undeclared" in {p.code for p in problems}


@dataclass
class Sink:
    """Confirms every candidate, as the Bronze writer does, and keeps what it was given."""

    calls: list[tuple[SealContext, tuple[SealCandidate, ...]]] = field(default_factory=list)

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> Sequence[SealReceipt]:
        self.calls.append((context, tuple(candidates)))
        return [self._receipt(context, c) for c in candidates]

    @staticmethod
    def _receipt(context: SealContext, candidate: SealCandidate) -> SealReceipt:
        digest = sha256(json.dumps(dict(candidate.payload), sort_keys=True).encode()).hexdigest()
        return SealReceipt(
            item_id=uuid5(NAMESPACE_URL, f"{context.source_id}\n{digest}\n{len(digest)}"),
            received_at=SEALED_AT,
            sha256=digest,
            size=candidate.size,
            state=SealState.REJECTED if candidate.reject is not None else SealState.STORED,
        )

    def candidates(self) -> list[SealCandidate]:
        return [c for _, found in self.calls for c in found]


def sealed(world: World, sink: Sink) -> DeclarativeConnector:
    return world.connector(sealer=Sealer(sink))


async def test_every_object_is_sealed_before_any_is_delivered(tmp_path: Path) -> None:
    world = World(tmp_path)
    sink = Sink()
    read = await sealed(world, sink).fetch_events_sealed(datetime(2026, 1, 1, tzinfo=UTC))
    assert len(read.value) == len(sink.candidates()) == 19
    assert {c.source_id for c, _ in sink.calls} == {"taxii-cti"}
    assert {c.request_name for c, _ in sink.calls} == {"feed"}
    assert [e.id for e in read.value] == [c.transport_id for c in sink.candidates()]
    assert read.sealed.rejects() == {}


async def test_an_object_without_modified_and_an_oversize_one_are_sealed_rejects(
    tmp_path: Path,
) -> None:
    """The objects are added to the tenant's content, made at the time of the test."""
    world = World(tmp_path)
    server = world.service.server("prod", "standard")
    software: dict[str, JsonValue] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": "indicator--3b6f1c2d-3e4f-5a6b-8c7d-9e0f1a2b3c4d",
        "pattern": "[ipv4-addr:value = '198.51.100.7']",
        "pattern_type": "stix",
        "valid_from": "2026-10-28T06:00:00.000Z",
    }
    big: dict[str, JsonValue] = {
        **software,
        "id": "indicator--4b6f1c2d-3e4f-5a6b-8c7d-9e0f1a2b3c4d",
        "modified": "2026-11-16T11:00:00.000Z",
        "description": "x" * (70 * 1024),
    }
    server.add(server.feed, software, world.now)
    server.add(server.feed, big, world.now)
    sink = Sink()
    read = await sealed(world, sink).fetch_events_sealed(datetime(2026, 1, 1, tzinfo=UTC))
    assert len(sink.candidates()) == 21
    assert len(read.value) == 19
    assert read.sealed.rejects() == {
        TransportReject.TRANSPORT_SCHEMA.value: 1,
        TransportReject.OVERSIZE.value: 1,
    }
    rejected: Mapping[str, object] = {
        str(c.reject): c.payload for c in sink.candidates() if c.reject is not None
    }
    assert len(rejected) == 2
