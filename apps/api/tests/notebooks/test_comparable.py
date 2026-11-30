"""What a first notebook of a source is compared with (``facts.comparable_to``, NB-025), on
the shipped ``capabilities/`` and the shipped definitions of ``connectors/``. A KNOTS release
moves every source onto notebooks; a move that changes nothing needs no owner approval, and
a notebook that changes a read or an effect is still seen (K5)."""

import copy
import json
from pathlib import Path
from typing import Final

import pytest

from vibesoar_api.connector_content import validation
from vibesoar_api.notebooks import facts
from vibesoar_api.notebooks.content import NotebookAt, Snapshot, snapshot_of
from vibesoar_connector_sdk.content.compiler import compile_definition
from vibesoar_connector_sdk.content.folder import read_directory
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.plan import CompiledDefinition, Effect
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_policy.notebooks import owner_approval_required

ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
CONNECTORS: Final = ROOT / "connectors"

CONNECTOR_ONLY: Final = frozenset(
    {
        "detection/bronze-defender-endpoint",
        "firewall_policy/bronze-fortigate",
        "firewall_policy/bronze-fortinac",
        "identity/bronze-active-directory",
        "identity/bronze-citrix",
        "identity/bronze-entra-id",
        "sandbox/bronze-anyrun",
        "ticketing/bronze-tenable",
    }
)
"""The intake notebooks of the products whose definition has actions and reads in its
connector block only (the eight NB-024 found refused ``owner_approval_missing``)."""


def _folder(capability: Path) -> dict[str, bytes]:
    return {
        p.relative_to(capability).as_posix(): p.read_bytes()
        for p in sorted(capability.rglob("*"))
        if p.is_file()
    }


def _files() -> dict[Capability, dict[str, bytes]]:
    return {Capability(c.name): _folder(c) for c in sorted(CAPABILITIES.iterdir()) if c.is_dir()}


@pytest.fixture(scope="module")
def shipped() -> Snapshot:
    return snapshot_of("shipped", _files())


def _definition(source_id: str) -> CompiledDefinition:
    folder = read_directory(CONNECTORS / source_id)
    return compile_definition(
        folder.definition, scripts=folder.scripts, expected_id=source_id
    ).compiled


def _compiled(at: NotebookAt | None) -> CompiledDefinition:
    assert at is not None
    assert at.compilation is not None, at.invalid
    assert at.compilation.compiled is not None, at.invalid
    return at.compilation.compiled


def _owner(at: NotebookAt, prod: CompiledDefinition, candidate: CompiledDefinition) -> bool:
    """What the sync records as ``owner_approval_required`` for a first notebook."""
    flags = validation.flags_against(facts.comparable_to(prod, at.kind, candidate), candidate)
    return flags.owner_approval_required or owner_approval_required(
        at.kind, facts.notebook_summary(None, at)
    )


def _changed(shipped: Snapshot, notebook_id: str, edit: str) -> NotebookAt:
    """The shipped notebook with one declared read changed: a ``$filter`` on its events or
    inventory request, or a mapped field of its record. The source's requests notebook
    gets the same edit where it declares the request (one declaration per source, NB-011's
    ``request_conflict``)."""
    capability, stem = notebook_id.split("/")
    files = _files()
    folder = files[Capability(capability)]
    document = json.loads(folder[file_of(stem)])
    requests = document["metadata"]["knots"]["requests"]
    name = next(n for n, r in requests.items() if "record" in r)
    request = copy.deepcopy(requests[name])
    if edit == "query":
        request.setdefault("query", {})["$filter"] = "severity eq high"
    else:
        first = sorted(request["record"])[0]
        request["record"][first] = "/changed"
    for file in (file_of(stem), file_of(f"{stem}-requests")):
        if file not in folder:
            continue
        other = json.loads(folder[file])
        declared = other["metadata"]["knots"]["requests"]
        if name in declared:
            declared[name] = request
            folder[file] = json.dumps(other, indent=1).encode()
    at = snapshot_of("changed", files).notebook(Capability(capability), stem)
    assert at is not None
    return at


def test_every_shipped_request_notebook_compiles(shipped: Snapshot) -> None:
    """32 of them, with Exabeam's intake (FT-021) and taxii-cti's two (AN-032)."""
    kinds = {NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS}
    found = [a for a in shipped.notebooks.values() if a.kind in kinds]
    assert len(found) == 32
    assert set(CONNECTOR_ONLY) <= set(shipped.notebooks)
    for at in found:
        _compiled(at)


@pytest.mark.parametrize("notebook_id", sorted(CONNECTOR_ONLY))
def test_a_connector_only_product_moves_without_owner_approval(
    shipped: Snapshot, notebook_id: str
) -> None:
    """Like with like: the connector block's reads compare as the source block, without its
    actions."""
    at = shipped.notebooks[notebook_id]
    assert at.kind is NotebookKind.BRONZE_INTAKE
    candidate = _compiled(at)
    prod = _definition(candidate.id)
    assert prod.source is None
    assert prod.connector is not None
    assert prod.connector.actions
    against = facts.comparable_to(prod, at.kind, candidate)
    assert against.connector is None
    assert against.source is not None
    assert against.source.health == prod.connector.health
    assert against.source.events == prod.connector.events
    assert against.source.inventory == prod.connector.inventory
    flags = validation.flags_against(against, candidate)
    assert (flags.reads_changed, flags.actions_changed, flags.owner_approval_required) == (
        False,
        False,
        False,
    )
    assert not _owner(at, prod, candidate)


@pytest.mark.parametrize("edit", ["query", "record"])
@pytest.mark.parametrize("notebook_id", sorted(CONNECTOR_ONLY))
def test_a_changed_read_of_a_connector_only_product_is_still_seen(
    shipped: Snapshot, notebook_id: str, edit: str
) -> None:
    at = _changed(shipped, notebook_id, edit)
    candidate = _compiled(at)
    prod = _definition(candidate.id)
    against = facts.comparable_to(prod, at.kind, candidate)
    flags = validation.flags_against(against, candidate)
    assert flags.reads_changed
    diff = validation.diff_or_none(against, candidate)
    assert diff is not None
    assert diff.lines


@pytest.mark.parametrize("notebook_id", sorted(CONNECTOR_ONLY))
def test_a_changed_effect_still_needs_the_owner(shipped: Snapshot, notebook_id: str) -> None:
    """The compiler refuses a write in an intake notebook (``write_in_read_mode``); the
    comparison still flags a changed effect if one ever reached it."""
    at = shipped.notebooks[notebook_id]
    candidate = _compiled(at)
    prod = _definition(candidate.id)
    assert candidate.source is not None
    name = next(n for n in candidate.requests if n != candidate.source.health)
    request = candidate.requests[name].model_copy(update={"effect": Effect.WRITE})
    widened = candidate.model_copy(update={"requests": {**candidate.requests, name: request}})
    against = facts.comparable_to(prod, at.kind, widened)
    flags = validation.flags_against(against, widened)
    assert flags.owner_approval_required
    assert _owner(at, prod, widened)


def test_a_write_in_an_intake_notebook_never_compiles(shipped: Snapshot) -> None:
    del shipped
    capability, stem = "detection", "bronze-defender-endpoint"
    files = _files()
    folder = files[Capability(capability)]
    document = json.loads(folder[file_of(stem)])
    document["metadata"]["knots"]["requests"]["alerts"]["effect"] = "write"
    folder[file_of(stem)] = json.dumps(document, indent=1).encode()
    at = snapshot_of("write", files).notebook(Capability(capability), stem)
    assert at is not None
    assert at.compilation is None or at.compilation.compiled is None
    assert {r.reason for r in at.refused} | {r.reason for r in at.invalid}


def test_source_backed_sources_compare_with_their_source_block(shipped: Snapshot) -> None:
    """The comparison of a definition with a source block is NB-015's: its source block and
    the requests the notebook declares, without the connector block."""
    seen = 0
    for at in shipped.notebooks.values():
        if at.kind is not NotebookKind.BRONZE_INTAKE:
            continue
        candidate = _compiled(at)
        prod = _definition(candidate.id)
        if prod.source is None:
            continue
        seen += 1
        names = set(prod.source.request_names()) | set(candidate.requests)
        expected = prod.model_copy(
            update={
                "connector": None,
                "requests": {n: r for n, r in prod.requests.items() if n in names},
            }
        )
        assert facts.comparable_to(prod, at.kind, candidate) == expected
        flags = validation.flags_against(expected, candidate)
        assert not flags.reads_changed
        assert not flags.actions_changed
        assert not flags.owner_approval_required
        assert not _owner(at, prod, candidate)
    assert seen == 7


def test_no_shipped_notebook_needs_the_owner_but_named_statements(shipped: Snapshot) -> None:
    """Every first request notebook of the release against its source's definition: only
    a source with named statements (the lakehouse's hunt templates, ADR 0021 section 6)
    needs the owner team."""
    owners: set[str] = set()
    for notebook_id, at in sorted(shipped.notebooks.items()):
        if at.kind not in {NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS}:
            continue
        candidate = _compiled(at)
        prod = _definition(candidate.id)
        flags = validation.flags_against(facts.comparable_to(prod, at.kind, candidate), candidate)
        assert not flags.actions_changed, notebook_id
        assert not flags.reads_changed, notebook_id
        if _owner(at, prod, candidate):
            owners.add(notebook_id)
    assert owners == {"ueba/bronze-databricks-lakehouse-requests"}


def test_a_definition_without_reads_to_move_is_compared_whole(shipped: Snapshot) -> None:
    at = shipped.notebooks["detection/bronze-defender-endpoint"]
    candidate = _compiled(at)
    prod = _definition(candidate.id)
    assert prod.connector is not None
    bare = prod.model_copy(
        update={"connector": prod.connector.model_copy(update={"events": None, "inventory": None})}
    )
    assert facts.comparable_to(bare, at.kind, candidate) == bare
    assert validation.flags_against(bare, candidate).owner_approval_required
