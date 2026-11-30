"""NB-037: every shipped Silver record notebook and Gold notebook has a canary, and the
shipped notebooks make the expected records of every record canary's items.

- the catalog names each ``capabilities/*/silver-<source>.ipynb`` of a record source and
  each ``capabilities/*/gold.ipynb`` exactly once (``notebookId``, flow
  ``<capability>--<stem>``): a new notebook without a definition fails here, and its
  promotion is refused (``no_canary``);
- every record canary's items are in the canary namespace and registered (LR-1): the same
  items without the run's registration are real look-alikes;
- in the real sandbox, the shipped Silver notebook of each item source turns the items
  into the expected ``silver.<dataset>`` records, nothing refused or rejected, and the
  shipped Gold notebook turns those (and only those) into the expected Gold records.
"""

import platform
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from knots.sandbox import landlock_abi

from vibesoar_api.flows.canaries import has_canary
from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.datasets import RecordLayer
from vibesoar_contracts.notebooks import NotebookMeta
from vibesoar_contracts.silver import SOURCE_DATASETS
from vibesoar_layers.bronze import payload_sha256
from vibesoar_policy.testing import SignalTrust, canary_lookalike, classify_signal
from vibesoar_worker.canary.definitions import CanaryDefinition, default_catalog
from vibesoar_worker.canary.records import (
    CanaryGoldPort,
    StoredCanary,
    gold_tick,
    synthetic_batches,
)
from vibesoar_worker.capability_data.catalog import GoldNotebook, meta_of
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.silver_records.batch import SealedKey, SilverBatch, wire_item
from vibesoar_worker.silver_records.catalog import RecordNotebook
from vibesoar_worker.silver_records.runner import run_records

ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
CATALOG: Final = default_catalog()
DEFINITIONS: Final = ROOT / "apps/worker/src/vibesoar_worker/canary/definitions.yaml"
RECORD_CANARIES: Final = [c for c in CATALOG.canaries if c.is_record]
AT: Final = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=1)


def sandbox_available() -> bool:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


needs_sandbox = pytest.mark.skipif(
    not sandbox_available(), reason="the sandbox needs Linux x86-64 with Landlock ABI 6"
)


def shipped_record_notebooks() -> set[str]:
    found = {
        f"{p.parents[1].name}/{p.stem}"
        for p in CAPABILITIES.glob("*/silver/silver-*.ipynb")
        if p.stem.removeprefix("silver-") in SOURCE_DATASETS
    }
    return found | {f"{p.parents[1].name}/gold" for p in CAPABILITIES.glob("*/gold/gold.ipynb")}


def test_every_shipped_record_and_gold_notebook_has_a_canary() -> None:
    """Each notebook has exactly one canary, and the API's promotion gate reads it
    (``no_canary`` otherwise, LR-3)."""
    expected = shipped_record_notebooks()
    assert len(expected) == 18, (
        "12 Silver record notebooks (Exabeam's, FT-021; taxii-cti's, AN-032) and 6 Gold"
    )
    named = [c.notebook_id or "" for c in RECORD_CANARIES]
    assert sorted(named) == sorted(expected)
    for definition in RECORD_CANARIES:
        capability, _, stem = (definition.notebook_id or "").partition("/")
        assert definition.flow_id == f"{capability}--{stem}"
        assert not definition.work_item
        assert has_canary(definition.flow_id, DEFINITIONS)


def events_request(source: str) -> str:
    """The source's intake request that reads events (its ``since`` query). A taxii read
    takes its added_after from the cursor in the broker (AN-032)."""
    capability = next(
        p.parents[1].name for p in CAPABILITIES.glob(f"*/bronze/bronze-{source}.ipynb")
    )
    meta = meta_of((CAPABILITIES / capability / "bronze" / f"bronze-{source}.ipynb").read_bytes())
    for name, spec in (meta.requests or {}).items():
        if "since" in str(spec) or "'strategy': 'taxii'" in str(spec):
            return name
    raise AssertionError(f"{source} has no events request")


def event_batch(definition: CanaryDefinition, run_id: uuid.UUID) -> SilverBatch:
    source = definition.source_id or ""
    request = events_request(source)
    items = []
    keys = []
    events: list[ConnectorEvent] = definition.render(run_id, AT)
    for event in events:
        item_id = signal_id(source, event.id)
        items.append(
            wire_item(item_id, payload_sha256(event.payload), request, event.payload, event)
        )
        keys.append(SealedKey(AT, item_id))
    return SilverBatch(source, "events", AT, tuple(items), tuple(keys))


@pytest.mark.parametrize("definition", RECORD_CANARIES, ids=lambda d: d.id)
def test_every_record_canarys_items_are_registered_canary_items(
    definition: CanaryDefinition,
) -> None:
    run_id = uuid.uuid4()
    registration = definition.registration(run_id)
    entities = set(definition.canary_entity_ids(run_id))
    assert entities
    assert all(canary_lookalike(e) for e in entities)
    if definition.synthetic:
        rendered = definition.render_synthetic(run_id, AT)
        pairs = [(signal_id(s.source_id, s.item_id), [s.item.entity_id]) for s in rendered]
    else:
        source = definition.source_id or ""
        pairs = [(signal_id(source, e.id), e.entity_ids) for e in definition.render(run_id, AT)]
    for sid, refs in pairs:
        assert classify_signal(str(sid), refs, registration) is SignalTrust.TESTING
        assert classify_signal(str(sid), refs, None) is SignalTrust.CANARY_IMPERSONATION


def batches_of(definition: CanaryDefinition, run_id: uuid.UUID) -> list[SilverBatch]:
    if definition.synthetic:
        return synthetic_batches(definition, run_id, AT)
    return [event_batch(definition, run_id)]


def record_notebook(source: str) -> RecordNotebook:
    [path] = CAPABILITIES.glob(f"*/silver/silver-{source}.ipynb")
    notebook_id = f"{path.parents[1].name}/{path.stem}"
    return RecordNotebook.load(notebook_id, notebook_id.replace("/", "--"), 1, path.read_bytes())


@needs_sandbox
@pytest.mark.parametrize("definition", RECORD_CANARIES, ids=lambda d: d.id)
async def test_the_shipped_notebooks_make_the_expected_records(
    definition: CanaryDefinition,
) -> None:
    run_id = uuid.uuid4()
    expected = definition.records
    assert expected is not None
    silver: list[StoredCanary] = []
    for batch in batches_of(definition, run_id):
        notebook = record_notebook(batch.source)
        run = await run_records(notebook, batch, sandbox=SandboxSettings(), max_records=1000)
        assert run.succeeded, (definition.id, run.summary)
        assert not run.refused, (definition.id, dict(run.refused))
        assert not run.skips, (definition.id, [(s.reason, s.fields) for s in run.skips])
        silver += [
            StoredCanary(
                RecordLayer.SILVER.value,
                batch.source,
                p.target.name,
                p.valid.document,
                notebook.notebook_id,
                notebook.version,
            )
            for p in run.prepared
        ]
    for wanted in expected.silver:
        source = wanted.source_id or definition.source_id
        name = wanted.dataset.removeprefix("silver.")
        found = [r for r in silver if r.dataset == name and r.source_id == source]
        assert len(found) >= wanted.min_count, (definition.id, wanted.dataset)
    if not definition.is_gold:
        return
    capability = (definition.notebook_id or "").partition("/")[0]
    data = (CAPABILITIES / capability / "gold/gold.ipynb").read_bytes()
    gold = GoldNotebook.load(f"{capability}/gold", 1, data)
    assert isinstance(gold.meta, NotebookMeta)
    port = CanaryGoldPort(gold, silver)
    assert await gold_tick(gold, port) is None, definition.id
    assert port.refused == 0, definition.id
    emitted = {p.target.ref for p in port.prepared}
    for wanted in expected.gold:
        count = sum(1 for p in port.prepared if p.target.ref == wanted.dataset)
        assert count >= wanted.min_count, (definition.id, wanted.dataset, sorted(emitted))


RECORD = """
canaries:
  - id: r1
    name: R1
    flowId: {flow}
    notebookId: {notebook}
    workItem: {work_item}
    synthetic:
      - sourceId: active-directory
        request: entries
        items:
          - entityId: {entity}
            kind: user
            displayName: KNOTS canary
            attributes: {{ sAMAccountName: canary-r1, displayName: "{name}" }}
    records:
      silver: [{{ dataset: silver.directory_accounts, sourceId: active-directory }}]
      gold: [{{ dataset: gold.identity.identities }}]
"""
GOOD: Final = {
    "flow": "identity--gold",
    "notebook": "identity/gold",
    "work_item": "false",
    "entity": "user:canary-r1",
    "name": "KNOTS canary",
}


def test_a_valid_record_canary_loads() -> None:
    from vibesoar_worker.canary.definitions import load_catalog

    found = load_catalog(RECORD.format(**GOOD)).for_notebook("identity/gold")
    assert found is not None
    assert found.flow_steps == [found.flow_steps[0]]
    assert found.flow_steps[0].value == "gold_recorded"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"flow": "identity-gold"}, "flowId is <capability>--<stem>"),
        ({"work_item": "true"}, "expects no work item"),
        ({"entity": "user:rkeller"}, "outside the canary namespace"),
        ({"name": "rkeller@bank.example"}, "leaves the canary namespace"),
        ({"notebook": "identity/silver-citrix", "flow": "identity--silver-citrix"}, "Gold"),
    ],
)
def test_a_record_canary_outside_its_rules_is_refused(change: dict[str, str], message: str) -> None:
    from pydantic import ValidationError

    from vibesoar_worker.canary.definitions import load_catalog

    with pytest.raises(ValidationError) as error:
        load_catalog(RECORD.format(**{**GOOD, **change}))
    assert message in str(error.value)
