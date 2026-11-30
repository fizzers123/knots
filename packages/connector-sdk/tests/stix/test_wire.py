"""The golden wire log of ``taxii-cti`` (AN-032, ADR 0030 CT1): what the definition sends
through the broker to the mock world's TAXII servers, request by request.

AN-031's ``wire-taxii-cti-2026-11.jsonl`` freezes the mock's side of a reference client;
this log freezes **KNOTS's side**: the definition as it ships against the standard server
(health, the feed from the start and from a cursor, the ``cti.objects`` query) and as a bank
points it at an OpenCTI server (health, the feed over the silently capped pages, ``next``
sent back unchanged). Each line is the golden format of
``scripts/connector_baseline.py``: method, raw path, sorted query, header names and the
body's hash; never a header value or a secret. The frozen logs of CN-013, FT-021 and LY-032
do not name TAXII.

A change of the definition, the broker's TAXII paging or the mock that changes a request
fails here. Rewrite the log only on purpose, and review its diff::

    cd packages/connector-sdk/tests && uv run python -m stix.test_wire --write
"""

import asyncio
import importlib.util
import json
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Final

from vibesoar_contracts.base import JsonValue

from .taxii_world import READER, ROOT, STANDARD_FEED, World

GOLDEN: Final = Path(__file__).resolve().parent / "golden" / "wire-taxii-cti-2026-11.jsonl"
FROZEN: Final = tuple(
    ROOT / "packages" / "connectors-mock" / "tests" / "remote" / "golden" / name
    for name in ("wire-2026-11.jsonl", "wire-exabeam-2026-11.jsonl", "wire-lakehouse-2026-11.jsonl")
)
CURSOR: Final = datetime(2026, 11, 16, 11, 59, 30, tzinfo=UTC)


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "connector_baseline", ROOT / "scripts" / "connector_baseline.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["connector_baseline"] = module
    spec.loader.exec_module(module)
    return module


baseline = _script()


async def record(tmp: Path) -> str:
    world = World(tmp)
    world.case = "taxii-cti/standard/health"
    await world.connector().health()
    world.case = "taxii-cti/standard/feed"
    await world.read()
    world.case = "taxii-cti/standard/feed/cursor"
    await world.read(since=CURSOR)
    world.case = "taxii-cti/standard/query/objects"
    await world.connector().query("objects", {"collectionId": STANDARD_FEED})
    world.case = "taxii-cti/opencti/health"
    await world.connector("opencti").health()
    world.case = "taxii-cti/opencti/feed"
    await world.read("opencti")
    entries: list[dict[str, JsonValue]] = [
        dict(baseline.wire_entry(case, request)) for case, request in world.sent
    ]
    text: str = baseline.wire_log(entries)
    return text


async def test_the_recording_is_its_golden_log(tmp_path: Path) -> None:
    golden = GOLDEN.read_text(encoding="utf-8")
    recorded = await record(tmp_path)
    assert baseline.log_mismatches(golden, recorded) == []
    assert recorded == golden


def test_the_log_pages_as_taxii_and_holds_no_secret() -> None:
    """The server caps ``limit=500`` silently, so the feed reads more than one page and
    follows ``more`` and ``next``."""
    text = GOLDEN.read_text(encoding="utf-8")
    assert READER not in text
    lines = [json.loads(line) for line in text.splitlines()]
    assert {line["method"] for line in lines} == {"GET"}
    assert all("authorization" in line["headers"] for line in lines)
    opencti = [line for line in lines if line["case"] == "taxii-cti/opencti/feed"]
    assert len(opencti) >= 2
    follow = [dict(map(tuple, line["query"])) for line in opencti[1:]]
    assert all("next" in query for query in follow)
    cursor = [line for line in lines if line["case"] == "taxii-cti/standard/feed/cursor"]
    assert ["added_after", "2026-11-16T11:59:30.000000Z"] in cursor[0]["query"]
    for frozen in FROZEN:
        assert "/taxii" not in frozen.read_text(encoding="utf-8")


def write_golden() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        GOLDEN.write_text(asyncio.run(record(Path(tmp))), encoding="utf-8")


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        write_golden()
