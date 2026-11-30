"""The TAXII mock's wire log (AN-031, ADR 0030 CT7).

``taxii-cti`` is a new connector: it is not in CN-013's golden wire log
(``golden/wire-2026-11.jsonl`` stays frozen), nor in the Exabeam or lakehouse logs. Its
definition comes with AN-032, so this log freezes the **mock's side** of a reference TAXII
2.1 conversation, both servers: discovery, the API root, the collections, the feed's pages
followed by ``next``, the manifest, a cursor read with ``added_after``, the versions of the
revoked indicator, a sighting published by the writer, its status and the read-back, and a
wrong media type and a missing token. Each line is the request in the golden format (header
names, the body's hash) plus the answer: status, media type, header names and the body's
hash. A fixed clock, fixed synthetic secrets; no value of a secret in the log.

A change of the mock that changes what a TAXII client sees fails here. Rewrite the log only
on purpose, and review its diff::

    cd packages/connectors-mock && uv run python -m tests.remote.test_taxii_wire --write
"""

import asyncio
import hashlib
import importlib.util
import json
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Final

import httpx

from vibesoar_connectors_mock import taxii
from vibesoar_connectors_mock.taxii import OPENCTI, STANDARD, Layout, TaxiiService
from vibesoar_contracts.base import JsonValue

ROOT: Final = Path(__file__).resolve().parents[4]
GOLDEN: Final = Path(__file__).resolve().parent / "golden" / "wire-taxii-cti-2026-11.jsonl"
FROZEN: Final = (
    Path(__file__).resolve().parent / "golden" / "wire-2026-11.jsonl",
    Path(__file__).resolve().parent / "golden" / "wire-exabeam-2026-11.jsonl",
    Path(__file__).resolve().parent / "golden" / "wire-lakehouse-2026-11.jsonl",
)
BASE_URL: Final = "http://mock-world"
USER_AGENT: Final = "KNOTS-taxii-reference-client/1"
NOW: Final = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
READER: Final = "an031-synthetic-wire-reader-secret-000000"
"""A synthetic reader credential, never a real one."""
WRITER: Final = "an031-synthetic-wire-writer-secret-000000"
"""A synthetic writer credential, never a real one."""
KNOTS_SIGHTING: Final = "sighting--3f6a2d1c-8b4e-5a7f-9c0d-1e2f3a4b5c6d"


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


@dataclass
class Recorder(httpx.AsyncBaseTransport):
    """Answers every request from the TAXII mock and keeps it with its answer."""

    service: TaxiiService
    case: str = ""
    lines: list[dict[str, JsonValue]] = field(default_factory=list)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        answer = await self.service.handle(
            request.method,
            request.url.path,
            dict(request.headers),
            request.content,
            query=request.url.params.multi_items(),
        )
        content = answer.content()
        entry: dict[str, JsonValue] = dict(baseline.wire_entry(self.case, request))
        entry["status"] = answer.status
        entry["contentType"] = answer.media_type
        entry["answerHeaders"] = list[JsonValue](sorted(name.lower() for name in answer.headers))
        entry["answerSha256"] = hashlib.sha256(content).hexdigest()
        self.lines.append(entry)
        headers = {**answer.headers, "Content-Type": answer.media_type}
        return httpx.Response(answer.status, content=content, headers=headers)


def service() -> TaxiiService:
    async def secret_of(tenant: str, credential: str) -> str | None:
        if tenant != "prod":
            return None
        return READER if credential == taxii.READER_CREDENTIAL else WRITER

    return TaxiiService(secret_of, clock=lambda: NOW)


def _sighting(indicator: str) -> dict[str, JsonValue]:
    return {
        "type": "sighting",
        "spec_version": "2.1",
        "id": KNOTS_SIGHTING,
        "created": "2026-11-16T11:00:00.000Z",
        "modified": "2026-11-16T11:00:00.000Z",
        "sighting_of_ref": indicator,
        "count": 3,
        "created_by_ref": taxii.BANK_IDENTITY_ID,
        "where_sighted_refs": [taxii.BANK_IDENTITY_ID],
        "object_marking_refs": [taxii.TLP2["amber"], taxii.TLP1["amber"]],
    }


def _bank() -> dict[str, JsonValue]:
    return next(dict(o) for o in taxii.producer_content() if o["id"] == taxii.BANK_IDENTITY_ID)


async def _conversation(client: httpx.AsyncClient, recorder: Recorder, layout: Layout) -> None:
    at = f"{taxii.TAXII_ID}/{layout.flavor}"
    reader = {"Authorization": f"Bearer {READER}", "Accept": taxii.MEDIA_TYPE}
    writer = {
        "Authorization": taxii.basic(taxii.WRITER_USER, WRITER),
        "Accept": taxii.MEDIA_TYPE,
        "Content-Type": taxii.MEDIA_TYPE,
    }
    root = layout.api_root
    feed = f"{root}collections/{taxii.collection_id(layout.flavor, taxii.FEED_ALIAS)}/"
    push = f"{root}collections/{taxii.collection_id(layout.flavor, taxii.SIGHTINGS_ALIAS)}/"
    for case, path in (("discovery", layout.discovery), ("api-root", root)):
        recorder.case = f"{at}/{case}"
        await client.get(path, headers=reader)
    recorder.case = f"{at}/collections"
    await client.get(f"{root}collections/", headers=reader)
    recorder.case = f"{at}/objects/pages"
    params: dict[str, str] = {"limit": "8"}
    cursor = ""
    for _ in range(10):
        page = await client.get(f"{feed}objects/", params=params, headers=reader)
        cursor = page.headers.get("x-taxii-date-added-last", cursor)
        body = page.json()
        if not body.get("more"):
            break
        params = {"limit": "8", "next": str(body["next"])}
    recorder.case = f"{at}/manifest"
    await client.get(f"{feed}manifest/", params={"limit": "8"}, headers=reader)
    recorder.case = f"{at}/objects/added-after"
    await client.get(f"{feed}objects/", params={"added_after": cursor}, headers=reader)
    revoked = taxii.INDICATOR_IDS["revoked-ip"]
    indicator = taxii.INDICATOR_IDS["c2-ip"]
    if layout.flavor == "opencti":
        revoked, indicator = taxii.opencti_id(revoked), taxii.opencti_id(indicator)
    recorder.case = f"{at}/versions"
    await client.get(f"{feed}objects/{revoked}/versions/", headers=reader)
    recorder.case = f"{at}/publish"
    envelope = json.dumps({"objects": [_bank(), _sighting(indicator)]}).encode()
    posted = await client.post(f"{push}objects/", content=envelope, headers=writer)
    recorder.case = f"{at}/publish/status"
    await client.get(f"{root}status/{posted.json()['id']}/", headers=writer)
    recorder.case = f"{at}/publish/read-back"
    if layout.flavor == "opencti":
        await client.get(f"{feed}objects/", params={"match[type]": "sighting"}, headers=reader)
    else:
        await client.get(f"{push}objects/", params={"match[id]": KNOTS_SIGHTING}, headers=reader)
    recorder.case = f"{at}/refused/media-type"
    await client.get(f"{feed}objects/", headers={**reader, "Accept": "application/json"})
    recorder.case = f"{at}/refused/no-token"
    await client.get(f"{feed}objects/", headers={"Accept": taxii.MEDIA_TYPE})


async def record() -> list[dict[str, JsonValue]]:
    recorder = Recorder(service())
    async with httpx.AsyncClient(
        transport=recorder, base_url=BASE_URL, headers={"User-Agent": USER_AGENT}
    ) as client:
        for layout in (STANDARD, OPENCTI):
            await _conversation(client, recorder, layout)
    return recorder.lines


def log_of(lines: list[dict[str, JsonValue]]) -> str:
    text: str = baseline.wire_log(lines)
    return text


async def test_the_recording_is_its_golden_log() -> None:
    golden = GOLDEN.read_text(encoding="utf-8")
    recorded = log_of(await record())
    assert baseline.log_mismatches(golden, recorded) == []
    assert recorded == golden


def test_the_log_holds_no_secret_and_leaves_the_frozen_logs_alone() -> None:
    """The OpenCTI-like server does not enforce ``Accept``, so its refused media type is a 200."""
    lines = [json.loads(line) for line in GOLDEN.read_text(encoding="utf-8").splitlines()]
    assert len(lines) > 20
    text = GOLDEN.read_text(encoding="utf-8")
    assert READER not in text
    assert WRITER not in text
    fields = {"bodySha256", "case", "headers", "method", "path", "query"}
    fields |= {"status", "contentType", "answerHeaders", "answerSha256"}
    statuses = {}
    for entry in lines:
        assert set(entry) == fields
        assert str(entry["case"]).startswith(f"{taxii.TAXII_ID}/")
        statuses[entry["case"]] = entry["status"]
        no_token = str(entry["case"]).endswith("/refused/no-token")
        assert ("authorization" in entry["headers"]) is not no_token
    assert statuses["taxii-cti/standard/publish"] == 202
    assert statuses["taxii-cti/opencti/publish"] == 200
    assert statuses["taxii-cti/standard/refused/media-type"] == 406
    assert statuses["taxii-cti/opencti/refused/media-type"] == 200
    for frozen in FROZEN:
        assert "/taxii/" not in frozen.read_text(encoding="utf-8")


def write_golden() -> None:
    GOLDEN.write_text(log_of(asyncio.run(record())), encoding="utf-8")


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        write_golden()
