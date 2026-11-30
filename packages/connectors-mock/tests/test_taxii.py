"""The TAXII 2.1 mock (AN-031, ADR 0030 CT7): conformance per endpoint, the OpenCTI-like
server's quirks one by one, and the demo content as valid STIX 2.1.

The independent validator is the OASIS ``stix2`` library's strict parse (``allow_custom``
off, version 2.1): it checks every property, the required ones, timestamps, references by
type and STIX patterns (through ``stix2-patterns``). The OASIS ``stix2-validator`` was not
taken: its dependency ``cpe`` is LGPL-3.0, not on ``licenses-allowlist.toml``. What the
library leaves out (the ``confidence`` range, the marking vocabulary, fictional values) is
checked here on top.
"""

import base64
import importlib
import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest

from vibesoar_connectors_mock import demo, taxii
from vibesoar_connectors_mock.taxii import (
    BANK_IDENTITY_ID,
    INDICATOR_IDS,
    MEDIA_TYPE,
    OPENCTI,
    OPENCTI_AMBER_STRICT,
    OPENCTI_EXTENSION,
    STANDARD,
    TLP1,
    TLP2,
    Answer,
    Layout,
    TaxiiService,
)
from vibesoar_contracts.base import JsonValue

_STIX2 = importlib.import_module("stix2")

NOW: Final = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
TEST_TENANT: Final = "t-0123456789ab"
SECRETS: Final = {
    ("prod", taxii.READER_CREDENTIAL): "an031-synthetic-taxii-reader-secret-00000",
    ("prod", taxii.WRITER_CREDENTIAL): "an031-synthetic-taxii-writer-secret-00000",
    (TEST_TENANT, taxii.READER_CREDENTIAL): "an031-synthetic-tenant-reader-secret-0000",
    (TEST_TENANT, taxii.WRITER_CREDENTIAL): "an031-synthetic-tenant-writer-secret-0000",
}
"""Synthetic, obviously fake secrets: no real credential exists in the mock world."""
CREDENTIAL: Final = {"reader": taxii.READER_CREDENTIAL, "writer": taxii.WRITER_CREDENTIAL}
KNOTS_NAMESPACE: Final = "0b1c7e3a-5d2f-4c8e-9a41-6e2d9f0c7b55"
SIGHTING_ID: Final = "sighting--7d1f0b7c-3a52-5e1b-9f0d-2c4b6a8e1f03"


@dataclass
class Clock:
    now: datetime = NOW

    def __call__(self) -> datetime:
        return self.now


@dataclass
class Rig:
    service: TaxiiService
    clock: Clock
    requests: list[str] = field(default_factory=list)

    async def get(
        self,
        path: str,
        *,
        who: str = "reader",
        query: Sequence[tuple[str, str]] = (),
        tenant: str = "prod",
        accept: str | None = MEDIA_TYPE,
        authorization: str | None = None,
    ) -> Answer:
        headers = self._headers(who, tenant, accept, authorization)
        return await self.service.handle("GET", path, headers, b"", query=query)

    async def post(
        self,
        path: str,
        body: JsonValue | bytes,
        *,
        who: str = "writer",
        tenant: str = "prod",
        content_type: str = MEDIA_TYPE,
    ) -> Answer:
        headers = self._headers(who, tenant, MEDIA_TYPE, None)
        headers["Content-Type"] = content_type
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        return await self.service.handle("POST", path, headers, raw)

    def _headers(
        self, who: str, tenant: str, accept: str | None, authorization: str | None
    ) -> dict[str, str]:
        headers: dict[str, str] = {"X-Mock-World-Tenant": tenant}
        if accept is not None:
            headers["Accept"] = accept
        if authorization is not None:
            headers["Authorization"] = authorization
        elif who in CREDENTIAL:
            headers["Authorization"] = f"Bearer {SECRETS[(tenant, CREDENTIAL[who])]}"
        return headers


def rig() -> Rig:
    async def secret_of(tenant: str, credential: str) -> str | None:
        return SECRETS.get((tenant, credential))

    clock = Clock()
    return Rig(TaxiiService(secret_of, clock=clock), clock)


def collection(layout: Layout, alias: str) -> str:
    return f"{layout.api_root}collections/{taxii.collection_id(layout.flavor, alias)}/"


def feed(layout: Layout) -> str:
    return collection(layout, taxii.FEED_ALIAS) + "objects/"


def sightings(layout: Layout) -> str:
    return collection(layout, taxii.SIGHTINGS_ALIAS) + "objects/"


def body_of(answer: Answer) -> dict[str, JsonValue]:
    assert isinstance(answer.body, dict), answer.body
    return answer.body


def objects_of(answer: Answer) -> list[dict[str, JsonValue]]:
    found = body_of(answer).get("objects", [])
    assert isinstance(found, list)
    out: list[dict[str, JsonValue]] = []
    for item in found:
        assert isinstance(item, dict)
        out.append(item)
    return out


async def read_all(
    r: Rig, path: str, query: Sequence[tuple[str, str]] = (), *, limit: int = 4
) -> tuple[list[dict[str, JsonValue]], list[tuple[int, bool, bool]]]:
    """Every page, following ``next`` while ``more``: the objects and (count, more, next?)."""
    found: list[dict[str, JsonValue]] = []
    pages: list[tuple[int, bool, bool]] = []
    token: str | None = None
    for _ in range(100):
        params = [*query, ("limit", str(limit))] + ([("next", token)] if token else [])
        answer = await r.get(path, query=params)
        assert answer.status == 200, answer.body
        page = body_of(answer)
        objects = objects_of(answer)
        more = page["more"] is True
        pages.append((len(objects), more, "next" in page))
        found += objects
        if not more:
            return found, pages
        next_value = page["next"]
        assert isinstance(next_value, str)
        token = next_value
    raise AssertionError("no end of paging")


def by_original(objects: Sequence[Mapping[str, JsonValue]]) -> dict[str, Mapping[str, JsonValue]]:
    return {stix_ids(o)[0]: o for o in objects}


def stix_ids(obj: Mapping[str, JsonValue]) -> list[str]:
    extensions = obj.get("extensions")
    assert isinstance(extensions, dict)
    ours = extensions[OPENCTI_EXTENSION]
    assert isinstance(ours, dict)
    ids = ours["stix_ids"]
    assert isinstance(ids, list)
    return [str(i) for i in ids]


def strict_parse(obj: Mapping[str, JsonValue]) -> str:
    """The independent validator: ``stix2.parse`` with custom content refused."""
    parsed: object = _STIX2.parse(dict(obj), allow_custom=False, version="2.1")
    return type(parsed).__name__


def sighting(indicator_id: str, *, where: bool = True) -> dict[str, JsonValue]:
    """A sighting as AN-034 sends it (ADR 0030 CT6): the bank's identity as creator and
    where sighted, TLP 2.0 AMBER and the TLP 1.0 equivalent, no observed data."""
    found: dict[str, JsonValue] = {
        "type": "sighting",
        "spec_version": "2.1",
        "id": SIGHTING_ID,
        "created": "2026-11-16T11:00:00.000Z",
        "modified": "2026-11-16T11:00:00.000Z",
        "sighting_of_ref": indicator_id,
        "count": 3,
        "first_seen": "2026-10-27T09:12:00.000Z",
        "last_seen": "2026-10-27T09:47:00.000Z",
        "created_by_ref": BANK_IDENTITY_ID,
        "object_marking_refs": [TLP2["amber"], TLP1["amber"]],
    }
    if where:
        found["where_sighted_refs"] = [BANK_IDENTITY_ID]
    return found


def bank() -> dict[str, JsonValue]:
    return next(dict(o) for o in taxii.producer_content() if o["id"] == BANK_IDENTITY_ID)


@pytest.mark.parametrize("layout", [STANDARD, OPENCTI], ids=["standard", "opencti"])
async def test_discovery_names_the_api_root(layout: Layout) -> None:
    r = rig()
    found = body_of(await r.get(layout.discovery))
    assert found["default"] == layout.api_root
    assert found["api_roots"] == [layout.api_root]
    root = body_of(await r.get(layout.api_root))
    assert root["versions"] == [MEDIA_TYPE]
    assert root["max_content_length"] == taxii.MAX_CONTENT_LENGTH


async def test_collections_say_what_each_identity_may_do() -> None:
    r = rig()

    async def listed(layout: Layout, who: str) -> dict[str, tuple[JsonValue, JsonValue]]:
        found = body_of(await r.get(f"{layout.api_root}collections/", who=who))["collections"]
        assert isinstance(found, list)
        out: dict[str, tuple[JsonValue, JsonValue]] = {}
        for item in found:
            assert isinstance(item, dict)
            assert item["media_types"] == [taxii.STIX_MEDIA_TYPE]
            out[str(item["alias"])] = (item["can_read"], item["can_write"])
        return out

    assert await listed(STANDARD, "reader") == {
        "knots-cti": (True, False),
        "knots-sightings": (True, False),
    }
    assert await listed(STANDARD, "writer") == {"knots-sightings": (True, True)}
    assert await listed(OPENCTI, "reader") == {"knots-cti": (True, False)}
    assert await listed(OPENCTI, "writer") == {"knots-sightings": (False, True)}
    one = body_of(await r.get(collection(STANDARD, "knots-sightings"), who="writer"))
    assert (one["alias"], one["can_write"]) == ("knots-sightings", True)


async def test_paging_across_three_pages_returns_each_object_once() -> None:
    r = rig()
    everything = objects_of(await r.get(feed(STANDARD), query=[("limit", "500")]))
    total = len(everything)
    assert total > 10
    size = -(-total // 3)
    found, pages = await read_all(r, feed(STANDARD), limit=size)
    assert [(more, has_next) for _, more, has_next in pages] == [
        (True, True),
        (True, True),
        (False, False),
    ]
    assert sum(n for n, _, _ in pages) == total
    assert [o["id"] for o in found] == [o["id"] for o in everything]
    assert len({o["id"] for o in found}) == total


async def test_added_after_is_exclusive_and_the_headers_carry_the_times() -> None:
    r = rig()
    manifest = await r.get(collection(STANDARD, "knots-cti") + "manifest/")
    entries = objects_of(manifest)
    dates = [str(e["date_added"]) for e in entries]
    assert dates == sorted(dates)
    assert manifest.headers["X-TAXII-Date-Added-First"] == dates[0]
    assert manifest.headers["X-TAXII-Date-Added-Last"] == dates[-1]
    assert {e["media_type"] for e in entries} == {taxii.STIX_MEDIA_TYPE}
    cut = dates[5]
    later = await r.get(feed(STANDARD), query=[("added_after", cut)])
    expected = [str(e["id"]) for e in entries if str(e["date_added"]) > cut]
    assert [o["id"] for o in objects_of(later)] == expected
    assert str(entries[5]["id"]) not in {o["id"] for o in objects_of(later)}
    assert later.headers["X-TAXII-Date-Added-First"] > cut
    last = await r.get(feed(STANDARD), query=[("added_after", dates[-1])])
    assert body_of(last) == {"more": False, "objects": []}
    assert "X-TAXII-Date-Added-Last" not in last.headers


async def test_match_filters_select_types_ids_versions_and_spec_versions() -> None:
    r = rig()
    revoked = INDICATOR_IDS["revoked-ip"]
    indicators = objects_of(await r.get(feed(STANDARD), query=[("match[type]", "indicator")]))
    assert {o["type"] for o in indicators} == {"indicator"}
    assert len(indicators) == len(INDICATOR_IDS)
    two = objects_of(await r.get(feed(STANDARD), query=[("match[type]", "report,vulnerability")]))
    assert sorted(str(o["type"]) for o in two) == ["report", "vulnerability"]
    one = objects_of(await r.get(feed(STANDARD), query=[("match[id]", revoked)]))
    assert [(o["id"], o.get("revoked")) for o in one] == [(revoked, True)]
    every = objects_of(
        await r.get(feed(STANDARD), query=[("match[id]", revoked), ("match[version]", "all")])
    )
    assert [o.get("revoked") for o in every] == [None, True]
    first = objects_of(
        await r.get(feed(STANDARD), query=[("match[id]", revoked), ("match[version]", "first")])
    )
    assert [o["modified"] for o in first] == [taxii.iso(taxii.PUBLISHED)]
    exact = objects_of(
        await r.get(
            feed(STANDARD),
            query=[("match[id]", revoked), ("match[version]", taxii.iso(taxii.REVOKED_AT))],
        )
    )
    assert [o.get("revoked") for o in exact] == [True]
    none = await r.get(feed(STANDARD), query=[("match[spec_version]", "2.0")])
    assert objects_of(none) == []


async def test_one_object_and_its_versions() -> None:
    r = rig()
    revoked = INDICATOR_IDS["revoked-ip"]
    found = objects_of(await r.get(f"{feed(STANDARD)}{revoked}/"))
    assert [o.get("revoked") for o in found] == [True]
    versions = body_of(await r.get(f"{feed(STANDARD)}{revoked}/versions/"))
    assert versions == {
        "more": False,
        "versions": [taxii.iso(taxii.PUBLISHED), taxii.iso(taxii.REVOKED_AT)],
    }
    missing = await r.get(f"{feed(STANDARD)}indicator--00000000-0000-4000-8000-000000000000/")
    assert missing.status == 404


async def test_next_is_bound_to_its_filters() -> None:
    r = rig()
    page = body_of(await r.get(feed(STANDARD), query=[("limit", "2")]))
    token = page["next"]
    assert isinstance(token, str)
    ok = await r.get(feed(STANDARD), query=[("limit", "2"), ("next", token)])
    assert ok.status == 200
    other = await r.get(feed(STANDARD), query=[("match[type]", "report"), ("next", token)])
    assert other.status == 400
    forged = await r.get(feed(STANDARD), query=[("next", "p1.000000000000")])
    assert forged.status == 400


async def test_a_page_holds_at_most_500_objects() -> None:
    r = rig()
    many: list[JsonValue] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": taxii.sid("identity", f"bulk-{n}"),
            "created": "2026-11-16T10:00:00.000Z",
            "modified": "2026-11-16T10:00:00.000Z",
            "name": f"Bulk {n}",
        }
        for n in range(501)
    ]
    posted = await r.post(sightings(STANDARD), {"objects": many})
    assert posted.status == 202
    page = await r.get(sightings(STANDARD), who="writer", query=[("limit", "1000")])
    assert len(objects_of(page)) == taxii.MAX_PAGE
    assert body_of(page)["more"] is True
    refused = await r.get(sightings(STANDARD), who="writer", query=[("limit", "0")])
    assert refused.status == 400


async def test_post_answers_202_with_a_status_and_duplicates_do_not_error() -> None:
    r = rig()
    envelope: JsonValue = {"objects": [bank(), sighting(INDICATOR_IDS["c2-ip"])]}
    first = await r.post(sightings(STANDARD), envelope)
    assert first.status == 202
    assert first.media_type == MEDIA_TYPE
    status = body_of(first)
    assert (status["status"], status["total_count"], status["pending_count"]) == ("pending", 2, 2)
    polled = body_of(await r.get(f"{STANDARD.api_root}status/{status['id']}/", who="writer"))
    assert (polled["status"], polled["success_count"], polled["failure_count"]) == (
        "complete",
        2,
        0,
    )
    again = await r.post(sightings(STANDARD), envelope)
    assert again.status == 202
    repeat = body_of(
        await r.get(f"{STANDARD.api_root}status/{body_of(again)['id']}/", who="writer")
    )
    assert (repeat["success_count"], repeat["failure_count"]) == (2, 0)
    stored = objects_of(
        await r.get(
            sightings(STANDARD),
            who="writer",
            query=[("match[id]", SIGHTING_ID), ("match[version]", "all")],
        )
    )
    assert len(stored) == 1
    newer = sighting(INDICATOR_IDS["c2-ip"])
    newer["modified"] = "2026-11-16T11:30:00.000Z"
    newer["count"] = 4
    await r.post(sightings(STANDARD), {"objects": [newer]})
    versions = body_of(await r.get(f"{sightings(STANDARD)}{SIGHTING_ID}/versions/", who="writer"))
    assert versions["versions"] == ["2026-11-16T11:00:00.000Z", "2026-11-16T11:30:00.000Z"]


async def test_the_status_is_kept_24_hours_for_its_poster_only() -> None:
    r = rig()
    posted = body_of(await r.post(sightings(STANDARD), {"objects": [bank()]}))
    path = f"{STANDARD.api_root}status/{posted['id']}/"
    assert (await r.get(path, who="reader")).status == 404
    r.clock.now = NOW + taxii.STATUS_TTL - timedelta(milliseconds=1)
    assert (await r.get(path, who="writer")).status == 200
    r.clock.now = NOW + taxii.STATUS_TTL
    assert (await r.get(path, who="writer")).status == 404


async def test_a_status_id_is_the_same_for_the_same_envelope_and_another_for_another() -> None:
    """AN-034: a UUIDv5 of the flavor, the collection and the posted objects' sorted ids
    and versions; per tenant's server, readable by its poster only."""
    r = rig()
    envelope: JsonValue = {"objects": [bank(), sighting(INDICATOR_IDS["c2-ip"])]}
    first = body_of(await r.post(sightings(STANDARD), envelope))["id"]
    again = body_of(await r.post(sightings(STANDARD), envelope))["id"]
    reordered: JsonValue = {"objects": [sighting(INDICATOR_IDS["c2-ip"]), bank()]}
    same_set = body_of(await r.post(sightings(STANDARD), reordered))["id"]
    other = body_of(await r.post(sightings(STANDARD), {"objects": [bank()]}))["id"]
    newer = sighting(INDICATOR_IDS["c2-ip"])
    newer["modified"] = "2026-11-16T11:30:00.000Z"
    later = body_of(await r.post(sightings(STANDARD), {"objects": [bank(), newer]}))["id"]

    assert first == again == same_set
    assert len({first, other, later}) == 3
    assert first == taxii.status_id_of(
        "standard",
        taxii.collection_id("standard", taxii.SIGHTINGS_ALIAS),
        [(BANK_IDENTITY_ID, "2026-10-28T06:00:00.000Z"), (SIGHTING_ID, "2026-11-16T11:00:00.000Z")],
    )
    path = f"{STANDARD.api_root}status/{first}/"
    assert (await r.get(path, who="writer")).status == 200
    assert (await r.get(path, who="reader")).status == 404
    assert (await r.get(path, who="writer", tenant=TEST_TENANT)).status == 404


async def test_invalid_objects_fail_in_the_status_and_are_not_stored() -> None:
    r = rig()
    no_modified = bank()
    del no_modified["modified"]
    wrong_id = bank()
    wrong_id["id"] = "indicator--6b9d1f2a-5c2e-4f0e-8d2a-1a2b3c4d5e6f"
    posted = await r.post(sightings(STANDARD), {"objects": [no_modified, wrong_id, 7]})
    status = body_of(posted)
    assert (status["total_count"], status["failure_count"], status["pending_count"]) == (3, 3, 0)
    failures = status["failures"]
    assert isinstance(failures, list)
    messages = [f["message"] for f in failures if isinstance(f, dict)]
    assert messages == [
        "missing or invalid property: modified",
        "invalid property: id",
        "an object is a JSON object",
    ]
    assert objects_of(await r.get(sightings(STANDARD), who="writer")) == []
    assert (await r.post(sightings(STANDARD), {"items": []})).status == 400
    assert (await r.post(sightings(STANDARD), b"not json")).status == 400
    huge = b'{"objects": ["' + b"x" * taxii.MAX_CONTENT_LENGTH + b'"]}'
    assert (await r.post(sightings(STANDARD), huge)).status == 413


async def test_a_wrong_media_type_gives_406_and_parameters_are_compared_by_version() -> None:
    r = rig()
    for accept in ("application/json", None, "application/taxii+json;version=2.0", "*/*"):
        answer = await r.get(feed(STANDARD), accept=accept)
        assert answer.status == 406
        assert answer.media_type == MEDIA_TYPE
        assert body_of(answer)["http_status"] == "406"
    lenient = await r.get(
        feed(STANDARD), accept="application/taxii+json; version=2.1; charset=utf-8"
    )
    assert lenient.status == 200
    listed = await r.get(
        feed(STANDARD), accept="application/json, application/taxii+json;version=2.1"
    )
    assert listed.status == 200
    wrong = await r.post(sightings(STANDARD), {"objects": []}, content_type="application/json")
    assert wrong.status == 415


async def test_no_token_gives_401_and_basic_and_bearer_both_work() -> None:
    r = rig()
    none = await r.get(feed(STANDARD), who="nobody")
    assert none.status == 401
    assert "Basic" in none.headers["WWW-Authenticate"]
    assert "Bearer" in none.headers["WWW-Authenticate"]
    wrong = await r.get(feed(STANDARD), authorization="Bearer not-the-secret")
    assert wrong.status == 401
    reader = SECRETS[("prod", taxii.READER_CREDENTIAL)]
    writer = SECRETS[("prod", taxii.WRITER_CREDENTIAL)]
    assert (
        await r.get(feed(STANDARD), authorization=taxii.basic(taxii.READER_USER, reader))
    ).status == 200
    assert (
        await r.get(sightings(STANDARD), authorization=taxii.basic(taxii.WRITER_USER, writer))
    ).status == 200
    crossed = taxii.basic(taxii.WRITER_USER, reader)
    assert (await r.get(sightings(STANDARD), authorization=crossed)).status == 401
    unknown = taxii.basic("admin", reader)
    assert (await r.get(feed(STANDARD), authorization=unknown)).status == 401
    garbage = await r.get(feed(STANDARD), authorization="Basic !!!")
    assert garbage.status == 401


async def test_the_reader_cannot_write_and_the_writer_reads_only_its_collection() -> None:
    r = rig()
    assert (await r.post(sightings(STANDARD), {"objects": []}, who="reader")).status == 403
    assert (await r.get(feed(STANDARD), who="writer")).status == 404
    assert (await r.post(feed(STANDARD), {"objects": []}, who="writer")).status == 404


async def test_unknown_routes_methods_and_queries_are_refused() -> None:
    r = rig()
    unknown = f"{STANDARD.api_root}collections/00000000-0000-4000-8000-000000000000/objects/"
    assert (await r.get(unknown)).status == 404
    assert (await r.get(feed(STANDARD).rstrip("/"))).status == 404
    assert (await r.get(f"{STANDARD.api_root}nothing/")).status == 404
    assert (await r.get("/taxii/")).status == 404
    deleted = await r.service.handle(
        "DELETE",
        f"{feed(STANDARD)}{INDICATOR_IDS['c2-ip']}/",
        r._headers("reader", "prod", MEDIA_TYPE, None),
        b"",
    )
    assert deleted.status == 405
    assert (await r.get(feed(STANDARD), query=[("match[name]", "x")])).status == 400
    twice = [("limit", "1"), ("limit", "2")]
    assert (await r.get(feed(STANDARD), query=twice)).status == 400
    assert (await r.get(feed(STANDARD), query=[("added_after", "yesterday")])).status == 400
    assert (await r.get(STANDARD.discovery, query=[("limit", "1")])).status == 400


async def test_tenants_are_isolated() -> None:
    r = rig()
    prod_reader = SECRETS[("prod", taxii.READER_CREDENTIAL)]
    tenant_reader = SECRETS[(TEST_TENANT, taxii.READER_CREDENTIAL)]
    on_tenant = await r.get(
        feed(STANDARD), tenant=TEST_TENANT, authorization=f"Bearer {prod_reader}"
    )
    assert on_tenant.status == 401
    on_prod = await r.get(feed(STANDARD), authorization=f"Bearer {tenant_reader}")
    assert on_prod.status == 401
    posted = await r.post(sightings(STANDARD), {"objects": [bank()]}, tenant=TEST_TENANT)
    assert posted.status == 202
    assert len(objects_of(await r.get(sightings(STANDARD), who="writer", tenant=TEST_TENANT))) == 1
    assert objects_of(await r.get(sightings(STANDARD), who="writer")) == []
    unknown = await r.get(
        feed(STANDARD), tenant="t-ffffffffffff", authorization=f"Bearer {prod_reader}"
    )
    assert unknown.status == 401
    invalid = await r.get(feed(STANDARD), tenant="PROD!", authorization=f"Bearer {prod_reader}")
    assert invalid.status == 400
    r.service.drop(TEST_TENANT)
    assert objects_of(await r.get(sightings(STANDARD), who="writer", tenant=TEST_TENANT)) == []


@pytest.mark.parametrize("layout", [STANDARD, OPENCTI], ids=["standard", "opencti"])
def test_failure_injection_answers_as_the_server_would(layout: Layout) -> None:
    expected = {"refused": 400, "rate_limited": 429, "unavailable": 503, "timeout": 504}
    for mode, status in expected.items():
        found = taxii.fault(layout.discovery, mode)
        assert found.status == status
        body = body_of(found)
        assert set(body) == {"title", "error_code", "http_status"}
        if layout.flavor == "opencti":
            assert (found.media_type, body["http_status"]) == (taxii.OPENCTI_ERROR_TYPE, status)
        else:
            assert (found.media_type, body["http_status"]) == (MEDIA_TYPE, str(status))
    assert taxii.fault(layout.discovery, "rate_limited").headers["Retry-After"] == "1"
    malformed = taxii.fault(layout.discovery, "malformed")
    assert (malformed.status, isinstance(malformed.body, list)) == (200, True)


async def test_opencti_a_full_page_says_more_and_the_last_page_is_empty() -> None:
    r = rig()
    query = [("match[type]", "indicator")]
    every = objects_of(await r.get(feed(OPENCTI), query=[*query, ("limit", "10")]))
    assert len(every) % 3 == 0
    found, pages = await read_all(r, feed(OPENCTI), query, limit=3)
    assert pages[-1] == (0, False, False)
    assert all(n == 3 and more and has_next for n, more, has_next in pages[:-1])
    assert len(found) == len(every)


async def test_opencti_next_is_opaque_base64() -> None:
    r = rig()
    page = body_of(await r.get(feed(OPENCTI), query=[("limit", "2")]))
    token = page["next"]
    assert isinstance(token, str)
    decoded = json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))
    assert isinstance(decoded, dict)
    tampered = await r.get(feed(OPENCTI), query=[("match[type]", "report"), ("next", token)])
    assert tampered.status == 400
    assert tampered.media_type == taxii.OPENCTI_ERROR_TYPE


async def test_opencti_caps_limit_silently() -> None:
    r = rig()
    page = await r.get(feed(OPENCTI), query=[("limit", "500")])
    assert len(objects_of(page)) == taxii.OPENCTI_PAGE_CAP
    assert body_of(page)["more"] is True


async def test_opencti_sends_charset_ignores_accept_and_errors_in_plain_json() -> None:
    r = rig()
    answer = await r.get(feed(OPENCTI), accept="application/json")
    assert answer.status == 200
    assert answer.media_type == "application/taxii+json;version=2.1; charset=utf-8"
    assert taxii.is_taxii_media(answer.media_type)
    unknown = await r.get(
        f"{OPENCTI.api_root}collections/00000000-0000-4000-8000-000000000000/objects/"
    )
    assert unknown.status == 403
    assert unknown.media_type == taxii.OPENCTI_ERROR_TYPE
    assert set(body_of(unknown)) == {"title", "error_code", "http_status"}
    assert body_of(unknown)["http_status"] == 403
    none = await r.get(feed(OPENCTI), who="nobody")
    assert (none.status, none.media_type) == (401, taxii.OPENCTI_ERROR_TYPE)


async def test_opencti_rewrites_ids_and_keeps_the_original_in_stix_ids() -> None:
    r = rig()
    found, _ = await read_all(r, feed(OPENCTI), limit=10)
    producer = {str(o["id"]) for o in taxii.producer_content()}
    for obj in found:
        [original] = stix_ids(obj)
        assert original in producer
        assert obj["id"] == taxii.opencti_id(original) != original
    served = by_original(found)
    c2 = served[INDICATOR_IDS["c2-ip"]]
    assert c2["created_by_ref"] == served[taxii.PRODUCER_ID]["id"]
    report = served[taxii.REPORT_ID]
    refs = report["object_refs"]
    assert isinstance(refs, list)
    assert all(str(ref) not in producer for ref in refs)


async def test_opencti_modified_is_the_time_of_adding() -> None:
    r = rig()
    manifest = objects_of(
        await r.get(collection(OPENCTI, "knots-cti") + "manifest/", query=[("limit", "10")])
    )
    objects = objects_of(await r.get(feed(OPENCTI), query=[("limit", "10")]))
    for entry, obj in zip(manifest, objects, strict=True):
        assert entry["id"] == obj["id"]
        if obj["type"] != "software":
            assert obj["modified"] == entry["date_added"] == entry["version"]
    indicator = next(o for o in objects if o["type"] == "indicator")
    assert indicator["modified"] != taxii.iso(taxii.PUBLISHED)


async def test_opencti_fills_valid_until_and_confidence() -> None:
    r = rig()
    served = by_original((await read_all(r, feed(OPENCTI), limit=10))[0])
    sigma = served[INDICATOR_IDS["sigma"]]
    assert sigma["confidence"] == taxii.FILLED_CONFIDENCE
    assert served[taxii.REPORT_ID]["confidence"] == taxii.FILLED_CONFIDENCE
    c2 = served[INDICATOR_IDS["c2-ip"]]
    assert c2["confidence"] == 85
    assert c2["valid_until"] == taxii.iso(taxii.PUBLISHED + taxii.DECAY)
    assert served[INDICATOR_IDS["expired-ip"]]["valid_until"] == taxii.iso(taxii.EXPIRED_AT)


async def test_opencti_serves_an_expired_indicator_revoked() -> None:
    r = rig()
    standard = objects_of(
        await r.get(feed(STANDARD), query=[("match[id]", INDICATOR_IDS["expired-ip"])])
    )
    assert [o.get("revoked") for o in standard] == [None]
    served = by_original((await read_all(r, feed(OPENCTI), limit=10))[0])
    assert served[INDICATOR_IDS["expired-ip"]]["revoked"] is True
    assert served[INDICATOR_IDS["c2-ip"]]["revoked"] is False


async def test_opencti_un_revokes_an_indicator_in_a_later_version() -> None:
    r = rig()
    first = await r.get(feed(OPENCTI), query=[("match[type]", "indicator"), ("limit", "10")])
    revoked = by_original(objects_of(first))[INDICATOR_IDS["revoked-ip"]]
    assert revoked["revoked"] is True
    cursor = first.headers["X-TAXII-Date-Added-Last"]
    before = await r.get(feed(OPENCTI), query=[("added_after", cursor)])
    assert objects_of(before) == []
    r.clock.now = NOW + taxii.UNREVOKE_AFTER
    later = objects_of(await r.get(feed(OPENCTI), query=[("added_after", cursor)]))
    assert [(o["id"], o["revoked"]) for o in later] == [(revoked["id"], False)]
    assert str(later[0]["modified"]) > str(revoked["modified"])


async def test_opencti_serves_markings_by_id_only_and_hides_red() -> None:
    r = rig()
    found, _ = await read_all(r, feed(OPENCTI), limit=10)
    assert {o["type"] for o in found}.isdisjoint({"marking-definition"})
    served = by_original(found)
    assert served[INDICATOR_IDS["strict-ip"]]["object_marking_refs"] == [OPENCTI_AMBER_STRICT]
    assert served[taxii.VULNERABILITY_ID]["object_marking_refs"] == [TLP1["white"]]
    assert INDICATOR_IDS["red-ip"] not in served
    standard = objects_of(await r.get(feed(STANDARD), query=[("limit", "500")]))
    assert INDICATOR_IDS["red-ip"] in {o["id"] for o in standard}


async def test_opencti_answers_200_and_drops_a_sighting_without_where_sighted_refs() -> None:
    r = rig()
    indicator = taxii.opencti_id(INDICATOR_IDS["c2-ip"])
    posted = await r.post(
        sightings(OPENCTI), {"objects": [bank(), sighting(indicator, where=False)]}
    )
    assert posted.status == 200
    assert posted.media_type == taxii.OPENCTI_CONTENT_TYPE
    status = body_of(
        await r.get(f"{OPENCTI.api_root}status/{body_of(posted)['id']}/", who="writer")
    )
    assert (status["status"], status["success_count"], status["failure_count"]) == (
        "complete",
        2,
        0,
    )
    read_back = objects_of(await r.get(feed(OPENCTI), query=[("match[type]", "sighting")]))
    assert read_back == []


async def test_opencti_read_back_finds_the_sighting_by_its_knots_id() -> None:
    """The sightings collection is for ingestion only, so the writer cannot read it. The
    TLP 2.0 marking ref is dropped."""
    r = rig()
    indicator = taxii.opencti_id(INDICATOR_IDS["c2-ip"])
    envelope: JsonValue = {"objects": [bank(), sighting(indicator)]}
    assert (await r.post(sightings(OPENCTI), envelope)).status == 200
    assert (await r.get(sightings(OPENCTI), who="writer")).status == 403
    found = objects_of(await r.get(feed(OPENCTI), query=[("match[type]", "sighting")]))
    [kept] = [o for o in found if SIGHTING_ID in stix_ids(o)]
    assert kept["id"] != SIGHTING_ID
    assert kept["sighting_of_ref"] == indicator
    assert kept["where_sighted_refs"] == [taxii.opencti_id(BANK_IDENTITY_ID)]
    assert kept["created_by_ref"] == taxii.opencti_id(BANK_IDENTITY_ID)
    assert kept["object_marking_refs"] == [TLP1["amber"]]
    r.clock.now = NOW + timedelta(minutes=5)
    assert (await r.post(sightings(OPENCTI), envelope)).status == 200
    again = objects_of(await r.get(feed(OPENCTI), query=[("match[type]", "sighting")]))
    assert [o["id"] for o in again] == [kept["id"]]
    assert str(again[0]["modified"]) > str(kept["modified"])


async def test_opencti_refuses_a_tlp2_marking_definition_object_from_the_writer() -> None:
    r = rig()
    definition = next(dict(o) for o in taxii.producer_content() if o["id"] == TLP2["clear"])
    definition["id"] = TLP2["amber"]
    definition["name"] = "TLP:AMBER"
    indicator = taxii.opencti_id(INDICATOR_IDS["c2-ip"])
    refused = await r.post(
        sightings(OPENCTI), {"objects": [definition, bank(), sighting(indicator)]}
    )
    assert refused.status == 403
    assert refused.media_type == taxii.OPENCTI_ERROR_TYPE
    found = objects_of(await r.get(feed(OPENCTI), query=[("match[type]", "sighting")]))
    assert found == []


DOC_NETWORKS: Final = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]
IPV4: Final = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
DOMAIN: Final = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b")
KNOWN_MARKINGS: Final = {*TLP1.values(), *TLP2.values(), OPENCTI_AMBER_STRICT}


def strings(value: JsonValue) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for item in value for s in strings(item)]
    if isinstance(value, dict):
        return [s for item in value.values() for s in strings(item)]
    return []


async def served_content(layout: Layout) -> list[dict[str, JsonValue]]:
    """Every version the producer publishes, read once the last of them is out."""
    r = rig()
    r.clock.now = NOW + taxii.UNREVOKE_AFTER
    found, _ = await read_all(r, feed(layout), [("match[version]", "all")], limit=10)
    return found


@pytest.mark.parametrize("layout", [STANDARD, OPENCTI], ids=["standard", "opencti"])
async def test_the_demo_content_validates_as_stix_2_1(layout: Layout) -> None:
    found = await served_content(layout)
    assert len(found) >= 20
    for obj in found:
        strict_parse(obj)
        assert obj["spec_version"] == "2.1"
        confidence = obj.get("confidence")
        assert confidence is None or (isinstance(confidence, int) and 0 <= confidence <= 100)
        refs = obj.get("object_marking_refs", [])
        assert isinstance(refs, list)
        assert set(map(str, refs)) <= KNOWN_MARKINGS
        for text in strings(obj):
            for address in IPV4.findall(text):
                ip = ipaddress.ip_address(address)
                assert any(ip in network for network in DOC_NETWORKS), address
            for domain in DOMAIN.findall(text.lower()):
                if domain.count(".") and not domain.endswith((".exe", ".zip")):
                    assert domain.endswith(".example") or domain.startswith("7z"), domain


async def test_the_demo_content_holds_what_the_issue_lists() -> None:
    found = await served_content(STANDARD)
    patterns = {str(o["pattern"]) for o in found if o["type"] == "indicator"}
    for value in (demo.C2_IP, demo.C2_DOMAIN, demo.EXE_SHA256, demo.PHISH_DOMAIN):
        assert any(value in p for p in patterns), value
    assert any(" AND " in p for p in patterns)
    by_id = {str(o["id"]): o for o in found}
    assert by_id[INDICATOR_IDS["sigma"]]["pattern_type"] == "sigma"
    assert by_id[INDICATOR_IDS["red-ip"]]["object_marking_refs"] == [TLP1["red"]]
    assert by_id[INDICATOR_IDS["strict-ip"]]["object_marking_refs"] == [TLP2["amber+strict"]]
    assert by_id[INDICATOR_IDS["expired-ip"]]["valid_until"] == taxii.iso(taxii.EXPIRED_AT)
    assert any(o.get("revoked") is True for o in found)
    report = by_id[taxii.REPORT_ID]
    refs = report["object_refs"]
    assert isinstance(refs, list)
    assert taxii.VULNERABILITY_ID in refs
    vulnerability = by_id[taxii.VULNERABILITY_ID]
    assert vulnerability["external_references"] == [
        {"source_name": "cve", "external_id": "CVE-2025-0411"}
    ]
    assert by_id[BANK_IDENTITY_ID]["name"] == demo.ORGANISATION
    opencti = by_original(await served_content(OPENCTI))
    assert opencti[INDICATOR_IDS["strict-ip"]]["object_marking_refs"] == [OPENCTI_AMBER_STRICT]


def test_a_sighting_as_knots_sends_it_is_valid_and_the_validator_is_strict() -> None:
    assert strict_parse(sighting(INDICATOR_IDS["c2-ip"])) == "Sighting"
    assert strict_parse(bank()) == "Identity"
    broken = next(dict(o) for o in taxii.producer_content() if o["type"] == "indicator")
    broken["pattern"] = "[ipv4-addr:value = '203.0.113.47'"
    custom = dict(bank())
    custom["x_unknown"] = 1
    backwards = next(dict(o) for o in taxii.producer_content() if o["type"] == "indicator")
    backwards["valid_until"] = "2020-01-01T00:00:00.000Z"
    for bad in (broken, custom, backwards):
        with pytest.raises(Exception):  # noqa: B017, PT011 - the library's own error types
            strict_parse(bad)


def test_the_dev_secrets_are_added_once_and_never_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "secrets" / "dev-secrets.json"
    path.parent.mkdir(mode=0o700)
    path.write_text(json.dumps({"fortigate/api-token": "kept"}), encoding="utf-8")
    assert taxii.ensure_secrets(path) == [taxii.READER_REF, taxii.WRITER_REF]
    values = json.loads(path.read_text(encoding="utf-8"))
    assert values["fortigate/api-token"] == "kept"
    assert values[taxii.READER_REF] != values[taxii.WRITER_REF]
    assert path.stat().st_mode & 0o777 == 0o600
    assert taxii.ensure_secrets(path) == []
    out = capsys.readouterr()
    assert values[taxii.READER_REF] not in out.out + out.err
    path.write_text("[1]", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object") as raised:
        taxii.ensure_secrets(path)
    assert "[1]" not in str(raised.value)
