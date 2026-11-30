"""The mock world's TAXII 2.1 server with STIX 2.1 content (AN-031, ADR 0030 CT7).

A product-neutral CTI server for the ``taxii-cti`` connector: what KNOTS reads (indicators,
a report, its vulnerability) and where it publishes (a sightings collection). It follows the
OASIS Standards of 10 June 2021 (TAXII 2.1, STIX 2.1) and, in a second server, the habits of
a real OpenCTI Community Edition seen in the spike of 2026-11-16, so a client is proven
against both.

**Two servers**, both in every mock world tenant:

- the **standard** server under ``/taxii``: discovery ``/taxii/taxii2/`` (TAXII puts it at
  the server's root, the mock world serves products under base paths, so the instance names
  its discovery URL, ADR 0030 CT7), the API root ``/taxii/api1/``;
- the **OpenCTI-like** server under ``/taxii/opencti``: discovery ``/taxii/opencti/taxii2/``
  and the API root ``/taxii/opencti/taxii2/root/``, as OpenCTI lays them out.

**Endpoints** (TAXII 2.1 §4 and §5, every URL ends with ``/``): discovery, API root,
collections, one collection, objects (``GET`` with ``added_after``, ``limit``, ``next``,
``match[id]``, ``match[type]``, ``match[version]``, ``match[spec_version]``; ``POST`` of an
envelope), one object, its versions, the manifest and the status of a ``POST``. Pages carry
``more`` and an opaque ``next``, and the headers ``X-TAXII-Date-Added-First`` and
``X-TAXII-Date-Added-Last``. ``added_after`` is the server's time of adding, exclusive.
Another query parameter, or one given twice, is ``400``.

**Credentials** (ADR 0030 CT6: a dedicated, low-privilege writer per publish collection):

- the reader, ``knots-cti-reader``: secret ``taxii-cti/api-token`` on PROD, the tenant's own
  ``taxii-cti`` token on TEST. It reads ``knots-cti`` and (standard) ``knots-sightings``;
- the writer, ``knots-sightings-writer``: the credential of the definition
  ``taxii-cti-publish`` (AN-034: the push collection's own writer is a connector of its
  own, so its secret reference names it, CON1), secret ``taxii-cti-publish/api-token`` on
  PROD, the tenant's ``taxii-cti-publish`` on TEST. It writes ``knots-sightings`` only and
  reads it on the standard server.

Both work as ``Authorization: Bearer <secret>`` (OpenCTI's service accounts) and as HTTP
Basic ``<user>:<secret>`` (TAXII §1.6.9). Secrets are looked up on each request and compared
in constant time; nothing here keeps or logs them.

**The standard server is strict**, to catch a client's mistakes: ``Accept`` must name
``application/taxii+json;version=2.1`` (other parameters such as ``charset`` are fine), else
``406``; a ``POST`` body must be that type, else ``415``; errors are TAXII error objects in
the TAXII media type. ``POST`` answers ``202`` with a status ``pending``; the status reads
``complete`` from then on. A duplicate (same id and version) is a success and stored once.
Statuses are kept 24 hours (§4.3), for their poster only; a status id is a UUIDv5 of the
flavor, the collection and the posted objects' ids and versions (``status_id_of``, AN-034).
Limits: 500 objects per page, 1 MiB per envelope (``max_content_length``).

**The OpenCTI-like server** mimics what the spike saw (ADR 0030 CT1, CT2, CT4, CT6, CT7):

- paging: a full page says ``more: true`` even when nothing is left, so the last page is
  empty with ``more: false``; ``next`` is opaque base64; ``limit`` is capped silently at
  ``OPENCTI_PAGE_CAP`` objects (the mock's choice, the spike did not measure OpenCTI's cap);
- ``Content-Type: application/taxii+json;version=2.1; charset=utf-8``; ``Accept`` is not
  enforced; errors are plain ``application/json`` ``{"title", "error_code", "http_status"}``;
  an unknown collection is ``403``;
- ids rewritten to the platform's own, the producer's id kept in
  ``extensions["extension-definition--ea279b3e-…"].stix_ids``, references rewritten with them;
- ``modified`` is the platform's update time (the time of adding); ``valid_until`` filled by
  decay when absent; ``confidence`` filled (100) when absent; an indicator past its
  ``valid_until`` served ``revoked: true``; and one revoked indicator un-revoked in a later
  version, an hour after the tenant's content was made (Q8: revoked follows the source);
- markings by id only, never a marking-definition object; AMBER+STRICT as OpenCTI's own id,
  CLEAR as the TLP 1.0 WHITE id; TLP:RED hidden from the reader (its group's markings);
- ``POST`` answers ``200``; a writer's envelope with a marking-definition object other than
  the four TLP 1.0 ones is ``403``; TLP 2.0 marking refs are dropped, TLP 1.0 refs kept; a
  sighting without ``where_sighted_refs`` is dropped while the status says complete; what is
  kept appears in the read collection ``knots-cti`` (``knots-sightings`` is an ingestion
  collection and cannot be read), so a publisher confirms by reading back and finding its own
  id among ``stix_ids``. A second ``POST`` of an object keeps one object and bumps ``modified``.

Not mimicked: the spike's push-collection authorization finding (a reader could post to a
collection it was not a member of). The mock refuses the reader, deny by default.

**Content**: fictional only, coherent with ``SEC-INC-48213`` (``vibesoar_connectors_mock.demo``):
indicators for the C2 ``203.0.113.47``, ``update-check.example``, the stealer's SHA-256 and
``invoices-portal.example``; a report on 7-Zip CVE-2025-0411 with its vulnerability, the
malware family and the vulnerable software; one revoked, one expired, one TLP:RED, one
``AND`` pattern, one Sigma indicator (without confidence), one AMBER+STRICT; the producer's and
the bank's ``identity`` (``BANK_IDENTITY_ID``, for sightings). Documentation IPs and
``.example`` domains only.
"""

import base64
import binascii
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, Literal

from pydantic import TypeAdapter, ValidationError

from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.remote.wire import TENANT_HEADER, token_ref, valid_tenant
from vibesoar_contracts.base import JsonValue

TAXII_ID: Final = "taxii-cti"
"""The connector id (ADR 0030 CT1): the product-neutral CTI connector."""
READER_CREDENTIAL: Final = "taxii-cti"
WRITER_CREDENTIAL: Final = "taxii-cti-publish"
CREDENTIALS: Final = frozenset({READER_CREDENTIAL, WRITER_CREDENTIAL})
"""The keys of a TEST tenant's TAXII tokens; on PROD ``<key>/api-token`` in the dev secrets."""
READER_REF: Final = token_ref(READER_CREDENTIAL)
WRITER_REF: Final = token_ref(WRITER_CREDENTIAL)
READER_USER: Final = "knots-cti-reader"
WRITER_USER: Final = "knots-sightings-writer"

BASE: Final = "/taxii"
MEDIA_TYPE: Final = "application/taxii+json;version=2.1"
STIX_MEDIA_TYPE: Final = "application/stix+json;version=2.1"
OPENCTI_CONTENT_TYPE: Final = f"{MEDIA_TYPE}; charset=utf-8"
OPENCTI_ERROR_TYPE: Final = "application/json; charset=utf-8"
MAX_CONTENT_LENGTH: Final = 1024 * 1024
MAX_PAGE: Final = 500
OPENCTI_PAGE_CAP: Final = 10
"""The OpenCTI-like server's silent page cap: the mock's own value, small enough that the
demo content spans several pages. The spike saw a cap but did not measure it."""
STATUS_TTL: Final = timedelta(hours=24)
DECAY: Final = timedelta(days=275)
"""``valid_until`` the OpenCTI-like server fills by decay (the spike: about 275 days)."""
UNREVOKE_AFTER: Final = timedelta(hours=1)
FILLED_CONFIDENCE: Final = 100

Flavor = Literal["standard", "opencti"]
Identity = Literal["reader", "writer"]
StixObject = dict[str, JsonValue]
Clock = Callable[[], datetime]
SecretLookup = Callable[[str, str], Awaitable[str | None]]
"""``(tenant, credential)`` -> the expected secret, ``None`` when the tenant has none."""

_CREDENTIAL: Final[Mapping[Identity, str]] = {
    "reader": READER_CREDENTIAL,
    "writer": WRITER_CREDENTIAL,
}
_USER: Final[Mapping[str, Identity]] = {READER_USER: "reader", WRITER_USER: "writer"}

TLP1: Final = {
    "white": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}
TLP2_EXTENSION: Final = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"
TLP2: Final = {
    "clear": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "green": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "amber": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    "amber+strict": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    "red": "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
}
"""The OASIS TLP 2.0 marking definitions (``cti-stix-common-objects``, created 2022-10-01)."""
OPENCTI_AMBER_STRICT: Final = "marking-definition--826578e1-40ad-459f-bc73-ede076f81f37"
OPENCTI_EXTENSION: Final = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"
_OPENCTI_MARKINGS: Final = {
    TLP2["clear"]: TLP1["white"],
    TLP2["green"]: TLP1["green"],
    TLP2["amber"]: TLP1["amber"],
    TLP2["amber+strict"]: OPENCTI_AMBER_STRICT,
    TLP2["red"]: TLP1["red"],
}
"""How the OpenCTI-like server serves a marking it holds (its own content, made with the
definitions): CLEAR as the TLP 1.0 WHITE id, AMBER+STRICT as OpenCTI's own id."""
_RED: Final = frozenset({TLP1["red"], TLP2["red"]})

NAMESPACE: Final = uuid.UUID("2d6c1f4a-8b3e-4a7d-9c52-6e1f0b8a3d47")
"""For the content's deterministic ids, the status ids and the OpenCTI-like ids (fictional)."""
SCO_NAMESPACE: Final = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
"""STIX 2.1 §2.9: the namespace of deterministic ids of cyber-observable objects."""
_OPENCTI_NAMESPACE: Final = uuid.uuid5(NAMESPACE, "opencti-standard-ids")
_OPENCTI_CREATOR: Final = str(uuid.uuid5(NAMESPACE, "opencti-user:knots-seed-admin"))


def sid(kind: str, key: str) -> str:
    """A content object's id: ``<kind>--`` and a UUIDv5 of the key (fictional namespace)."""
    return f"{kind}--{uuid.uuid5(NAMESPACE, f'{kind}:{key}')}"


def _sco_id(kind: str, contributing: Mapping[str, str]) -> str:
    canonical = json.dumps(dict(contributing), sort_keys=True, separators=(",", ":"))
    return f"{kind}--{uuid.uuid5(SCO_NAMESPACE, canonical)}"


PRODUCER_ID: Final = sid("identity", "example-national-cert")
BANK_IDENTITY_ID: Final = sid("identity", "example-privatbank-ag")
"""The bank's identity: ``created_by_ref`` and ``where_sighted_refs`` of a sighting (CT6)."""
VULNERABILITY_ID: Final = sid("vulnerability", "CVE-2025-0411")
MALWARE_ID: Final = sid("malware", "vaultleech")
REPORT_ID: Final = sid("report", "7zip-motw-campaign")
SOFTWARE_ID: Final = _sco_id("software", {"name": "7-Zip", "version": "24.08"})
INDICATOR_IDS: Final = {
    key: sid("indicator", key)
    for key in (
        "c2-ip",
        "c2-domain",
        "stealer-sha256",
        "phish-domain",
        "red-ip",
        "strict-ip",
        "expired-ip",
        "revoked-ip",
        "and-pattern",
        "sigma",
    )
}
"""The demo indicators by key, with the producer's ids (the standard server serves these)."""
PUBLISHED: Final = datetime(2026, 10, 28, 6, 0, tzinfo=UTC)
"""When the fictional national CERT published the campaign (the day after SEC-INC-48213)."""
REVOKED_AT: Final = datetime(2026, 11, 12, 9, 0, tzinfo=UTC)
EXPIRED_AT: Final = datetime(2026, 11, 10, 0, 0, tzinfo=UTC)
_SIGMA: Final = (
    "title: 7-Zip spawning PowerShell\n"
    "logsource:\n"
    "  category: process_creation\n"
    "  product: windows\n"
    "detection:\n"
    "  selection:\n"
    "    ParentImage|endswith: '\\7zFM.exe'\n"
    "    Image|endswith: '\\powershell.exe'\n"
    "  condition: selection\n"
)


def iso(moment: datetime) -> str:
    """A STIX and TAXII timestamp: UTC, milliseconds, ``Z``."""
    moment = moment.astimezone(UTC)
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{moment.microsecond // 1000:03d}Z"


def _ms(moment: datetime) -> datetime:
    moment = moment.astimezone(UTC)
    return moment.replace(microsecond=moment.microsecond // 1000 * 1000)


def _common(kind: str, object_id: str, at: datetime) -> StixObject:
    return {
        "type": kind,
        "spec_version": "2.1",
        "id": object_id,
        "created": iso(PUBLISHED),
        "modified": iso(at),
        "created_by_ref": PRODUCER_ID,
    }


def _indicator(
    key: str,
    name: str,
    pattern: str,
    markings: Sequence[str],
    confidence: int | None,
    *,
    pattern_type: str = "stix",
    **extra: JsonValue,
) -> StixObject:
    found = _common("indicator", INDICATOR_IDS[key], PUBLISHED)
    found.update(
        {
            "name": name,
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": pattern_type,
            "valid_from": iso(PUBLISHED),
            "object_marking_refs": list[JsonValue](markings),
        }
    )
    if confidence is not None:
        found["confidence"] = confidence
    found.update(extra)
    return found


def _relationship(key: str, kind: str, source: str, target: str) -> StixObject:
    found = _common("relationship", sid("relationship", key), PUBLISHED)
    found.update(
        {
            "relationship_type": kind,
            "source_ref": source,
            "target_ref": target,
            "object_marking_refs": [TLP1["amber"]],
            "confidence": 80,
        }
    )
    return found


def producer_content() -> list[StixObject]:
    """Every object of the read collection, first versions, as the producer wrote them."""
    producer: StixObject = {
        "type": "identity",
        "spec_version": "2.1",
        "id": PRODUCER_ID,
        "created": iso(PUBLISHED),
        "modified": iso(PUBLISHED),
        "name": "Example National CERT (fictional)",
        "identity_class": "organization",
        "object_marking_refs": [TLP1["white"]],
    }
    bank: StixObject = {
        "type": "identity",
        "spec_version": "2.1",
        "id": BANK_IDENTITY_ID,
        "created": iso(PUBLISHED),
        "modified": iso(PUBLISHED),
        "name": demo.ORGANISATION,
        "description": "Fictional demo bank, Zurich, with an EU subsidiary.",
        "identity_class": "organization",
        "sectors": ["financial-services"],
        "created_by_ref": PRODUCER_ID,
        "object_marking_refs": [TLP1["green"]],
    }
    vulnerability = _common("vulnerability", VULNERABILITY_ID, PUBLISHED)
    vulnerability.update(
        {
            "name": "CVE-2025-0411",
            "description": "7-Zip Mark-of-the-Web bypass, fixed in 24.09 (fictional summary).",
            "external_references": [{"source_name": "cve", "external_id": "CVE-2025-0411"}],
            "object_marking_refs": [TLP2["clear"], TLP1["white"]],
        }
    )
    malware = _common("malware", MALWARE_ID, PUBLISHED)
    malware.update(
        {
            "name": demo.MALWARE_FAMILY,
            "description": "Credential stealer delivered in ZIP invoices (fictional family).",
            "is_family": True,
            "malware_types": ["spyware", "trojan"],
            "object_marking_refs": [TLP1["amber"]],
            "confidence": 80,
        }
    )
    software: StixObject = {
        "type": "software",
        "spec_version": "2.1",
        "id": SOFTWARE_ID,
        "name": "7-Zip",
        "version": "24.08",
        "object_marking_refs": [TLP1["white"]],
    }
    tlp2_clear: StixObject = _tlp2_definition("clear")
    tlp2_strict: StixObject = _tlp2_definition("amber+strict")
    zip_pattern = f"[file:hashes.'SHA-256' = '{demo.ZIP_SHA256}' AND file:name = '{demo.ZIP_NAME}']"
    indicators = [
        _indicator(
            "c2-ip",
            f"C2 {demo.C2_IP}",
            f"[ipv4-addr:value = '{demo.C2_IP}']",
            [TLP1["amber"]],
            85,
        ),
        _indicator(
            "c2-domain",
            demo.C2_DOMAIN,
            f"[domain-name:value = '{demo.C2_DOMAIN}']",
            [TLP1["green"]],
            80,
        ),
        _indicator(
            "stealer-sha256",
            f"{demo.MALWARE_FAMILY} credential stealer",
            f"[file:hashes.'SHA-256' = '{demo.EXE_SHA256}']",
            [TLP1["amber"]],
            90,
        ),
        _indicator(
            "phish-domain",
            demo.PHISH_DOMAIN,
            f"[domain-name:value = '{demo.PHISH_DOMAIN}']",
            [TLP1["white"]],
            70,
        ),
        _indicator(
            "red-ip",
            "Restricted 203.0.113.23",
            "[ipv4-addr:value = '203.0.113.23']",
            [TLP1["red"]],
            95,
        ),
        _indicator(
            "strict-ip",
            "AMBER+STRICT 203.0.113.99",
            "[ipv4-addr:value = '203.0.113.99']",
            [TLP2["amber+strict"]],
            60,
        ),
        _indicator(
            "expired-ip",
            "Expired 203.0.113.10",
            "[ipv4-addr:value = '203.0.113.10']",
            [TLP1["green"]],
            50,
            valid_until=iso(EXPIRED_AT),
        ),
        _indicator(
            "revoked-ip",
            "Revoked 203.0.113.66",
            "[ipv4-addr:value = '203.0.113.66']",
            [TLP1["green"]],
            40,
        ),
        _indicator(
            "and-pattern",
            f"Invoice ZIP {demo.ZIP_NAME}",
            zip_pattern,
            [TLP1["green"]],
            50,
        ),
        _indicator(
            "sigma",
            "Sigma: 7-Zip spawning PowerShell",
            _SIGMA,
            [TLP1["green"]],
            None,
            pattern_type="sigma",
        ),
    ]
    relationships = [
        _relationship("c2-ip-indicates", "indicates", INDICATOR_IDS["c2-ip"], MALWARE_ID),
        _relationship("c2-domain-indicates", "indicates", INDICATOR_IDS["c2-domain"], MALWARE_ID),
        _relationship(
            "stealer-indicates", "indicates", INDICATOR_IDS["stealer-sha256"], MALWARE_ID
        ),
        _relationship("malware-exploits", "exploits", MALWARE_ID, VULNERABILITY_ID),
    ]
    report = _common("report", REPORT_ID, PUBLISHED)
    report.update(
        {
            "name": "Invoice phishing with the 7-Zip Mark-of-the-Web bypass (CVE-2025-0411)",
            "description": (
                "ZIP invoices exploit CVE-2025-0411 in 7-Zip before 24.09 and drop the "
                f"{demo.MALWARE_FAMILY} credential stealer, which reaches its C2 through web "
                "proxies (fictional)."
            ),
            "published": iso(PUBLISHED),
            "report_types": ["threat-report"],
            "object_refs": [
                VULNERABILITY_ID,
                MALWARE_ID,
                SOFTWARE_ID,
                INDICATOR_IDS["c2-ip"],
                INDICATOR_IDS["c2-domain"],
                INDICATOR_IDS["stealer-sha256"],
                INDICATOR_IDS["phish-domain"],
                *(str(r["id"]) for r in relationships),
            ],
            "object_marking_refs": [TLP1["amber"]],
        }
    )
    return [
        tlp2_clear,
        tlp2_strict,
        producer,
        bank,
        vulnerability,
        malware,
        software,
        *indicators,
        *relationships,
        report,
    ]


def _tlp2_definition(level: str) -> StixObject:
    return {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": TLP2[level],
        "created": "2022-10-01T00:00:00.000Z",
        "name": f"TLP:{level.upper()}",
        "extensions": {TLP2_EXTENSION: {"extension_type": "property-extension", "tlp_2_0": level}},
    }


def revoked_version() -> StixObject:
    """The producer's second version of ``revoked-ip``: revoked (STIX §3.2: final)."""
    found = next(o for o in producer_content() if o["id"] == INDICATOR_IDS["revoked-ip"])
    found = copy.deepcopy(found)
    found["modified"] = iso(REVOKED_AT)
    found["revoked"] = True
    return found


@dataclass(frozen=True)
class Answer:
    status: int
    body: JsonValue
    media_type: str
    headers: Mapping[str, str] = field(default_factory=dict)

    def content(self) -> bytes:
        return json.dumps(self.body, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Layout:
    flavor: Flavor
    base: str
    discovery: str
    api_root: str

    @property
    def content_type(self) -> str:
        return OPENCTI_CONTENT_TYPE if self.flavor == "opencti" else MEDIA_TYPE


STANDARD: Final = Layout("standard", BASE, f"{BASE}/taxii2/", f"{BASE}/api1/")
OPENCTI: Final = Layout(
    "opencti", f"{BASE}/opencti", f"{BASE}/opencti/taxii2/", f"{BASE}/opencti/taxii2/root/"
)
LAYOUTS: Final = (OPENCTI, STANDARD)


def is_taxii(path: str) -> bool:
    return path == BASE or path.startswith(f"{BASE}/")


def layout_of(path: str) -> Layout:
    return OPENCTI if path == OPENCTI.base or path.startswith(f"{OPENCTI.base}/") else STANDARD


def error(layout: Layout, status: int, title: str, code: str) -> Answer:
    """A TAXII error object (§3.6.1, ``http_status`` a string) on the standard server; plain
    JSON ``{"title", "error_code", "http_status"}`` on the OpenCTI-like one. Never a value
    of the request."""
    if layout.flavor == "opencti":
        body: JsonValue = {"title": title, "error_code": code, "http_status": status}
        return Answer(status, body, OPENCTI_ERROR_TYPE)
    return Answer(
        status, {"title": title, "error_code": code, "http_status": str(status)}, MEDIA_TYPE
    )


def fault(path: str, mode: str) -> Answer:
    """The answer of an injected fault (the mock world's ``/_world/{tenant}/faults``)."""
    layout = layout_of(path)
    if mode == "refused":
        return error(layout, 400, "Bad Request: fault injected", "BAD_REQUEST")
    if mode == "rate_limited":
        found = error(layout, 429, "Too Many Requests: fault injected", "TOO_MANY_REQUESTS")
        return Answer(found.status, found.body, found.media_type, {"Retry-After": "1"})
    if mode == "unavailable":
        return error(layout, 503, "Service Unavailable: fault injected", "UNAVAILABLE")
    if mode == "timeout":
        return error(layout, 504, "Gateway Timeout: fault injected", "TIMEOUT")
    return Answer(200, [{"@knots.fault": "malformed"}], layout.content_type)


def _unauthorized(layout: Layout) -> Answer:
    found = error(layout, 401, "Unauthorized", "AUTH_REQUIRED")
    challenge = 'Basic realm="KNOTS mock TAXII", Bearer realm="KNOTS mock TAXII"'
    return Answer(found.status, found.body, found.media_type, {"WWW-Authenticate": challenge})


@dataclass
class Entry:
    """One version of one object in a collection, with the server's time of adding."""

    seq: int
    obj: StixObject
    added: datetime
    version: str

    @property
    def id(self) -> str:
        return str(self.obj["id"])

    @property
    def type(self) -> str:
        return str(self.obj["type"])


@dataclass
class Collection:
    id: str
    alias: str
    title: str
    description: str
    readers: frozenset[Identity]
    writers: frozenset[Identity]
    entries: list[Entry] = field(default_factory=list)

    def resource(self, identity: Identity) -> StixObject:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "alias": self.alias,
            "can_read": identity in self.readers,
            "can_write": identity in self.writers,
            "media_types": [STIX_MEDIA_TYPE],
        }


@dataclass
class Status:
    owner: Identity
    created: datetime
    body: StixObject


FEED_ALIAS: Final = "knots-cti"
SIGHTINGS_ALIAS: Final = "knots-sightings"


def collection_id(flavor: Flavor, alias: str) -> str:
    """A collection's id on one server (a UUIDv5, stable across tenants and restarts)."""
    return str(uuid.uuid5(NAMESPACE, f"collection:{flavor}:{alias}"))


@dataclass
class Server:
    """One TAXII server of one tenant: its collections, statuses and clock of adding."""

    layout: Layout
    tenant: str
    collections: dict[str, Collection]
    statuses: dict[str, Status] = field(default_factory=dict)
    pending: list[tuple[datetime, StixObject]] = field(default_factory=list)
    """Versions the producer publishes later (the OpenCTI-like un-revocation)."""
    seq: int = 0
    last_added: datetime = datetime(1970, 1, 1, tzinfo=UTC)
    posts: int = 0

    @property
    def feed(self) -> Collection:
        return self.collections[collection_id(self.layout.flavor, FEED_ALIAS)]

    @property
    def sightings(self) -> Collection:
        return self.collections[collection_id(self.layout.flavor, SIGHTINGS_ALIAS)]

    def add(self, collection: Collection, obj: StixObject, at: datetime) -> Entry:
        """Store a version at the server's time of adding (strictly increasing)."""
        added = max(_ms(at), self.last_added + timedelta(milliseconds=1))
        self.last_added = added
        self.seq += 1
        version = _version(obj, added)
        entry = Entry(self.seq, obj, added, version)
        collection.entries.append(entry)
        return entry

    def release(self, now: datetime) -> None:
        """Publish the producer's later versions that are due."""
        due = [item for item in self.pending if item[0] <= now]
        self.pending = [item for item in self.pending if item[0] > now]
        for at, obj in sorted(due, key=lambda item: item[0]):
            if self.layout.flavor == "opencti":
                self._ingest(self.feed, obj, at, seeded=True)
            else:
                self.add(self.feed, obj, at)

    def _ingest(self, feed: Collection, obj: StixObject, at: datetime, *, seeded: bool) -> Entry:
        """The OpenCTI-like ingestion of one object into the platform (the read feed)."""
        original = str(obj["id"])
        earlier = [e for e in feed.entries if _original_id(e.obj) == original]
        added = max(_ms(at), self.last_added + timedelta(milliseconds=1))
        known = {_original_id(e.obj): e.id for e in feed.entries}
        served = _as_opencti(
            obj,
            added,
            known,
            first=earlier[0].added if earlier else added,
            seeded=seeded,
        )
        return self.add(feed, served, added)


def _version(obj: StixObject, added: datetime) -> str:
    for key in ("modified", "created"):
        value = obj.get(key)
        if isinstance(value, str):
            return value
    return iso(added)


def _original_id(obj: StixObject) -> str:
    extensions = obj.get("extensions")
    if isinstance(extensions, dict):
        ours = extensions.get(OPENCTI_EXTENSION)
        if isinstance(ours, dict):
            ids = ours.get("stix_ids")
            if isinstance(ids, list) and ids and isinstance(ids[0], str):
                return ids[0]
    return str(obj["id"])


def opencti_id(original: str) -> str:
    """The id the OpenCTI-like server serves for a producer's object (its "standard id")."""
    kind = original.split("--", 1)[0]
    return f"{kind}--{uuid.uuid5(_OPENCTI_NAMESPACE, original)}"


_OPENCTI_TYPES: Final = {
    "identity": "Organization",
    "indicator": "Indicator",
    "malware": "Malware",
    "relationship": "stix-core-relationship",
    "report": "Report",
    "sighting": "stix-sighting-relationship",
    "software": "Software",
    "vulnerability": "Vulnerability",
}
_SCO_TYPES: Final = frozenset(
    {
        "artifact",
        "autonomous-system",
        "directory",
        "domain-name",
        "email-addr",
        "email-message",
        "file",
        "ipv4-addr",
        "ipv6-addr",
        "mac-addr",
        "mutex",
        "network-traffic",
        "process",
        "software",
        "url",
        "user-account",
        "windows-registry-key",
        "x509-certificate",
    }
)


def _rewrite_refs(value: JsonValue, known: Mapping[str, str]) -> JsonValue:
    if isinstance(value, str):
        return known.get(value, value)
    if isinstance(value, list):
        return [_rewrite_refs(item, known) for item in value]
    return value


def _as_opencti(
    obj: StixObject,
    added: datetime,
    known: Mapping[str, str],
    *,
    first: datetime,
    seeded: bool,
) -> StixObject:
    """An object as the OpenCTI-like platform serves it after ingesting it. OpenCTI serves
    an expired indicator as revoked."""
    original = str(obj["id"])
    kind = str(obj["type"])
    served_id = known.get(original) or opencti_id(original)
    mapping = {**known, original: served_id}
    found: StixObject = {}
    for key, value in obj.items():
        if key == "object_marking_refs" and isinstance(value, list):
            found[key] = _opencti_markings(value, seeded=seeded)
        elif key.endswith(("_ref", "_refs")):
            found[key] = _rewrite_refs(value, mapping)
        else:
            found[key] = copy.deepcopy(value)
    found["id"] = served_id
    if found.get("object_marking_refs") == []:
        del found["object_marking_refs"]
    if kind not in _SCO_TYPES:
        found["modified"] = iso(added)
        found.setdefault("revoked", False)
        found.setdefault("confidence", FILLED_CONFIDENCE)
        found.setdefault("lang", "en")
    if kind == "indicator":
        valid_from = datetime.fromisoformat(str(found["valid_from"]))
        found.setdefault("valid_until", iso(valid_from + DECAY))
        if datetime.fromisoformat(str(found["valid_until"])) <= added:
            found["revoked"] = True
    extensions = found.get("extensions")
    extensions = dict(extensions) if isinstance(extensions, dict) else {}
    extensions[OPENCTI_EXTENSION] = {
        "extension_type": "property-extension",
        "id": str(uuid.uuid5(_OPENCTI_NAMESPACE, f"internal:{original}")),
        "type": _OPENCTI_TYPES.get(kind, kind),
        "created_at": iso(first),
        "updated_at": iso(added),
        "stix_ids": [original],
        "is_inferred": False,
        "creator_ids": [_OPENCTI_CREATOR],
    }
    found["extensions"] = extensions
    return found


def _opencti_markings(refs: Sequence[JsonValue], *, seeded: bool) -> list[JsonValue]:
    """The platform's own content maps TLP 2.0 to the ids it serves; a writer's TLP 2.0 refs
    are dropped (the spike: only the TLP 1.0 ref survived)."""
    found: list[JsonValue] = []
    for ref in refs:
        if not isinstance(ref, str):
            continue
        if ref in _OPENCTI_MARKINGS:
            if seeded and _OPENCTI_MARKINGS[ref] not in found:
                found.append(_OPENCTI_MARKINGS[ref])
        elif ref not in found:
            found.append(ref)
    return found


def _collections(flavor: Flavor) -> dict[str, Collection]:
    feed = Collection(
        collection_id(flavor, FEED_ALIAS),
        FEED_ALIAS,
        "KNOTS CTI feed (fictional)",
        "Indicators, reports and vulnerabilities of a fictional national CERT.",
        readers=frozenset({"reader"}),
        writers=frozenset(),
    )
    sightings = Collection(
        collection_id(flavor, SIGHTINGS_ALIAS),
        SIGHTINGS_ALIAS,
        "KNOTS sightings",
        "Sightings that Example Privatbank AG reports (fictional).",
        readers=frozenset({"reader", "writer"}) if flavor == "standard" else frozenset(),
        writers=frozenset({"writer"}),
    )
    return {feed.id: feed, sightings.id: sightings}


def build_server(layout: Layout, tenant: str, anchor: datetime) -> Server:
    """A server with the demo content: the first versions a day before ``anchor``, the
    revocation an hour before it, and (OpenCTI-like) the un-revocation an hour after it."""
    server = Server(layout, tenant, _collections(layout.flavor))
    start = _ms(anchor) - timedelta(days=1)
    content = producer_content()
    if layout.flavor == "opencti":
        content = [o for o in content if o["type"] != "marking-definition"]
    for index, obj in enumerate(content):
        at = start + timedelta(seconds=index)
        if layout.flavor == "opencti":
            server._ingest(server.feed, obj, at, seeded=True)
        else:
            server.add(server.feed, obj, at)
    revoked = revoked_version()
    if layout.flavor == "opencti":
        server._ingest(server.feed, revoked, _ms(anchor) - timedelta(hours=1), seeded=True)
        unrevoked = copy.deepcopy(revoked)
        unrevoked["revoked"] = False
        unrevoked["modified"] = iso(_ms(anchor) + UNREVOKE_AFTER)
        server.pending.append((_ms(anchor) + UNREVOKE_AFTER, unrevoked))
    else:
        server.add(server.feed, revoked, _ms(anchor) - timedelta(hours=1))
    return server


@dataclass
class TaxiiTenant:
    """Both servers of one mock world tenant."""

    name: str
    anchor: datetime
    servers: dict[Flavor, Server] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.servers:
            self.servers = {
                layout.flavor: build_server(layout, self.name, self.anchor) for layout in LAYOUTS
            }


class _RefusedError(Exception):
    def __init__(self, status: int, title: str, code: str) -> None:
        super().__init__(title)
        self.status = status
        self.title = title
        self.code = code


_TIMESTAMP: Final = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
_TYPE: Final = re.compile(r"^[a-z0-9][a-z0-9-]{1,248}[a-z0-9]$")
_UUID: Final = r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
_ID: Final = re.compile(rf"^(?P<type>[a-z0-9][a-z0-9-]{{1,248}}[a-z0-9])--{_UUID}$")
_FILTERS: Final = frozenset(
    {"added_after", "limit", "next", "match[id]", "match[type]", "match[version]"}
    | {"match[spec_version]"}
)
_ENVELOPE: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])


def _timestamp(value: str) -> datetime:
    if not _TIMESTAMP.fullmatch(value):
        raise _RefusedError(400, "a timestamp is RFC 3339 in UTC with Z", "INVALID_PARAMETER")
    return datetime.fromisoformat(value)


def _media(value: str) -> tuple[str, dict[str, str]]:
    kind, *raw = value.split(";")
    params: dict[str, str] = {}
    for item in raw:
        name, _, setting = item.partition("=")
        if name.strip():
            params[name.strip().lower()] = setting.strip().strip('"')
    return kind.strip().lower(), params


def is_taxii_media(value: str) -> bool:
    """The TAXII 2.1 media type, compared by type and ``version`` (``charset`` and others
    ignored, ADR 0030 CT1)."""
    kind, params = _media(value)
    return kind == "application/taxii+json" and params.get("version") == "2.1"


def _accepts(accept: str) -> bool:
    return any(is_taxii_media(part) for part in accept.split(","))


@dataclass(frozen=True)
class Filters:
    added_after: datetime | None = None
    limit: int | None = None
    next: str | None = None
    ids: frozenset[str] = frozenset()
    types: frozenset[str] = frozenset()
    versions: tuple[str, ...] = ("last",)
    spec_versions: frozenset[str] = frozenset()

    def key(self) -> str:
        """What a ``next`` token is bound to: the filters except paging."""
        text = json.dumps(
            [
                iso(self.added_after) if self.added_after else None,
                sorted(self.ids),
                sorted(self.types),
                list(self.versions),
                sorted(self.spec_versions),
            ]
        )
        return hashlib.sha256(text.encode()).hexdigest()[:12]


def parse_filters(query: Sequence[tuple[str, str]]) -> Filters:
    seen: dict[str, str] = {}
    for name, value in query:
        if name not in _FILTERS:
            raise _RefusedError(400, "unknown query parameter", "INVALID_PARAMETER")
        if name in seen:
            raise _RefusedError(400, "a query parameter is repeated", "INVALID_PARAMETER")
        seen[name] = value
    limit = None
    if "limit" in seen:
        if not seen["limit"].isdigit() or int(seen["limit"]) < 1:
            raise _RefusedError(400, "limit is a positive integer", "INVALID_PARAMETER")
        limit = int(seen["limit"])
    versions = tuple(v for v in seen.get("match[version]", "last").split(",") if v)
    for version in versions:
        if version not in {"first", "last", "all"}:
            _timestamp(version)
    return Filters(
        added_after=_timestamp(seen["added_after"]) if "added_after" in seen else None,
        limit=limit,
        next=seen.get("next"),
        ids=frozenset(v for v in seen.get("match[id]", "").split(",") if v),
        types=frozenset(v for v in seen.get("match[type]", "").split(",") if v),
        versions=versions or ("last",),
        spec_versions=frozenset(v for v in seen.get("match[spec_version]", "").split(",") if v),
    )


def _pick_versions(entries: Sequence[Entry], versions: Sequence[str]) -> list[Entry]:
    by_id: dict[str, list[Entry]] = {}
    for entry in entries:
        by_id.setdefault(entry.id, []).append(entry)
    found: list[Entry] = []
    for group in by_id.values():
        ordered = sorted(group, key=lambda e: (e.version, e.seq))
        chosen: dict[int, Entry] = {}
        for version in versions:
            if version == "all":
                chosen.update({e.seq: e for e in ordered})
            elif version == "first":
                chosen[ordered[0].seq] = ordered[0]
            elif version == "last":
                chosen[ordered[-1].seq] = ordered[-1]
            else:
                chosen.update({e.seq: e for e in ordered if e.version == version})
        found.extend(chosen.values())
    return found


def _token(layout: Layout, filters: Filters, after: int) -> str:
    if layout.flavor == "opencti":
        raw = json.dumps({"offset": after, "filters": filters.key()}).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return f"p{after}.{filters.key()}"


def _after(layout: Layout, filters: Filters) -> int:
    """The sequence number a ``next`` token continues after; ``400`` for a token this
    server did not issue for these filters."""
    if filters.next is None:
        return 0
    bad = _RefusedError(400, "next is not valid for this request", "INVALID_PARAMETER")
    if layout.flavor == "opencti":
        try:
            padded = filters.next + "=" * (-len(filters.next) % 4)
            decoded = json.loads(base64.urlsafe_b64decode(padded.encode()))
        except (ValueError, binascii.Error):
            raise bad from None
        if not isinstance(decoded, dict) or decoded.get("filters") != filters.key():
            raise bad
        offset = decoded.get("offset")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise bad
        return offset
    found = re.fullmatch(r"p(\d{1,12})\.([0-9a-f]{12})", filters.next)
    if found is None or found.group(2) != filters.key():
        raise bad
    return int(found.group(1))


def _validate(obj: JsonValue) -> tuple[str, str] | str:
    """``(id, version)`` of a posted object, or the reason it is refused (field names only,
    never a value)."""
    if not isinstance(obj, dict):
        return "an object is a JSON object"
    kind, object_id = obj.get("type"), obj.get("id")
    if not isinstance(kind, str) or not _TYPE.fullmatch(kind):
        return "invalid property: type"
    if not isinstance(object_id, str):
        return "missing property: id"
    found = _ID.fullmatch(object_id)
    if found is None or found.group("type") != kind:
        return "invalid property: id"
    if obj.get("spec_version") != "2.1":
        return "spec_version is 2.1"
    needed = (
        ()
        if kind in _SCO_TYPES
        else ("created",)
        if kind == "marking-definition"
        else (
            "created",
            "modified",
        )
    )
    for name in needed:
        value = obj.get(name)
        if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
            return f"missing or invalid property: {name}"
    version = obj.get("modified", obj.get("created"))
    return object_id, version if isinstance(version, str) else ""


def status_id_of(flavor: Flavor, collection: str, objects: Sequence[tuple[str, str]]) -> str:
    """The id of a POST's status (AN-034): a UUIDv5 over the server's flavor, the
    collection and the posted objects' sorted ``(id, version)`` pairs. The same envelope
    gets the same id, another envelope another; a status stays its tenant's server's, and
    only its poster reads it. A fresh world answers a shipped example's id this way."""
    pairs = sorted(objects)
    name = json.dumps(["status", flavor, collection, [list(p) for p in pairs]])
    return str(uuid.uuid5(NAMESPACE, name))


def _status_details(entries: Sequence[tuple[str, str]], message: str | None = None) -> JsonValue:
    found: list[JsonValue] = []
    for object_id, version in entries:
        item: dict[str, JsonValue] = {"id": object_id, "version": version}
        if message is not None:
            item["message"] = message
        found.append(item)
    return found


class TaxiiService:
    """Every tenant's two TAXII servers, and the routes under ``/taxii`` (one per mock world).

    ``secret_of(tenant, credential)`` is the expected secret of ``credential`` (``taxii-cti``
    or ``taxii-cti-publish``): the dev secrets on PROD, the tenant's own on TEST, ``None`` for
    a tenant without one. ``clock`` is the world's time; a tenant's content is made with it
    at first use.
    """

    def __init__(self, secret_of: SecretLookup, *, clock: Clock | None = None) -> None:
        self._secret_of = secret_of
        self._clock: Clock = clock or (lambda: datetime.now(UTC))
        self._tenants: dict[str, TaxiiTenant] = {}

    def tenant(self, name: str) -> TaxiiTenant:
        found = self._tenants.get(name)
        if found is None:
            found = self._tenants[name] = TaxiiTenant(name, self._clock())
        return found

    def drop(self, name: str) -> None:
        """Forget a tenant's servers (deleted, expired, or PROD reset)."""
        self._tenants.pop(name, None)

    def server(self, tenant: str, flavor: Flavor) -> Server:
        """A tenant's server, for tests and the golden recording."""
        return self.tenant(tenant).servers[flavor]

    async def identity(self, tenant: str, headers: Mapping[str, str]) -> Identity | None:
        scheme, _, value = _lower(headers).get("authorization", "").partition(" ")
        value = value.strip()
        candidates: list[tuple[Identity, str]] = []
        if scheme.lower() == "bearer" and value:
            candidates = [("reader", value), ("writer", value)]
        elif scheme.lower() == "basic" and value:
            try:
                user, sep, password = base64.b64decode(value, validate=True).decode().partition(":")
            except (ValueError, UnicodeDecodeError):
                return None
            if sep and user in _USER:
                candidates = [(_USER[user], password)]
        found: Identity | None = None
        for identity, presented in candidates:
            expected = await self._secret_of(tenant, _CREDENTIAL[identity])
            if expected and hmac.compare_digest(presented.encode(), expected.encode()):
                found = identity
        return found

    async def handle(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        *,
        query: Sequence[tuple[str, str]] = (),
    ) -> Answer:
        """One request under ``/taxii``: the tenant, the credential, the media type, then
        the route."""
        layout = layout_of(path)
        lowered = _lower(headers)
        tenant = lowered.get(TENANT_HEADER.lower(), "prod")
        if not valid_tenant(tenant):
            return error(layout, 400, "invalid tenant header", "BAD_REQUEST")
        identity = await self.identity(tenant, lowered)
        if identity is None:
            return _unauthorized(layout)
        if layout.flavor == "standard" and not _accepts(lowered.get("accept", "")):
            return error(layout, 406, f"Accept must be {MEDIA_TYPE}", "NOT_ACCEPTABLE")
        server = self.tenant(tenant).servers[layout.flavor]
        now = self._clock()
        server.release(now)
        try:
            return self._route(server, identity, method, path, lowered, body, query, now)
        except _RefusedError as refused:
            return error(layout, refused.status, refused.title, refused.code)

    def _route(
        self,
        server: Server,
        identity: Identity,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        query: Sequence[tuple[str, str]],
        now: datetime,
    ) -> Answer:
        layout = server.layout
        if path == layout.discovery:
            _only(method, "GET")
            _no_query(query)
            return self._ok(layout, _discovery(layout))
        if not path.startswith(layout.api_root):
            raise _RefusedError(404, "Not Found", "RESOURCE_NOT_FOUND")
        rest = path[len(layout.api_root) :]
        parts = rest.split("/")
        if rest == "":
            _only(method, "GET")
            _no_query(query)
            return self._ok(layout, _api_root(layout))
        if parts[-1] != "":
            raise _RefusedError(404, "Not Found", "RESOURCE_NOT_FOUND")
        parts = parts[:-1]
        if parts == ["collections"]:
            _only(method, "GET")
            _no_query(query)
            listed: list[JsonValue] = [
                c.resource(identity)
                for c in server.collections.values()
                if identity in c.readers or identity in c.writers
            ]
            return self._ok(layout, {"collections": listed})
        if len(parts) == 2 and parts[0] == "status":
            _only(method, "GET")
            _no_query(query)
            return self._status(server, identity, parts[1], now)
        if len(parts) < 2 or parts[0] != "collections":
            raise _RefusedError(404, "Not Found", "RESOURCE_NOT_FOUND")
        collection = self._collection(server, identity, parts[1])
        tail = parts[2:]
        if tail == []:
            _only(method, "GET")
            _no_query(query)
            return self._ok(layout, collection.resource(identity))
        if tail == ["objects"] and method == "POST":
            return self._post(server, identity, collection, headers, body, query, now)
        if identity not in collection.readers:
            raise _RefusedError(403, "the collection cannot be read", "FORBIDDEN_ACCESS")
        filters = parse_filters(query)
        if tail == ["objects"]:
            _only(method, "GET", "POST")
            return self._objects(server, identity, collection, filters)
        if tail == ["manifest"]:
            _only(method, "GET")
            return self._manifest(server, identity, collection, filters)
        if len(tail) == 2 and tail[0] == "objects":
            _only(method, "GET")
            return self._object(server, identity, collection, tail[1], filters)
        if len(tail) == 3 and tail[0] == "objects" and tail[2] == "versions":
            _only(method, "GET")
            return self._versions(server, identity, collection, tail[1], filters)
        raise _RefusedError(404, "Not Found", "RESOURCE_NOT_FOUND")

    def _ok(
        self, layout: Layout, body: JsonValue, headers: Mapping[str, str] | None = None
    ) -> Answer:
        return Answer(200, body, layout.content_type, headers or {})

    def _collection(self, server: Server, identity: Identity, key: str) -> Collection:
        found = server.collections.get(key)
        if found is None or not (identity in found.readers or identity in found.writers):
            if server.layout.flavor == "opencti":
                raise _RefusedError(403, "Access forbidden", "FORBIDDEN_ACCESS")
            raise _RefusedError(404, "Collection not found", "RESOURCE_NOT_FOUND")
        return found

    def _visible(self, server: Server, identity: Identity, collection: Collection) -> list[Entry]:
        """The entries the identity may read. On the OpenCTI-like server, TLP:RED is hidden
        from a service account whose group does not allow it."""
        entries = list(collection.entries)
        if server.layout.flavor == "opencti":
            entries = [e for e in entries if not _marked(e.obj, _RED)]
        del identity
        return entries

    def _select(
        self, server: Server, identity: Identity, collection: Collection, filters: Filters
    ) -> list[Entry]:
        entries = self._visible(server, identity, collection)
        if filters.ids:
            entries = [e for e in entries if e.id in filters.ids]
        if filters.types:
            entries = [e for e in entries if e.type in filters.types]
        if filters.spec_versions:
            entries = [e for e in entries if e.obj.get("spec_version") in filters.spec_versions]
        entries = _pick_versions(entries, filters.versions)
        if filters.added_after is not None:
            entries = [e for e in entries if e.added > filters.added_after]
        return sorted(entries, key=lambda e: e.seq)

    def _page(
        self, server: Server, entries: Sequence[Entry], filters: Filters
    ) -> tuple[list[Entry], bool, str | None]:
        """One page after the filters' position. The OpenCTI-like server says more for a full
        page, even when nothing is left."""
        layout = server.layout
        after = _after(layout, filters)
        rest = [e for e in entries if e.seq > after]
        if layout.flavor == "opencti":
            size = min(filters.limit or OPENCTI_PAGE_CAP, OPENCTI_PAGE_CAP)
            page = rest[:size]
            more = len(page) == size
        else:
            size = min(filters.limit or MAX_PAGE, MAX_PAGE)
            page = rest[:size]
            more = len(rest) > size
        token = _token(layout, filters, page[-1].seq) if more and page else None
        return page, more, token

    def _dated(self, page: Sequence[Entry]) -> dict[str, str]:
        if not page:
            return {}
        return {
            "X-TAXII-Date-Added-First": iso(page[0].added),
            "X-TAXII-Date-Added-Last": iso(page[-1].added),
        }

    def _objects(
        self, server: Server, identity: Identity, collection: Collection, filters: Filters
    ) -> Answer:
        page, more, token = self._page(
            server, self._select(server, identity, collection, filters), filters
        )
        body: dict[str, JsonValue] = {"more": more}
        if token is not None:
            body["next"] = token
        body["objects"] = [copy.deepcopy(e.obj) for e in page]
        return self._ok(server.layout, body, self._dated(page))

    def _manifest(
        self, server: Server, identity: Identity, collection: Collection, filters: Filters
    ) -> Answer:
        page, more, token = self._page(
            server, self._select(server, identity, collection, filters), filters
        )
        body: dict[str, JsonValue] = {"more": more}
        if token is not None:
            body["next"] = token
        body["objects"] = [
            {
                "id": e.id,
                "date_added": iso(e.added),
                "version": e.version,
                "media_type": STIX_MEDIA_TYPE,
            }
            for e in page
        ]
        return self._ok(server.layout, body, self._dated(page))

    def _object(
        self,
        server: Server,
        identity: Identity,
        collection: Collection,
        object_id: str,
        filters: Filters,
    ) -> Answer:
        if filters.ids or filters.types:
            raise _RefusedError(400, "no match[id] or match[type] here", "BAD_REQUEST")
        if not any(e.id == object_id for e in self._visible(server, identity, collection)):
            raise _RefusedError(404, "Object not found", "RESOURCE_NOT_FOUND")
        scoped = Filters(
            filters.added_after,
            filters.limit,
            filters.next,
            frozenset({object_id}),
            frozenset(),
            filters.versions,
            filters.spec_versions,
        )
        return self._objects(server, identity, collection, scoped)

    def _versions(
        self,
        server: Server,
        identity: Identity,
        collection: Collection,
        object_id: str,
        filters: Filters,
    ) -> Answer:
        if filters.ids or filters.types or filters.versions != ("last",):
            raise _RefusedError(400, "versions take added_after, limit, next", "BAD_REQUEST")
        visible = [e for e in self._visible(server, identity, collection) if e.id == object_id]
        if not visible:
            raise _RefusedError(404, "Object not found", "RESOURCE_NOT_FOUND")
        scoped = Filters(
            filters.added_after,
            filters.limit,
            filters.next,
            frozenset({object_id}),
            frozenset(),
            ("all",),
            filters.spec_versions,
        )
        page, more, token = self._page(
            server, self._select(server, identity, collection, scoped), scoped
        )
        body: dict[str, JsonValue] = {"more": more}
        if token is not None:
            body["next"] = token
        body["versions"] = [e.version for e in page]
        return self._ok(server.layout, body, self._dated(page))

    def _post(
        self,
        server: Server,
        identity: Identity,
        collection: Collection,
        headers: Mapping[str, str],
        body: bytes,
        query: Sequence[tuple[str, str]],
        now: datetime,
    ) -> Answer:
        """Add an envelope's objects. The OpenCTI-like server refuses a marking definition of
        its own (the writer has no right to set markings, SETTINGS_SETMARKINGS), and drops a
        sighting without ``where_sighted_refs``, yet its status says complete."""
        layout = server.layout
        _no_query(query)
        if identity not in collection.writers:
            raise _RefusedError(403, "the collection cannot be written", "FORBIDDEN_ACCESS")
        if not is_taxii_media(headers.get("content-type", "")):
            raise _RefusedError(415, f"Content-Type must be {MEDIA_TYPE}", "UNSUPPORTED_MEDIA_TYPE")
        if len(body) > MAX_CONTENT_LENGTH:
            raise _RefusedError(413, "the envelope is too large", "TOO_LARGE")
        try:
            envelope = _ENVELOPE.validate_json(body)
        except ValidationError:
            raise _RefusedError(400, "the body is a TAXII envelope", "BAD_REQUEST") from None
        objects = envelope.get("objects")
        if not isinstance(objects, list) or set(envelope) - {"objects", "more", "next"}:
            raise _RefusedError(400, "the body is a TAXII envelope with objects", "BAD_REQUEST")
        if layout.flavor == "opencti" and any(
            isinstance(o, dict)
            and o.get("type") == "marking-definition"
            and o.get("id") not in TLP1.values()
            for o in objects
        ):
            raise _RefusedError(403, "You are not allowed to do this.", "FORBIDDEN_ACCESS")
        successes: list[tuple[str, str]] = []
        failures: list[tuple[str, str, str]] = []
        for obj in objects:
            checked = _validate(obj)
            if isinstance(checked, str) or not isinstance(obj, dict):
                object_id = obj.get("id") if isinstance(obj, dict) else None
                failures.append((object_id if isinstance(object_id, str) else "", "", str(checked)))
                continue
            object_id, version = checked
            if layout.flavor == "opencti":
                if obj["type"] == "sighting" and not obj.get("where_sighted_refs"):
                    successes.append(checked)
                    continue
                if obj["type"] != "marking-definition":
                    server._ingest(server.feed, obj, now, seeded=False)
                successes.append(checked)
                continue
            known = any(e.id == object_id and e.version == version for e in collection.entries)
            if not known:
                server.add(collection, copy.deepcopy(obj), now)
            successes.append(checked)
        server.posts += 1
        posted = [*successes, *((object_id, version) for object_id, version, _ in failures)]
        status_id = status_id_of(layout.flavor, collection.id, posted)
        status: StixObject = {
            "id": status_id,
            "status": "pending",
            "request_timestamp": iso(now),
            "total_count": len(successes) + len(failures),
            "success_count": 0,
            "successes": [],
            "failure_count": len(failures),
            "failures": [
                {"id": object_id, "version": version, "message": message}
                for object_id, version, message in failures
            ],
            "pending_count": len(successes),
            "pending": _status_details(successes),
        }
        final = dict(status)
        final.update(
            {
                "status": "complete",
                "success_count": len(successes),
                "successes": _status_details(successes),
                "pending_count": 0,
                "pending": [],
            }
        )
        server.statuses[status_id] = Status(identity, now, final)
        return Answer(202 if layout.flavor == "standard" else 200, status, layout.content_type)

    def _status(self, server: Server, identity: Identity, status_id: str, now: datetime) -> Answer:
        for key in [k for k, s in server.statuses.items() if now - s.created >= STATUS_TTL]:
            del server.statuses[key]
        found = server.statuses.get(status_id)
        if found is None or found.owner != identity:
            raise _RefusedError(404, "Status not found", "RESOURCE_NOT_FOUND")
        return self._ok(server.layout, copy.deepcopy(found.body))


def _only(method: str, *allowed: str) -> None:
    if method not in allowed:
        raise _RefusedError(405, "Method Not Allowed", "METHOD_NOT_ALLOWED")


def _no_query(query: Sequence[tuple[str, str]]) -> None:
    if query:
        raise _RefusedError(400, "this endpoint takes no query", "INVALID_PARAMETER")


def _marked(obj: StixObject, markings: frozenset[str]) -> bool:
    refs = obj.get("object_marking_refs")
    return isinstance(refs, list) and any(isinstance(r, str) and r in markings for r in refs)


def _discovery(layout: Layout) -> JsonValue:
    title = "KNOTS mock TAXII server" + (" (OpenCTI-like)" if layout.flavor == "opencti" else "")
    return {
        "title": title,
        "description": "The mock world's TAXII 2.1 server: fictional CTI for the demo.",
        "contact": "cti@national-cert.example",
        "default": layout.api_root,
        "api_roots": [layout.api_root],
    }


def _api_root(layout: Layout) -> JsonValue:
    return {
        "title": "KNOTS CTI" if layout.flavor == "standard" else "OpenCTI-like root",
        "description": "Fictional indicators, reports and sightings.",
        "versions": [MEDIA_TYPE],
        "max_content_length": MAX_CONTENT_LENGTH,
    }


def _lower(headers: Mapping[str, str]) -> dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def basic(user: str, secret: str) -> str:
    """An ``Authorization`` value for HTTP Basic (for tests and clients)."""
    return "Basic " + base64.b64encode(f"{user}:{secret}".encode()).decode()


TOKEN_BYTES: Final = 32
_FILE: TypeAdapter[dict[str, str]] = TypeAdapter(dict[str, str])


@dataclass(frozen=True)
class RootEndpoint:
    """Where the mock world models a product for a **root-relative** version (AN-038): a
    version whose base paths are empty takes its API root from the instance's endpoint URL
    (configuration, CON2) and its collection from the instance (CG4 ``readCollections``).
    TEST replaces that endpoint by the mock world's, as it replaces the host: ``path``
    below the mock world's URL and the instance ``attributes`` the mock answers to, and
    the query ``examples`` that name the same collection. Synthetic ids only."""

    path: str
    attributes: Mapping[str, str]
    examples: Mapping[str, Mapping[str, JsonValue]]


_OPENCTI_FEED: Final = collection_id("opencti", FEED_ALIAS)
ROOT_ENDPOINTS: Final[Mapping[str, RootEndpoint]] = {
    TAXII_ID: RootEndpoint(
        path=OPENCTI.api_root.rstrip("/"),
        attributes={"readCollections": _OPENCTI_FEED},
        examples={
            "objects": {"collectionId": _OPENCTI_FEED},
            "object": {
                "collectionId": _OPENCTI_FEED,
                "objectId": opencti_id("indicator--627a5ee1-7fc1-50f5-831c-256a269ef95a"),
            },
        },
    ),
}
"""The OpenCTI-like server for ``taxii-cti``: its habits (paging, ids, errors) are what a
root-relative version must survive; the TAXII media type and its strictness are the
transport's, proven by version 1 against the standard server."""


def root_endpoint(connector_id: str) -> RootEndpoint | None:
    """The mock world's endpoint of ``connector_id`` for a root-relative version, or
    ``None``: the product is not modelled at any API root but its own base paths."""
    return ROOT_ENDPOINTS.get(connector_id)


def ensure_secrets(path: Path) -> list[str]:
    """Add the reader's and the writer's secrets (``taxii-cti/api-token``,
    ``taxii-cti-publish/api-token``) to the connectors' dev secrets file where missing.
    Returns the references added, never values. Atomic, mode 0600, directory 0700. A
    malformed file is refused without echoing its content."""
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raw = "{}"
    try:
        values = _FILE.validate_python(json.loads(raw))
    except (json.JSONDecodeError, ValidationError):
        msg = f"{path} must be a JSON object of string values"
        raise ValueError(msg) from None
    added = [ref for ref in (READER_REF, WRITER_REF) if not values.get(ref)]
    if not added:
        return []
    for ref in added:
        values[ref] = secrets.token_urlsafe(TOKEN_BYTES)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(values, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return added


__all__ = [
    "BANK_IDENTITY_ID",
    "BASE",
    "CREDENTIALS",
    "FEED_ALIAS",
    "INDICATOR_IDS",
    "LAYOUTS",
    "MAX_CONTENT_LENGTH",
    "MAX_PAGE",
    "MEDIA_TYPE",
    "OPENCTI",
    "OPENCTI_AMBER_STRICT",
    "OPENCTI_CONTENT_TYPE",
    "OPENCTI_ERROR_TYPE",
    "OPENCTI_EXTENSION",
    "OPENCTI_PAGE_CAP",
    "READER_CREDENTIAL",
    "READER_REF",
    "READER_USER",
    "ROOT_ENDPOINTS",
    "SIGHTINGS_ALIAS",
    "STANDARD",
    "STATUS_TTL",
    "STIX_MEDIA_TYPE",
    "TAXII_ID",
    "TLP1",
    "TLP2",
    "WRITER_CREDENTIAL",
    "WRITER_REF",
    "WRITER_USER",
    "Answer",
    "Layout",
    "RootEndpoint",
    "TaxiiService",
    "basic",
    "collection_id",
    "ensure_secrets",
    "error",
    "fault",
    "is_taxii",
    "is_taxii_media",
    "layout_of",
    "opencti_id",
    "producer_content",
    "root_endpoint",
    "sid",
    "status_id_of",
]
