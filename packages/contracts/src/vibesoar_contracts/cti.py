"""Cyber threat intelligence over STIX 2.1 and TAXII 2.1 (ADR 0030, AN-030).

What every part of the CTI feature shares, as data and pure functions, never a network
call:

- **STIX and TAXII identifiers:** :data:`StixId`, :data:`StixType`,
  :data:`TaxiiCollectionId`, the opaque :data:`TaxiiNext` token;
- **the transport rules of CT1:** the TAXII media type (:func:`taxii_media_type`,
  compared by type and ``version`` only, so ``charset=utf-8`` is accepted), the headers
  ``X-TAXII-Date-Added-First`` and ``-Last``, the envelope (:class:`TaxiiEnvelope`), the
  error object read from the TAXII media type or plain ``application/json``
  (:func:`read_taxii_error`), the status resource (:class:`TaxiiStatus`);
- **the TLP vocabulary of CT4:** the four TLP 1.0 marking definitions of STIX 2.1
  section 7.2.1.4, the five TLP 2.0 ids of the OASIS extension
  ``extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d``, and what OpenCTI serves
  (AMBER+STRICT as its own id, CLEAR as the TLP 1.0 WHITE id); the floors in code
  (:func:`classification_for_tlp`: RED never accepted, the mapping only raises, two
  markings take the stricter) and the outgoing refs (:func:`outgoing_marking_refs`: TLP
  2.0 plus the TLP 1.0 equivalent, never the marking-definition object, Q5);
- **a platform's rewrites (CT2):** :func:`original_ids` reads the producer's ids a server
  keeps in ``extensions[...].stix_ids`` or ``x_opencti_stix_ids``;
- **the publish answer of CT6:** 200 or 202 with a status resource
  (:func:`publish_answer_accepted`), and :class:`CtiPublishResult`, which is ``published``
  only after a read-back found the object with its marking (``not_confirmed`` otherwise);
- **the advisory source of CT5:** :class:`AdvisorySource` (``cti``, the producer and the
  collection) on ``SEC-ADV``;
- **the sighting routes of CT6** (AN-034): :class:`SightingPreviewRequest`,
  :class:`SightingPreview`, :class:`SightingRequest` and the refusal codes
  :class:`SightingRefusal`.

TAXII and STIX objects travel with their own snake_case names: the wire models here
(:class:`TaxiiEnvelope`, :class:`TaxiiError`, :class:`TaxiiStatus`) are plain models with
those names and are never API bodies. The API models are ``ContractModel`` (camelCase).

The legal and standards statements quoted here are ADR 0030's reading of the OASIS
standards (STIX 2.1 and TAXII 2.1, OASIS Standard of 10 June 2021) and of FIRST's TLP 2.0.
"""

import json
import re
from collections.abc import Iterable, Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Final, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.ids import ConnectorId, Sha256Hex, Slug, TicketId

STIX_TYPE_PATTERN: Final = r"[a-z][a-z0-9-]{1,248}[a-z0-9]"
"""A STIX type name: 3 to 250 characters, lowercase letters, digits and hyphens
(STIX 2.1 section 2.9 and 3.1)."""
_UUID: Final = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
STIX_ID_PATTERN: Final = rf"^{STIX_TYPE_PATTERN}--{_UUID}$"
StixType = Annotated[str, StringConstraints(pattern=rf"^{STIX_TYPE_PATTERN}$")]
"""``indicator``, ``report``, ``marking-definition``."""
StixId = Annotated[str, StringConstraints(pattern=STIX_ID_PATTERN)]
"""``<type>--<UUID>``, lowercase, for example
``indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f``."""
TaxiiCollectionId = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$")
]
"""A collection's ``id`` as the server names it (a UUID at OpenCTI): one URL path segment
without escaping, at most 128 characters."""
TaxiiNext = Annotated[str, StringConstraints(pattern=r"^[\x21-\x7e]{1,2048}$")]
"""The envelope's ``next``: opaque to the client (TAXII 2.1 section 3.4), sent back
unchanged, never parsed or built. Printable ASCII without spaces, at most 2048 characters."""

_STIX_ID = re.compile(STIX_ID_PATTERN)


def stix_type_of(stix_id: str) -> str:
    """The type part of a STIX id (``indicator`` of ``indicator--...``)."""
    return stix_id.split("--", 1)[0]


def is_stix_id(value: object, *, of_type: str | None = None) -> bool:
    """``value`` is a STIX id, of ``of_type`` when given."""
    if not isinstance(value, str) or _STIX_ID.fullmatch(value) is None:
        return False
    return of_type is None or stix_type_of(value) == of_type


def _require_type(value: str | None, of_type: str, what: str) -> None:
    if value is not None and stix_type_of(value) != of_type:
        msg = f"{what} is a {of_type} id"
        raise ValueError(msg)


TAXII_TYPE: Final = "application/taxii+json"
TAXII_VERSION: Final = "2.1"
TAXII_MEDIA_TYPE: Final = f"{TAXII_TYPE};version={TAXII_VERSION}"
"""What KNOTS sends as ``Accept`` and ``Content-Type`` (TAXII 2.1 section 1.6.8)."""
JSON_TYPE: Final = "application/json"
"""The plain JSON type a server may answer errors with (OpenCTI, CT1)."""
DATE_ADDED_FIRST: Final = "X-TAXII-Date-Added-First"
DATE_ADDED_LAST: Final = "X-TAXII-Date-Added-Last"
"""The time the server added the page's newest object: the cursor advances to it (CT1)."""
TAXII_RESPONSE_HEADERS: Final = (DATE_ADDED_FIRST, DATE_ADDED_LAST)
"""The response headers a TAXII read keeps; every other header is dropped."""
MAX_PAGE_OBJECTS: Final = 500
"""Objects in one page, at most (CT1; ``plan.MAX_PAGE_SIZE``)."""
MAX_PUBLISH_OBJECTS: Final = 100
"""Objects in one envelope KNOTS publishes, at most (``cti.publish_objects``)."""
MAX_ENVELOPE_BYTES: Final = 1024 * 1024
"""An envelope or one object over 1 MiB is refused and counted (CT1)."""
PUBLISH_STATUSES: Final = frozenset({200, 202})
"""TAXII 2.1 section 5.5 answers 202; OpenCTI answers 200. Both carry a status resource."""

_TOKEN = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


def parse_media_type(value: str | None) -> tuple[str, Mapping[str, str]] | None:
    """``type/subtype`` in lowercase and its parameters (names lowercase, values
    unquoted), or ``None`` for an unreadable value."""
    if value is None or len(value) > 256:
        return None
    head, *raw_params = value.split(";")
    media = head.strip().lower()
    kind, slash, subtype = media.partition("/")
    if not slash or not _TOKEN.fullmatch(kind) or not _TOKEN.fullmatch(subtype):
        return None
    params: dict[str, str] = {}
    for raw in raw_params:
        if not raw.strip():
            continue
        name, equals, param = raw.partition("=")
        name = name.strip().lower()
        param = param.strip()
        if not equals or not _TOKEN.fullmatch(name) or name in params:
            return None
        if len(param) >= 2 and param[0] == param[-1] == '"':
            param = param[1:-1]
        params[name] = param
    return media, MappingProxyType(params)


def taxii_media_type(value: str | None) -> bool:
    """A received ``Content-Type`` is the TAXII 2.1 media type: compared by type and
    ``version`` only, so other parameters such as ``charset=utf-8`` are accepted (CT1). A
    missing or another ``version`` is refused."""
    parsed = parse_media_type(value)
    if parsed is None:
        return False
    media, params = parsed
    return media == TAXII_TYPE and params.get("version") == TAXII_VERSION


def error_media_type(value: str | None) -> bool:
    """An error answer is read from the TAXII media type or from plain
    ``application/json`` (CT1, as OpenCTI sends)."""
    parsed = parse_media_type(value)
    return taxii_media_type(value) or (parsed is not None and parsed[0] == JSON_TYPE)


def publish_answer_accepted(status_code: int) -> bool:
    """A publish (``POST .../objects/``) is answered with 200 or 202 and a status (CT6)."""
    return status_code in PUBLISH_STATUSES


class TaxiiModel(BaseModel):
    """A TAXII wire object: its own snake_case names, unknown fields ignored (a server may
    add its own), immutable. Never an API body."""

    model_config = ConfigDict(extra="ignore", frozen=True, hide_input_in_errors=True)


class TaxiiEnvelope(TaxiiModel):
    """The answer of ``GET .../objects/`` (TAXII 2.1 section 3.7): ``more`` says whether
    more objects remain; ``next`` is opaque and optional. Only ``more`` ends the paging
    loop: a server may cap ``limit`` silently, so a short page is not the end (CT1)."""

    more: bool = Field(default=False, strict=True)
    next: TaxiiNext | None = None
    objects: list[dict[str, JsonValue]] = Field(default_factory=list, max_length=MAX_PAGE_OBJECTS)


ERROR_CODE_PATTERN: Final = r"^[A-Za-z0-9_.-]{1,64}$"
"""The only part of an error body that may reach a connector error (LR-11)."""
_ERROR_CODE = re.compile(ERROR_CODE_PATTERN)


class TaxiiError(TaxiiModel):
    """The TAXII error object (section 3.6.1), or OpenCTI's plain JSON error with
    ``title``, ``error_code`` and ``http_status``. The HTTP status code decides what the
    error is (CT1); the texts are never logged or shown (they may echo values)."""

    title: str = Field(min_length=1, max_length=1000)
    description: str | None = Field(default=None, max_length=10_000)
    error_id: str | None = Field(default=None, max_length=200)
    error_code: str | int | None = None
    http_status: str | int | None = None

    @property
    def code(self) -> str | None:
        """``error_code`` when it is a bounded slug; nothing else of the body."""
        code = None if self.error_code is None else str(self.error_code)
        return code if code is not None and _ERROR_CODE.fullmatch(code) else None


def read_taxii_error(content_type: str | None, body: bytes) -> TaxiiError | None:
    """The error object of an error answer, from the TAXII media type or plain
    ``application/json``; ``None`` for any other type or an unreadable body."""
    if not error_media_type(content_type) or len(body) > MAX_ENVELOPE_BYTES:
        return None
    try:
        return TaxiiError.model_validate_json(body)
    except (ValidationError, ValueError):
        return None


class TaxiiStatusKind(StrEnum):
    PENDING = "pending"
    COMPLETE = "complete"


class TaxiiStatusDetail(TaxiiModel):
    id: str = Field(min_length=1, max_length=300)
    version: str | None = Field(default=None, max_length=64)
    message: str | None = Field(default=None, max_length=10_000)


class TaxiiStatus(TaxiiModel):
    """The status resource of an Add Objects request (TAXII 2.1 section 4.3.1). A server
    should keep it queryable for 24 hours. **"complete" never proves the objects arrived**:
    OpenCTI said "complete" for a sighting it had dropped (CT6), so only a read-back
    makes a publish ``published``."""

    id: str = Field(min_length=1, max_length=128, pattern=r"^[\x21-\x7e]+$")
    status: TaxiiStatusKind
    request_timestamp: AwareDatetime | None = None
    total_count: int = Field(ge=0)
    success_count: int = Field(default=0, ge=0)
    failure_count: int = Field(default=0, ge=0)
    pending_count: int = Field(default=0, ge=0)
    successes: list[TaxiiStatusDetail] = Field(default_factory=list, max_length=MAX_PAGE_OBJECTS)
    failures: list[TaxiiStatusDetail] = Field(default_factory=list, max_length=MAX_PAGE_OBJECTS)
    pendings: list[TaxiiStatusDetail] = Field(default_factory=list, max_length=MAX_PAGE_OBJECTS)


def envelope_size_problem(objects: Iterable[Mapping[str, JsonValue]]) -> str | None:
    """``envelope_too_large`` or ``object_too_large`` (CT1: over 1 MiB), else ``None``.
    Sizes are of the compact UTF-8 JSON."""
    total = len(b'{"objects":[]}')
    for item in objects:
        size = len(json.dumps(item, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        if size > MAX_ENVELOPE_BYTES:
            return "object_too_large"
        total += size + 1
    return "envelope_too_large" if total > MAX_ENVELOPE_BYTES else None


OPENCTI_STIX_IDS: Final = "x_opencti_stix_ids"
"""Where OpenCTI's own API keeps the producer's ids of an object it rewrote."""
EXTENSION_STIX_IDS: Final = "stix_ids"
"""The same over TAXII: ``extensions[<extension id>].stix_ids``."""


def original_ids(stix_object: Mapping[str, JsonValue]) -> tuple[str, ...]:
    """The producer's ids a platform kept when it rewrote the object's id (OpenCTI: the
    original in ``extensions[...].stix_ids``, or ``x_opencti_stix_ids``), sorted and
    unique, only well-formed ids of the object's own type, never the served id."""
    served = stix_object.get("id")
    own_type = stix_type_of(served) if isinstance(served, str) else None
    found: set[str] = set()
    candidates: list[JsonValue] = [stix_object.get(OPENCTI_STIX_IDS)]
    extensions = stix_object.get("extensions")
    if isinstance(extensions, dict):
        candidates.extend(
            ext.get(EXTENSION_STIX_IDS) for ext in extensions.values() if isinstance(ext, dict)
        )
    for candidate in candidates:
        if isinstance(candidate, list):
            found.update(
                value
                for value in candidate
                if isinstance(value, str) and is_stix_id(value, of_type=own_type)
            )
    found.discard(served if isinstance(served, str) else "")
    return tuple(sorted(found))


def served_as(stix_id: str, objects: Iterable[Mapping[str, JsonValue]]) -> str | None:
    """The id under which a server serves the object KNOTS sent as ``stix_id``: the same
    id, or an object that keeps ``stix_id`` among its original ids (the read-back of CT6).
    ``None`` when no object carries it."""
    for item in objects:
        served = item.get("id")
        if not isinstance(served, str):
            continue
        if served == stix_id or stix_id in original_ids(item):
            return served
    return None


class Tlp(StrEnum):
    """Traffic Light Protocol 2.0."""

    CLEAR = "clear"
    GREEN = "green"
    AMBER = "amber"
    AMBER_STRICT = "amber_strict"
    RED = "red"


TLP_RANK: Final[Mapping[Tlp, int]] = MappingProxyType(
    {Tlp.CLEAR: 0, Tlp.GREEN: 1, Tlp.AMBER: 2, Tlp.AMBER_STRICT: 3, Tlp.RED: 4}
)
"""From least to most restricted. Two markings take the stricter (CT4)."""


class TlpScheme(StrEnum):
    """Where a marking id comes from."""

    TLP_1 = "tlp_1"
    """The four marking definitions built into STIX 2.1 (section 7.2.1.4)."""
    TLP_2 = "tlp_2"
    """The OASIS TLP 2.0 extension (not part of the 2.1 OASIS Standard)."""
    OPENCTI = "opencti"
    """OpenCTI's own id for AMBER+STRICT (seen in the spike, CT4)."""


TLP_2_EXTENSION: Final = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"

TLP_1_IDS: Final[Mapping[Tlp, str]] = MappingProxyType(
    {
        Tlp.CLEAR: "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
        Tlp.GREEN: "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
        Tlp.AMBER: "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
        Tlp.RED: "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
    }
)
"""TLP 1.0 (STIX 2.1 section 7.2.1.4). WHITE is CLEAR's TLP 1.0 equivalent, and the id
OpenCTI serves for CLEAR. AMBER+STRICT has no TLP 1.0 equivalent."""
TLP_2_IDS: Final[Mapping[Tlp, str]] = MappingProxyType(
    {
        Tlp.CLEAR: "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
        Tlp.GREEN: "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
        Tlp.AMBER: "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
        Tlp.AMBER_STRICT: "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
        Tlp.RED: "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
    }
)
"""TLP 2.0 through the OASIS extension (``cti-stix-common-objects``,
``extension-definition-specifications/tlp-2.0``)."""
OPENCTI_AMBER_STRICT: Final = "marking-definition--826578e1-40ad-459f-bc73-ede076f81f37"
"""OpenCTI's own AMBER+STRICT id (CT4)."""


class TlpMarking(ContractModel):
    """One marking id of the vocabulary."""

    id: StixId
    tlp: Tlp
    scheme: TlpScheme


TLP_MARKINGS: Final[Mapping[str, TlpMarking]] = MappingProxyType(
    {
        **{i: TlpMarking(id=i, tlp=t, scheme=TlpScheme.TLP_1) for t, i in TLP_1_IDS.items()},
        **{i: TlpMarking(id=i, tlp=t, scheme=TlpScheme.TLP_2) for t, i in TLP_2_IDS.items()},
        OPENCTI_AMBER_STRICT: TlpMarking(
            id=OPENCTI_AMBER_STRICT, tlp=Tlp.AMBER_STRICT, scheme=TlpScheme.OPENCTI
        ),
    }
)
"""Every TLP marking id KNOTS recognises, by id. Markings are recognised by id, since a
server need not send the marking-definition objects (OpenCTI never serves them over
TAXII). Any other marking (a ``statement``, OpenCTI's PAP) is kept and shown, never
interpreted."""


def tlp_of(marking_refs: Iterable[str]) -> Tlp | None:
    """The TLP of an object's ``object_marking_refs``: the strictest TLP marking among
    them, ``None`` without one (the instance's default applies)."""
    found = [TLP_MARKINGS[ref].tlp for ref in marking_refs if ref in TLP_MARKINGS]
    return max(found, key=TLP_RANK.__getitem__) if found else None


def other_marking_refs(marking_refs: Iterable[str]) -> list[str]:
    """The marking refs that are not TLP (statements, PAP): kept, never interpreted."""
    return sorted({ref for ref in marking_refs if ref not in TLP_MARKINGS})


TLP_FLOOR: Final[Mapping[Tlp, Classification]] = MappingProxyType(
    {
        Tlp.CLEAR: Classification.INTERNAL,
        Tlp.GREEN: Classification.INTERNAL,
        Tlp.AMBER: Classification.CONFIDENTIAL,
        Tlp.AMBER_STRICT: Classification.CONFIDENTIAL,
    }
)
"""The least KNOTS classification of each accepted TLP (CT4). RED has none: refused."""
_CLASSIFICATION_RANK: Final = {c: n for n, c in enumerate(Classification)}


class TlpRedRefusedError(ValueError):
    """TLP:RED is "for the eyes and ears of individual recipients only": a shared SOC tool
    cannot honour that, so KNOTS never holds it, whatever a mapping says (Q6,
    ``tlp_red_refused``)."""

    code: Final = "tlp_red_refused"

    def __init__(self) -> None:
        super().__init__(self.code)


def classification_for_tlp(
    tlp: Tlp | None, *, mapped: Classification | None, default: Classification
) -> Classification:
    """The KNOTS classification of an object (CT4, floors in code):

    - RED is refused (:class:`TlpRedRefusedError`), whatever ``mapped`` says;
    - without a TLP marking the instance's ``default`` applies;
    - the mapping (``cti.yaml``) can only raise the floor, never lower it.
    """
    if tlp is Tlp.RED:
        raise TlpRedRefusedError
    floor = default if tlp is None else TLP_FLOOR[tlp]
    if mapped is None:
        return floor
    return max(floor, mapped, key=_CLASSIFICATION_RANK.__getitem__)


NEVER_LEAVES: Final = frozenset({Tlp.AMBER_STRICT, Tlp.RED})
"""TLPs KNOTS never republishes (CT4: AMBER+STRICT never leaves the bank; RED is never
held)."""


def outgoing_marking_refs(tlp: Tlp) -> tuple[str, ...]:
    """The ``object_marking_refs`` of an object KNOTS publishes with ``tlp`` (Q5 A): the
    TLP 2.0 id through the OASIS extension and, where one exists, the TLP 1.0 equivalent
    (WHITE for CLEAR, GREEN and AMBER as they are). The TLP 1.0 one is what survives at
    OpenCTI. Never the marking-definition object (OpenCTI refuses it with 403 for a writer
    without the right to set markings, CT6). AMBER+STRICT and RED never leave
    (``ValueError``)."""
    if tlp in NEVER_LEAVES:
        msg = f"TLP {tlp.value} never leaves the bank"
        raise ValueError(msg)
    tlp_1 = TLP_1_IDS.get(tlp)
    return (TLP_2_IDS[tlp],) if tlp_1 is None else (TLP_2_IDS[tlp], tlp_1)


class CtiPublishOutcome(StrEnum):
    PUBLISHED = "published"
    """A read-back found the object (by its KNOTS id, also among a rewritten object's
    original ids) with its TLP marking."""
    NOT_CONFIRMED = "not_confirmed"
    """The server accepted the envelope (200 or 202, a status), but no read-back found
    the object with its marking: the status alone never proves it arrived."""


class CtiPublishResult(ContractModel):
    """What ``cti.publish_objects`` records on its action run (``ActionRun.result``) and
    the system note says: the answer, the status followed to its end, and the read-back.
    Ids and counts only, never an object's content."""

    instance_id: Slug
    collection_id: TaxiiCollectionId
    object_ids: list[StixId] = Field(min_length=1, max_length=MAX_PUBLISH_OBJECTS)
    http_status: Literal[200, 202] | None = Field(
        default=None,
        description="The publish answer's status code where the caller saw it. None where "
        "the broker does not expose it (AN-034: the POST goes through the broker of the "
        "taxii-cti-publish definition, which answers the status resource, not the code); "
        "200 and 202 are both success (CT6).",
    )
    status_id: str = Field(min_length=1, max_length=128, pattern=r"^[\x21-\x7e]+$")
    status: TaxiiStatusKind
    success_count: int = Field(ge=0)
    failure_count: int = Field(ge=0)
    pending_count: int = Field(ge=0)
    served_id: StixId | None = Field(
        default=None,
        description="The id under which the read-back found the first object: the KNOTS "
        "id, or the server's own id where it rewrote it.",
    )
    marking_confirmed: bool = False
    outcome: CtiPublishOutcome
    checked_at: AwareDatetime

    @model_validator(mode="after")
    def _confirmed(self) -> Self:
        if len(set(self.object_ids)) != len(self.object_ids):
            msg = "object ids are unique"
            raise ValueError(msg)
        found = self.served_id is not None and self.marking_confirmed
        if self.marking_confirmed and self.served_id is None:
            msg = "a marking is confirmed only on an object the read-back found"
            raise ValueError(msg)
        if (self.outcome is CtiPublishOutcome.PUBLISHED) != (
            found and self.status is TaxiiStatusKind.COMPLETE
        ):
            msg = "published exactly when the status is complete and the read-back found the "
            msg += "object with its marking"
            raise ValueError(msg)
        if self.served_id is not None and stix_type_of(self.served_id) != stix_type_of(
            self.object_ids[0]
        ):
            msg = "the served object has the type of the object sent"
            raise ValueError(msg)
        return self


CTI_CONNECTOR: Final = "taxii-cti"
"""The product-neutral CTI connector (CT1); ``via`` of what it creates."""


class AdvisorySourceKind(StrEnum):
    CTI = "cti"
    """A STIX ``report`` of a collection marked ``advisories: true`` (CT5)."""


class AdvisorySource(ContractModel):
    """Where an advisory (``SEC-ADV``) came from, shown on its page (AN-033): the CTI
    instance and collection, the report's STIX id and version, and its producer."""

    kind: AdvisorySourceKind = AdvisorySourceKind.CTI
    connector_id: ConnectorId = CTI_CONNECTOR
    instance_id: Slug
    collection_id: TaxiiCollectionId
    collection_title: str | None = Field(default=None, min_length=1, max_length=200)
    stix_id: StixId = Field(description="The report's id as the instance serves it.")
    version: AwareDatetime = Field(description="The report's ``modified``.")
    producer_id: StixId | None = Field(
        default=None, description="The identity of ``created_by_ref``."
    )
    producer_name: str | None = Field(default=None, min_length=1, max_length=200)

    @model_validator(mode="after")
    def _types(self) -> Self:
        _require_type(self.stix_id, "report", "stixId")
        _require_type(self.producer_id, "identity", "producerId")
        return self


class SightingRefusal(StrEnum):
    """Why a sighting is refused (``409`` with ``details.reason``)."""

    SIGHTING_LEAKS_INTERNAL_VALUE = "sighting_leaks_internal_value"
    """The payload contains a value of an internal entity of the incident (a host name,
    an IP of the bank, a login, a mail address)."""
    INDICATOR_NOT_FROM_INSTANCE = "indicator_not_from_instance"
    """KNOTS never publishes a sighting of another platform's indicator."""
    INDICATOR_NOT_ACTIVE = "indicator_not_active"
    """Revoked or past ``valid_until``."""
    INDICATOR_NOT_ON_INCIDENT = "indicator_not_on_incident"
    """No entity of the incident matches the indicator."""
    NO_PUBLISH_COLLECTION = "no_publish_collection"
    """The instance has no collection with the direction ``publish``."""
    TLP_NEVER_LEAVES = "tlp_never_leaves"
    """The indicator is AMBER+STRICT: never in a sighting's object refs (CT4)."""
    PREVIEW_CHANGED = "preview_changed"
    """The request names a preview hash that no longer matches the sighting."""
    CTI_UNAVAILABLE = "cti_unavailable"
    """The instance is stopped or unreachable; only the sighting degrades (NFR-12)."""


class SightingPreviewRequest(ContractModel):
    """``previewSighting``: which indicator of which instance. The sighting's counts and
    times come from the incident's evidence, on the server."""

    instance_id: Slug
    indicator_id: StixId = Field(description="The indicator's id as that instance serves it.")

    @model_validator(mode="after")
    def _indicator(self) -> Self:
        _require_type(self.indicator_id, "indicator", "indicatorId")
        return self


class SightingPreview(ContractModel):
    """The exact STIX JSON that will leave (CT6: the preview shows it), with its hash, the
    target collection and the outgoing TLP. ``envelope`` is the TAXII envelope: the bank's
    identity object and the sighting, nothing else."""

    ticket_id: TicketId
    instance_id: Slug
    collection_id: TaxiiCollectionId
    indicator_id: StixId
    sighting_id: StixId = Field(
        description="A UUIDv5 of the incident, the indicator and the instance: a retry "
        "never creates a second sighting."
    )
    tlp: Tlp
    marking_refs: list[StixId] = Field(min_length=1, max_length=2)
    count: int = Field(ge=0, le=999_999_999)
    first_seen: AwareDatetime | None = None
    last_seen: AwareDatetime | None = None
    envelope: dict[str, JsonValue]
    envelope_sha256: Sha256Hex = Field(
        description="SHA-256 of the envelope's canonical JSON; the request names it."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _require_type(self.indicator_id, "indicator", "indicatorId")
        _require_type(self.sighting_id, "sighting", "sightingId")
        if self.tlp in NEVER_LEAVES:
            msg = "AMBER+STRICT and RED never leave the bank"
            raise ValueError(msg)
        if tuple(self.marking_refs) != outgoing_marking_refs(self.tlp):
            msg = "the marking refs are the outgoing TLP's"
            raise ValueError(msg)
        if self.first_seen and self.last_seen and self.last_seen < self.first_seen:
            msg = "lastSeen is not before firstSeen"
            raise ValueError(msg)
        return self


class SightingRequest(ContractModel):
    """``requestSighting``: an action run of ``cti.publish_objects`` (risk ``medium``, the
    ``actionRuns.medium`` step: one approver who is not the requester, Q7), bound to the
    previewed envelope by its hash, with the requester's confirmation."""

    instance_id: Slug
    indicator_id: StixId
    envelope_sha256: Sha256Hex
    justification: str = Field(min_length=10, max_length=500, pattern=r"^[^\r\n]+$")
    confirm: Literal[True]
    """The requester confirms what the preview showed (NFR-16)."""

    @model_validator(mode="after")
    def _indicator(self) -> Self:
        _require_type(self.indicator_id, "indicator", "indicatorId")
        return self


class CtiDirection(StrEnum):
    """A collection's direction in the instance (CT1): KNOTS reads it, publishes to it, or
    both."""

    READ = "read"
    PUBLISH = "publish"


_REASON: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
READ_FAILURE_PATTERN: Final = r"^[a-z][a-z0-9_]{0,59}$"
"""The failure marker of a CTI read (AN-050): a code, never a server's text."""


class CtiRunCounts(ContractModel):
    """The counts of the last read of one collection (``cti.ingested``, CT9): objects read,
    accepted (a Silver row), used as context only and refused per reason. Counts and codes
    only, never a value.

    A read that failed part-way (AN-050) carries its code in ``failed`` and what it counted
    before it failed: its accepted, context and refused objects may then add up to less
    than ``read``. A read that ran through accounts for every object it read."""

    finished_at: AwareDatetime
    read: int = Field(ge=0)
    accepted: int = Field(ge=0)
    context: int = Field(default=0, ge=0)
    refused: dict[str, int] = Field(
        default_factory=dict,
        max_length=32,
        description="Refused objects per reason code (``tlp_red_refused``, ``schema``, ...).",
    )
    failed: str | None = Field(
        default=None,
        pattern=READ_FAILURE_PATTERN,
        description="Why the read failed part-way, a code; null for a read that ran through.",
    )

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        if any(_REASON.fullmatch(k) is None for k in self.refused):
            msg = "refusal reasons are codes"
            raise ValueError(msg)
        if any(n < 0 for n in self.refused.values()):
            msg = "counts are not negative"
            raise ValueError(msg)
        counted = self.accepted + self.context + sum(self.refused.values())
        if self.failed is None and counted != self.read:
            msg = "every object read is accepted, context or refused"
            raise ValueError(msg)
        if counted > self.read:
            msg = "a read counts no more objects than it read"
            raise ValueError(msg)
        return self


class CtiCollection(ContractModel):
    """One collection of an instance, as the ``connectors`` version in force names it."""

    collection_id: TaxiiCollectionId
    directions: list[CtiDirection] = Field(min_length=1, max_length=2)
    advisories: bool = Field(
        default=False, description="Its reports become advisories (CT5); a read collection."
    )
    last_run: CtiRunCounts | None = Field(
        default=None,
        description="The last read's counts (cti.ingested, AN-050), a failed read's too; null "
        "until one is recorded, and always null for a publish-only collection.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if len(set(self.directions)) != len(self.directions):
            msg = "directions are unique"
            raise ValueError(msg)
        reads = CtiDirection.READ in self.directions
        if self.advisories and not reads:
            msg = "an advisory collection is read"
            raise ValueError(msg)
        if self.last_run is not None and not reads:
            msg = "only a read collection has a last read"
            raise ValueError(msg)
        return self


class CtiInstanceStatus(ContractModel):
    """``getCtiInstances``: one ``taxii-cti`` instance of the ``connectors`` version in force
    (CT1), read only: its collections with their direction, whether the instance and its
    publish writer are switched on, and whether an emergency stop holds it. Never a secret
    reference, an endpoint URL or a tenant (NFR-08)."""

    instance_id: Slug
    connector_id: ConnectorId = CTI_CONNECTOR
    enabled: bool = Field(description="The reading instance is switched on and not stopped.")
    stopped: bool = Field(description="An emergency stop of taxii-cti is in force.")
    publish_writer: bool = Field(
        description="A taxii-cti-publish writer of this instance is configured and switched on "
        "(the push collection's own identity, CT6)."
    )
    collections: list[CtiCollection] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _unique(self) -> Self:
        ids = [c.collection_id for c in self.collections]
        if len(set(ids)) != len(ids):
            msg = "collections are unique"
            raise ValueError(msg)
        if self.enabled and self.stopped:
            msg = "a stopped instance is not enabled"
            raise ValueError(msg)
        return self


__all__ = [
    "CTI_CONNECTOR",
    "DATE_ADDED_FIRST",
    "DATE_ADDED_LAST",
    "ERROR_CODE_PATTERN",
    "JSON_TYPE",
    "MAX_ENVELOPE_BYTES",
    "MAX_PAGE_OBJECTS",
    "MAX_PUBLISH_OBJECTS",
    "NEVER_LEAVES",
    "OPENCTI_AMBER_STRICT",
    "PUBLISH_STATUSES",
    "READ_FAILURE_PATTERN",
    "STIX_ID_PATTERN",
    "TAXII_MEDIA_TYPE",
    "TAXII_RESPONSE_HEADERS",
    "TAXII_TYPE",
    "TAXII_VERSION",
    "TLP_1_IDS",
    "TLP_2_EXTENSION",
    "TLP_2_IDS",
    "TLP_FLOOR",
    "TLP_MARKINGS",
    "TLP_RANK",
    "AdvisorySource",
    "AdvisorySourceKind",
    "CtiCollection",
    "CtiDirection",
    "CtiInstanceStatus",
    "CtiPublishOutcome",
    "CtiPublishResult",
    "CtiRunCounts",
    "SightingPreview",
    "SightingPreviewRequest",
    "SightingRefusal",
    "SightingRequest",
    "StixId",
    "StixType",
    "TaxiiCollectionId",
    "TaxiiEnvelope",
    "TaxiiError",
    "TaxiiModel",
    "TaxiiNext",
    "TaxiiStatus",
    "TaxiiStatusDetail",
    "TaxiiStatusKind",
    "Tlp",
    "TlpMarking",
    "TlpRedRefusedError",
    "TlpScheme",
    "classification_for_tlp",
    "envelope_size_problem",
    "error_media_type",
    "is_stix_id",
    "original_ids",
    "other_marking_refs",
    "outgoing_marking_refs",
    "parse_media_type",
    "publish_answer_accepted",
    "read_taxii_error",
    "served_as",
    "stix_type_of",
    "taxii_media_type",
    "tlp_of",
]
