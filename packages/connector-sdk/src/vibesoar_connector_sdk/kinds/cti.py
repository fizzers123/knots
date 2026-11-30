"""CTI kinds over TAXII 2.1 (ADR 0030 CT1, AN-030): the queries ``cti.objects``,
``cti.object`` and ``cti.status`` (AN-034) and the action ``cti.publish_objects``.

Product-neutral: any TAXII 2.1 server implements them through the ``taxii-cti``
definition (AN-032), with the ``taxii`` paging strategy (``plan.PagingStrategy.TAXII``).
No code mock answers them; the mock world's TAXII server does (AN-031).

- ``cti.objects`` reads one collection's objects: ``added_after`` (exclusive, the server's
  time of adding, never a STIX time), ``limit``, the opaque ``next`` and ``match[type]``.
  Its items are STIX objects with their own snake_case names; KNOTS code reads ``type``
  and ``id`` and Silver validates the rest (CT2).
- ``cti.publish_objects`` adds an envelope of at most 100 objects to one collection. Risk
  floor ``medium`` (a sighting is one approval by a senior role who is not the requester,
  Q7); blast radius one collection; dry run ``preview`` only (TAXII has no native dry
  run: the preview is the exact JSON, CT6). Floors in code: never a marking-definition
  object (OpenCTI refuses it with 403, and KNOTS sends refs only, CT6), never an object
  marked AMBER+STRICT or RED (CT4), unique ids, no object or envelope over 1 MiB (CT1).
  Its request may answer the TAXII status (``plan.ResponseModel.TAXII_STATUS``): the run's
  result then carries :func:`status_summary`.
- ``cti.object`` (AN-034) reads one object of a collection by its id (``match[id]``): the
  read-back of a sighting KNOTS published (CT6). A platform that rewrote the id serves it
  under its own; the read-back then finds it among a collection's objects added since
  (``cti.objects`` with ``added_after``) by the original ids it keeps.
- ``cti.status`` (AN-034) reads the status of an Add Objects request by its id (TAXII 2.1
  section 5.6, ``GET {api root}/status/{id}/``) with the poster's identity: one item,
  :func:`status_summary`, the only read of one object without a list envelope
  (``taxii_status``). A server keeps a status for 24 hours; "complete" never proves the
  objects arrived (CT6).
"""

from typing import Annotated, Final, Self

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.base import (
    ActionKind,
    QueryKind,
    QueryParams,
    ResultItem,
    SnakeResultItem,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import DryRunMode
from vibesoar_contracts.cti import (
    MAX_PAGE_OBJECTS,
    MAX_PUBLISH_OBJECTS,
    NEVER_LEAVES,
    StixId,
    StixType,
    TaxiiCollectionId,
    TaxiiNext,
    TaxiiStatus,
    TaxiiStatusKind,
    envelope_size_problem,
    is_stix_id,
    stix_type_of,
    tlp_of,
)
from vibesoar_contracts.enums import Capability, RiskClass

COLLECTION_ENTITY_PREFIX: Final = "share:taxii."
"""A publish run's target: the collection, as ``share:taxii.<collection id>``. A TAXII
collection is where intelligence is shared; no other entity kind fits, and a kind of its
own would be an entity-graph change (the web, the graph). Blast radius: one."""
MARKING_DEFINITION: Final = "marking-definition"
SPEC_VERSION: Final = "2.1"


def collection_entity(collection_id: str) -> str:
    """The target entity id of a collection (``share:taxii.<id>``)."""
    return f"{COLLECTION_ENTITY_PREFIX}{collection_id}"


class ObjectsQuery(QueryParams):
    """``cti.objects``: ``GET {api root}/collections/{id}/objects/`` (TAXII 2.1 section
    5.4)."""

    collection_id: TaxiiCollectionId
    added_after: AwareDatetime | None = None
    """Exclusive: objects the server added strictly after it (CT1)."""
    limit: int = Field(default=MAX_PAGE_OBJECTS, ge=1, le=MAX_PAGE_OBJECTS)
    """A server may cap it silently: a short page is not the end, only ``more`` is."""
    next: TaxiiNext | None = None
    """The previous page's ``next``, unchanged."""
    match_type: list[StixType] = Field(default_factory=list, max_length=20)
    """``match[type]``, comma-joined on the wire."""

    @model_validator(mode="after")
    def _unique(self) -> Self:
        if len(set(self.match_type)) != len(self.match_type):
            msg = "match_type is unique"
            raise ValueError(msg)
        return self


class StixObjectItem(SnakeResultItem):
    """One served STIX object, as far as KNOTS code reads it: ``type`` and ``id``. Every
    other property passes through for Silver (CT2)."""

    type: StixType
    id: str = Field(min_length=1, max_length=300)


def _object_problem(item: dict[str, JsonValue]) -> str | None:
    kind = item.get("type")
    object_id = item.get("id")
    if not isinstance(kind, str) or not is_stix_id(object_id, of_type=kind):
        return "every object has a type and an id of that type"
    if item.get("spec_version") != SPEC_VERSION:
        return "every object is STIX 2.1 (spec_version 2.1)"
    if kind == MARKING_DEFINITION:
        return "never a marking-definition object: only marking refs leave"
    refs = item.get("object_marking_refs", [])
    if not isinstance(refs, list) or not all(isinstance(r, str) for r in refs):
        return "object_marking_refs is a list of ids"
    tlp = tlp_of(r for r in refs if isinstance(r, str))
    if tlp in NEVER_LEAVES:
        return "an object marked AMBER+STRICT or RED never leaves the bank"
    return None


class PublishObjectsParams(ActionParams):
    """``cti.publish_objects``: ``POST {api root}/collections/{id}/objects/`` with an
    envelope (TAXII 2.1 section 5.5)."""

    collection_id: TaxiiCollectionId
    objects: list[dict[str, JsonValue]] = Field(min_length=1, max_length=MAX_PUBLISH_OBJECTS)
    """The envelope's objects, STIX 2.1 with their own snake_case names."""

    @model_validator(mode="after")
    def _objects(self) -> Self:
        for item in self.objects:
            problem = _object_problem(item)
            if problem is not None:
                raise ValueError(problem)
        ids = [item["id"] for item in self.objects]
        if len(set(map(str, ids))) != len(ids):
            msg = "object ids are unique in an envelope"
            raise ValueError(msg)
        size = envelope_size_problem(self.objects)
        if size is not None:
            raise ValueError(size)
        return self

    def object_ids(self) -> list[str]:
        return [str(item["id"]) for item in self.objects]

    def object_types(self) -> list[str]:
        return sorted({stix_type_of(i) for i in self.object_ids()})

    def envelope(self) -> dict[str, JsonValue]:
        """The TAXII envelope as it is sent."""
        objects: list[JsonValue] = list(self.objects)
        return {"objects": objects}

    def targets(self) -> list[str]:
        return [collection_entity(self.collection_id)]


class ObjectQuery(QueryParams):
    """``cti.object``: ``GET {api root}/collections/{id}/objects/?match[id]=<id>`` (TAXII
    2.1 section 5.4), every version filter the server's default (the newest)."""

    collection_id: TaxiiCollectionId
    object_id: StixId


TaxiiStatusId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._~-]{1,128}$")]
"""A status id as one URL path segment without escaping (``status/{id}/``)."""


class StatusQuery(QueryParams):
    """``cti.status``: ``GET {api root}/status/{id}/`` (TAXII 2.1 section 5.6)."""

    status_id: TaxiiStatusId


class StatusItem(ResultItem):
    """The status in KNOTS's own words: its id, state and counts. Never an object id of
    ``successes``, ``failures`` or ``pendings``, never a message."""

    status_id: TaxiiStatusId
    status: TaxiiStatusKind
    total_count: int = Field(ge=0)
    success_count: int = Field(ge=0)
    failure_count: int = Field(ge=0)
    pending_count: int = Field(ge=0)


def status_summary(status: TaxiiStatus) -> dict[str, JsonValue]:
    """A validated status as :class:`StatusItem`'s JSON (camelCase): what an action's
    result and the ``cti.status`` query carry, and nothing else."""
    item = StatusItem(
        status_id=status.id,
        status=status.status,
        total_count=status.total_count,
        success_count=status.success_count,
        failure_count=status.failure_count,
        pending_count=status.pending_count,
    )
    found: dict[str, JsonValue] = item.model_dump(mode="json", by_alias=True)
    return found


OBJECTS = QueryKind(
    namespace="cti", name="objects", params_model=ObjectsQuery, result_model=StixObjectItem
)
OBJECT = QueryKind(
    namespace="cti", name="object", params_model=ObjectQuery, result_model=StixObjectItem
)
STATUS = QueryKind(
    namespace="cti", name="status", params_model=StatusQuery, result_model=StatusItem, max_items=1
)
PUBLISH_OBJECTS = ActionKind(
    id="cti.publish_objects",
    capability=Capability.DETECTION,
    title="Publish STIX objects to a TAXII collection",
    params_model=PublishObjectsParams,
    risk_floor=RiskClass.MEDIUM,
    blast_radius_ceiling=1,
    dry_run_modes=(DryRunMode.PREVIEW,),
)

ACTIONS = (PUBLISH_OBJECTS,)
QUERIES = (OBJECTS, OBJECT, STATUS)
