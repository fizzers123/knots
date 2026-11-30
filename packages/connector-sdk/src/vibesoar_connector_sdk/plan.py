"""The compiled request model of a connector definition (ADR 0018 section 4, CN-010).

The compiler (CN-011, ``vibesoar_connector_sdk.content``) turns ``connector.yaml`` into a
``CompiledDefinition``; the broker (CN-012, ``vibesoar_connector_sdk.broker``) sends only
what it describes. These are frozen types with their structural validation and nothing
else: no rendering, no network, no file access.

Templates are already parsed: literal text and placeholders, each placeholder a reference
to an allowed root with an optional filter from a closed set. Nothing is ever evaluated.
The structural rules checked here hold for every compiled definition, whoever built it:

- a placeholder names an allowed root (``params``, ``item``, ``cursor.since``,
  ``page.size``, ``action.id``, ``action.paramsType``, ``query.kind``, ``instance.<attr>``)
  or one of its request's declared params;
- a placeholder in a path passes ``segment`` (one percent-encoded path segment);
- every request a source, an action, a query or a script names is declared;
- next-link paging needs an envelope with a next link; ``taxii`` paging is a ``GET`` read
  of TAXII's envelope (``objects``, ``next``) whose query leaves ``added_after``, ``limit``
  and ``next`` to the broker; a native dry run needs the body field the broker writes the
  flag to;
- limits are at or below the code ceilings (CG5).

The guardrails that need more context (CG1 to CG19: schemes and slots, path traversal,
the header allowlist, the kinds' floors and ceilings, tier 0) are the guardrail suite of
CN-011, called by the compiler.

The one piece of behaviour here is the ``taxii`` strategy's paging rules (ADR 0030 CT1,
AN-030): pure functions over an answer already received (:func:`read_taxii_page`,
:class:`TaxiiPager`), so every caller pages a TAXII collection the same way. No network.
"""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Final, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    model_validator,
)
from pydantic.alias_generators import to_camel

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import (
    ConnectorContentPath,
    ConnectorRole,
    DryRunMode,
    QueryKindId,
    RequestEffect,
    RequestName,
)
from vibesoar_contracts.cti import (
    MAX_PAGE_OBJECTS,
    TaxiiEnvelope,
    taxii_media_type,
)
from vibesoar_contracts.enums import Capability, ConnectorImplementation, EntityKind, RiskClass
from vibesoar_contracts.ids import ActionId, ConnectorId, Sha256Hex, Slug

SCHEMA_VERSION: Literal[1] = 1
MAX_PAGE_SIZE = 500
"""Items per page, at most (CG5)."""
MAX_PAGES = 200
"""Pages per call, at most (CG5)."""
MAX_TEMPLATE_PARTS = 64
MAX_REQUESTS = 100
MAX_STATEMENTS = 50
"""Named statements one request may hold (LY-032)."""
MAX_STATEMENT_CHARS = 16 * 1024
"""The longest statement text (Databricks' own limit is higher; a hunt is short)."""
MAX_STATEMENT_PARAMETERS = 32
STATEMENT_ENVELOPE = ("data_array", "next_chunk_internal_link", "/manifest/truncated")
"""``statement_chunks``: the rows, the next chunk and the truncation flag of a Databricks
SQL Statement Execution answer (``INLINE``, ``JSON_ARRAY``), by their own names."""
STATEMENT_BODY_KEYS = frozenset({"statement", "parameters"})
"""Body fields the broker writes from the chosen statement; content never sets them."""
TAXII_ENVELOPE = ("objects", "next")
"""``taxii``: the items and the ``next`` token of a TAXII 2.1 envelope, by their own names
(``more`` is read by :func:`read_taxii_page`)."""
_TAXII_MATCH: Final = re.compile(r"match\[[a-z_][a-z0-9_.]{0,62}\]")
TAXII_QUERY_KEYS = frozenset({"added_after", "limit", "next"})
"""Query keys the broker writes from the pager; content never sets them."""

Effect = RequestEffect
"""What a named request does to the product: ``read`` or ``write`` (CG7)."""
__all__ = [
    "MAX_PAGES",
    "MAX_PAGE_SIZE",
    "MAX_STATEMENTS",
    "SCHEMA_VERSION",
    "STATEMENT_BODY_KEYS",
    "STATEMENT_ENVELOPE",
    "TAXII_ENVELOPE",
    "TAXII_MATCH_KEY",
    "TAXII_QUERY_KEYS",
    "TAXII_STATUS_ACTION",
    "TAXII_STATUS_QUERY",
    "ActionImplementation",
    "AuthScheme",
    "AuthSpec",
    "BodyField",
    "BodyTemplate",
    "CompiledDefinition",
    "ConnectorPlan",
    "ConstMapping",
    "DryRunMode",
    "Effect",
    "Envelope",
    "EventsPlan",
    "FieldMapping",
    "Filter",
    "ForEachImplementation",
    "FromMapping",
    "IdempotencyCarriage",
    "IdempotencyKind",
    "InventoryPlan",
    "JsonPointer",
    "Limits",
    "LiteralList",
    "LiteralPart",
    "MediaType",
    "Method",
    "Paging",
    "PagingStrategy",
    "ParamName",
    "Placeholder",
    "PlanModel",
    "PointerMapping",
    "RecordMapping",
    "RecordTarget",
    "RequestImplementation",
    "RequestParamSpec",
    "RequestParamType",
    "RequestQueryKey",
    "RequestSpec",
    "ResponseModel",
    "ResponseSpec",
    "ScriptImplementation",
    "SourcePlan",
    "StatementParam",
    "StatementParamType",
    "StatementTemplate",
    "TaxiiPage",
    "TaxiiPager",
    "TaxiiPagingError",
    "TaxiiPagingRefusal",
    "TaxiiRequest",
    "Template",
    "TemplatePart",
    "read_taxii_page",
    "taxii_time",
]

JsonPointer = Annotated[str, Field(max_length=256, pattern=r"^(/([^/~]|~[01])*)*$")]
"""An RFC 6901 JSON pointer into one record or body; ``""`` is the whole document."""

_NAME = r"^[A-Za-z_$@][A-Za-z0-9_$@.-]{0,63}$"
QueryKey = Annotated[str, Field(pattern=_NAME)]
"""A query parameter, header or body field name of a product (``$filter``, ``top``,
``@odata.nextLink``)."""
TAXII_MATCH_KEY = r"match\[[a-z_][a-z0-9_.]{0,62}\]"
"""A TAXII 2.1 filter (section 3.5): ``match[type]``, ``match[id]``, ``match[version]``."""
RequestQueryKey = Annotated[str, Field(pattern=rf"^(?:{_NAME[1:-1]}|{TAXII_MATCH_KEY})$")]
"""A key of a request's query: a :data:`QueryKey`, or a TAXII ``match[<field>]`` filter,
which only a ``taxii`` read may carry."""
HeaderName = Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9-]{0,63}$")]
ParamName = Annotated[str, Field(pattern=r"^[a-z][A-Za-z0-9]{0,63}$")]
"""A declared param of a script's request (``machineId``)."""


def _no_dot_segments(path: str) -> str:
    if any(segment in {".", ".."} for segment in path.split("/")):
        msg = "a base path has no . or .. segment"
        raise ValueError(msg)
    return path


BasePath = Annotated[
    str,
    Field(max_length=200, pattern=r"^(/[A-Za-z0-9._~-]+)*$"),
    AfterValidator(_no_dot_segments),
]
"""Below the instance's base URL: ``/graph/defender-xdr/v1.0/security``. Empty is the
root. No ``..`` segment (checked again by the broker, CG3)."""
_REF_SEGMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


class PlanModel(BaseModel):
    """camelCase in the canonical JSON, unknown fields refused, immutable. Unlike
    ``ContractModel`` it never strips whitespace: a template's literal text is exact."""

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="forbid",
        frozen=True,
    )


class Method(StrEnum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"


class Filter(StrEnum):
    """The closed set of template filters (code, ADR 0018 "The template language")."""

    SEGMENT = "segment"
    """One percent-encoded path segment; required in a path."""
    QUERY = "query"
    JSON = "json"
    ISO8601 = "iso8601"
    ODATA_DATETIME = "odata_datetime"
    ODATA_STRING = "odata_string"
    """Quoted and escaped."""
    ENTITY_KEY = "entity_key"
    """The key of an entity id (``device:laptop-zh-0412`` -> ``laptop-zh-0412``)."""


_FIXED_ROOTS: dict[str, frozenset[str]] = {
    "cursor": frozenset({"since"}),
    "page": frozenset({"size"}),
    "action": frozenset({"id", "paramsType"}),
    "query": frozenset({"kind"}),
}
_OPEN_ROOTS = frozenset({"params", "item", "instance"})


class LiteralPart(PlanModel):
    kind: Literal["literal"] = "literal"
    text: str = Field(min_length=1, max_length=2000)


class Placeholder(PlanModel):
    """``{{ cursor.since | iso8601 }}`` as ``ref=("cursor", "since"), filter=iso8601``."""

    kind: Literal["placeholder"] = "placeholder"
    ref: tuple[str, ...] = Field(min_length=1, max_length=8)
    filter: Filter | None = None

    @model_validator(mode="after")
    def _ref(self) -> Self:
        if not all(_REF_SEGMENT.match(part) for part in self.ref):
            msg = "a placeholder reference is dotted names only"
            raise ValueError(msg)
        root, rest = self.ref[0], self.ref[1:]
        fixed = _FIXED_ROOTS.get(root)
        if fixed is not None and (len(rest) != 1 or rest[0] not in fixed):
            msg = f"{root} has only {sorted(fixed)}"
            raise ValueError(msg)
        if root not in _FIXED_ROOTS and root not in _OPEN_ROOTS and rest:
            msg = "only an allowed root has dotted members; a declared param is one name"
            raise ValueError(msg)
        if root == "instance" and len(rest) != 1:
            msg = "instance.<attribute> names one non-secret attribute"
            raise ValueError(msg)
        return self

    @property
    def root(self) -> str:
        return self.ref[0]

    @property
    def is_input_root(self) -> bool:
        """An allowed root rather than a declared request param (CG4)."""
        return self.root in _OPEN_ROOTS or self.root in _FIXED_ROOTS

    def source(self) -> str:
        name = ".".join(self.ref)
        return f"{{{{ {name} | {self.filter.value} }}}}" if self.filter else f"{{{{ {name} }}}}"


TemplatePart = Annotated[LiteralPart | Placeholder, Field(discriminator="kind")]


class Template(PlanModel):
    """A parsed template: literal text and placeholders, in order."""

    parts: tuple[TemplatePart, ...] = Field(min_length=1, max_length=MAX_TEMPLATE_PARTS)

    @classmethod
    def literal(cls, text: str) -> "Template":
        return cls(parts=(LiteralPart(text=text),))

    def placeholders(self) -> list[Placeholder]:
        return [part for part in self.parts if isinstance(part, Placeholder)]

    def literals(self) -> list[str]:
        return [part.text for part in self.parts if isinstance(part, LiteralPart)]

    def source(self) -> str:
        """The template as it was written, for the structural diff and the UI. Never a
        rendered value."""
        return "".join(
            part.text if isinstance(part, LiteralPart) else part.source() for part in self.parts
        )


MAX_LITERAL_ITEMS: Final = 64
LiteralItem = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[\x20-\x7e]+$")]


class LiteralList(PlanModel):
    """A body field that is a fixed list of strings, sent as a JSON array (FT-021: a search
    API that takes the fields to return and the sort order as arrays). Content constants,
    never an input: nothing in it is rendered."""

    items: tuple[LiteralItem, ...] = Field(max_length=MAX_LITERAL_ITEMS)


BodyField = Template | LiteralList
"""One field of a body object: a template, or a fixed list of strings."""
BodyTemplate = Template | dict[QueryKey, BodyField]
"""A body: one template (``{{ params | json }}``) or an object of field templates (or fixed
lists of strings)."""


class RequestParamType(StrEnum):
    """Types of a script request's declared params (code); the value is checked before
    rendering."""

    HOSTNAME = "hostname"
    ENTITY_ID = "entity_id"
    STRING = "string"


_UNBOUNDED_PATTERN: Final = re.compile(r"\)[*+?{]|\\[1-9]|\(\?P=|\(\?<?[=!]")
"""Constructs refused in a param pattern: a quantified group (nested repetition), a
backreference and a lookaround (CN-040)."""


class RequestParamSpec(PlanModel):
    """A param a script passes to one of its requests: a type from code or a pattern."""

    type: RequestParamType = RequestParamType.STRING
    pattern: str | None = Field(default=None, min_length=1, max_length=200)
    max_length: int = Field(default=256, ge=1, le=2000)

    @model_validator(mode="after")
    def _pattern(self) -> Self:
        """CN-040 security review: the broker matches on the worker's event loop, so a
        pattern with catastrophic backtracking would stall every intake and run. No
        quantified group, no backreference, no lookaround."""
        if self.pattern is not None:
            if not (self.pattern.startswith("^") and self.pattern.endswith("$")):
                msg = "a param pattern is anchored (^...$)"
                raise ValueError(msg)
            try:
                re.compile(self.pattern)
            except re.error:
                msg = "a param pattern is a valid regular expression"
                raise ValueError(msg) from None
            if _UNBOUNDED_PATTERN.search(self.pattern):
                msg = "a param pattern has no quantified group, backreference or lookaround"
                raise ValueError(msg)
        return self


class ResponseModel(StrEnum):
    """A response the broker validates as an SDK model as a whole."""

    HEALTH_REPORT = "health_report"
    EXECUTION_RESULT = "execution_result"
    STATUS_OK = "status_ok"
    """A health request of a product without KNOTS' health shape (FT-021: Exabeam's
    ``GET /health-consumption/v1/health/appStatus``): a ``200`` is ``ok``; the body is not
    read. Any other answer fails as every read does."""
    TAXII_STATUS = "taxii_status"
    """A TAXII 2.1 status resource (section 4.3.1, ADR 0030 CT6, AN-034), validated as
    ``vibesoar_contracts.cti.TaxiiStatus``; anything else is ``envelope_invalid``. Allowed
    in exactly two positions (CG10, ``taxii_status_not_allowed`` elsewhere): the write
    request of the action ``cti.publish_objects`` (the run's result carries the status's
    id, state and counts) and the ``GET`` of the query ``cti.status`` (one item, the same
    summary): the only read of one object without a list envelope. Never an object id or
    a message of the status."""


TAXII_STATUS_ACTION: Final = "cti.publish_objects"
"""The one action kind whose request may answer ``taxii_status``."""
TAXII_STATUS_QUERY: Final = "cti.status"
"""The one query kind whose request may answer ``taxii_status``."""


class Envelope(PlanModel):
    """Where the items and the next link are in a list response: ``{"value": [...],
    "@odata.nextLink": ...}``."""

    items_field: QueryKey
    next_link_field: QueryKey | None = None
    truncated_pointer: JsonPointer | None = None
    """``/@knots.truncated``: the product says it cut the answer (a query's ``truncated``)."""


class MediaType(StrEnum):
    """What a request sends as ``Accept`` (and ``Content-Type`` with a body), and what its
    answer must be (code, a closed set)."""

    JSON = "json"
    """``application/json``: every product before AN-030."""
    TAXII = "taxii"
    """``application/taxii+json;version=2.1`` (ADR 0030 CT1): a success answer must be it,
    compared by type and ``version`` only (``charset`` accepted); an error is read from it
    or from plain ``application/json``."""


class ResponseSpec(PlanModel):
    """Exactly one of a model or an envelope."""

    model: ResponseModel | None = None
    envelope: Envelope | None = None

    @model_validator(mode="after")
    def _one(self) -> Self:
        if (self.model is None) == (self.envelope is None):
            msg = "a response has a model or an envelope"
            raise ValueError(msg)
        return self


class PagingStrategy(StrEnum):
    """The closed set of paging strategies (code). Content picks one and names its keys."""

    NONE = "none"
    NEXT_LINK = "next_link"
    """Follow the envelope's next link: same host, same path, only the ``keep`` keys (CG3)."""
    SKIP_TOP = "skip_top"
    """Count pages with a skip and a top parameter."""
    STATEMENT_CHUNKS = "statement_chunks"
    """A SQL statement's result chunks (Databricks' Statement Execution API, LY-032): the
    rows of the first answer, then each next chunk by ``GET`` on the statement's own chunk
    path below the request's path, same origin (CG3); records keyed by the manifest's
    column names."""
    TAXII = "taxii"
    """A TAXII 2.1 collection (ADR 0030 CT1): ``added_after`` from the cursor (exclusive),
    ``limit`` and the opaque ``next``, sent back unchanged. The loop continues while the
    envelope says ``more``; only ``more`` ends it, since a server may cap ``limit``
    silently. Without a ``next`` the next page starts after the page's
    ``X-TAXII-Date-Added-Last``. The cursor advances to the newest
    ``X-TAXII-Date-Added-Last`` (:class:`TaxiiPager`)."""


class Paging(PlanModel):
    strategy: PagingStrategy = PagingStrategy.NONE
    keep: tuple[QueryKey, ...] = Field(default=(), max_length=20)
    """``next_link``: the query keys a next link may carry."""
    skip_param: QueryKey | None = None
    top_param: QueryKey | None = None

    @model_validator(mode="after")
    def _keys(self) -> Self:
        if len(set(self.keep)) != len(self.keep):
            msg = "keep is unique"
            raise ValueError(msg)
        next_link = self.strategy is PagingStrategy.NEXT_LINK
        skip_top = self.strategy is PagingStrategy.SKIP_TOP
        if next_link != bool(self.keep):
            msg = "exactly next-link paging names the keys it keeps"
            raise ValueError(msg)
        if skip_top != (self.skip_param is not None and self.top_param is not None):
            msg = "exactly skip/top paging names its skip and top parameters"
            raise ValueError(msg)
        if not skip_top and (self.skip_param is not None or self.top_param is not None):
            msg = "skip and top parameters belong to skip/top paging"
            raise ValueError(msg)
        return self


class IdempotencyKind(StrEnum):
    HEADER = "header"
    BODY = "body"
    NONE = "none"
    """The product has none: one call per run (the engine's claim), never retried (CG6)."""


class IdempotencyCarriage(PlanModel):
    """Where the product takes the engine's idempotency key (CG13). The broker attaches
    it; content can neither remove the engine's claim nor set the key."""

    kind: IdempotencyKind = IdempotencyKind.NONE
    header: HeaderName | None = None
    body_pointer: JsonPointer | None = None

    @model_validator(mode="after")
    def _where(self) -> Self:
        if (self.kind is IdempotencyKind.HEADER) != (self.header is not None):
            msg = "exactly a header carriage names its header"
            raise ValueError(msg)
        if (self.kind is IdempotencyKind.BODY) != (self.body_pointer is not None):
            msg = "exactly a body carriage names its body field"
            raise ValueError(msg)
        return self


class StatementParamType(StrEnum):
    """The closed set of a statement parameter's SQL types (code). The value is rendered
    as text, as the Statement Execution API takes it, and typed by the warehouse."""

    STRING = "STRING"
    BIGINT = "BIGINT"
    INT = "INT"
    BOOLEAN = "BOOLEAN"
    DATE = "DATE"
    TIMESTAMP = "TIMESTAMP"


StatementParamName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
"""``:user`` in a statement is the parameter ``user``."""
ViewName = Annotated[
    str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}\.[a-z][a-z0-9_]{0,63}\.[a-z][a-z0-9_]{0,63}$")
]
"""A view as ``<catalog>.<schema>.<view>``, lowercase."""


class StatementParam(PlanModel):
    """One named parameter: its SQL type and the template of its value."""

    type: StatementParamType
    value: Template


class StatementTemplate(PlanModel):
    """A named statement of a request (a hunt template, a baseline query, LY-032): fixed
    text with named parameters only, over the views it declares. The text is checked by
    the content suite at sync (one ``SELECT``, no ``;``, no literal values, no table
    outside ``views``); the broker sends it as it is, never with a value spliced in."""

    text: str = Field(min_length=1, max_length=MAX_STATEMENT_CHARS)
    views: tuple[ViewName, ...] = Field(min_length=1, max_length=20)
    entity_kind: EntityKind | None = None
    """The kind of entity the statement hunts; ``params.entityId`` must be of it."""
    parameters: dict[StatementParamName, StatementParam] = Field(
        default_factory=dict, max_length=MAX_STATEMENT_PARAMETERS
    )

    @model_validator(mode="after")
    def _unique_views(self) -> Self:
        if len(set(self.views)) != len(self.views):
            msg = "views are unique"
            raise ValueError(msg)
        return self


class RequestSpec(PlanModel):
    """One named request: the only thing content can ask the broker to send."""

    name: RequestName
    effect: Effect
    method: Method
    path: Template
    query: dict[RequestQueryKey, Template] = Field(default_factory=dict, max_length=20)
    headers: dict[HeaderName, Template] = Field(default_factory=dict, max_length=20)
    body: BodyTemplate | None = None
    params: dict[ParamName, RequestParamSpec] = Field(default_factory=dict, max_length=20)
    """Declared params of a request a script calls (``machineId``)."""
    response: ResponseSpec | None = None
    paging: Paging = Field(default_factory=Paging)
    idempotency: IdempotencyCarriage = Field(default_factory=IdempotencyCarriage)
    native_dry_run_pointer: JsonPointer | None = None
    """``dryRun: { native: /dryRun }``: the body field the broker writes the run's flag to."""
    statements: dict[RequestName, StatementTemplate] = Field(
        default_factory=dict, max_length=MAX_STATEMENTS, exclude_if=lambda value: not value
    )
    """Named statements (LY-032): the broker writes the chosen one's text and parameters
    into the body (``statement``, ``parameters``). Left out of the canonical form when
    empty, so no definition without statements changes its hash."""
    media_type: MediaType = Field(
        default=MediaType.JSON, exclude_if=lambda value: value is MediaType.JSON
    )
    """``taxii`` for a TAXII 2.1 server (AN-030). Left out of the canonical form when
    ``json``, so no existing definition changes its hash."""

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if not self.path.literals() or not self.path.source().startswith("/"):
            msg = "a path starts with a literal '/'"
            raise ValueError(msg)
        for placeholder in self.path.placeholders():
            if placeholder.filter is not Filter.SEGMENT:
                msg = "a path placeholder passes segment"
                raise ValueError(msg)
        for template in self._templates():
            for placeholder in template.placeholders():
                if not placeholder.is_input_root and (
                    len(placeholder.ref) != 1 or placeholder.root not in self.params
                ):
                    msg = "a placeholder names an allowed root or a declared param"
                    raise ValueError(msg)
        if self.method is Method.GET and self.body is not None:
            msg = "a GET has no body"
            raise ValueError(msg)
        envelope = self.response.envelope if self.response is not None else None
        if self.paging.strategy is PagingStrategy.NEXT_LINK and (
            envelope is None or envelope.next_link_field is None
        ):
            msg = "next-link paging needs an envelope with a next link"
            raise ValueError(msg)
        if self.native_dry_run_pointer is not None and (
            self.effect is not Effect.WRITE or self.body is None
        ):
            msg = "a native dry run writes its flag into the body of a write"
            raise ValueError(msg)
        if self.idempotency.kind is IdempotencyKind.BODY and self.body is None:
            msg = "a body carriage needs a body"
            raise ValueError(msg)
        self._check_statements(envelope)
        self._check_taxii(envelope)
        return self

    def _check_taxii(self, envelope: "Envelope | None") -> None:
        if self.paging.strategy is not PagingStrategy.TAXII:
            if any(_TAXII_MATCH.fullmatch(key) for key in self.query):
                msg = "only a taxii read carries match[...] filters"
                raise ValueError(msg)
            return
        if self.effect is not Effect.READ or self.method is not Method.GET:
            msg = "taxii paging is a read sent by GET"
            raise ValueError(msg)
        if self.media_type is not MediaType.TAXII:
            msg = "taxii paging reads the taxii media type"
            raise ValueError(msg)
        items, next_field = TAXII_ENVELOPE
        if (
            envelope is None
            or envelope.items_field != items
            or envelope.next_link_field != next_field
            or envelope.truncated_pointer is not None
        ):
            msg = f"taxii paging reads the envelope {list(TAXII_ENVELOPE)}"
            raise ValueError(msg)
        if TAXII_QUERY_KEYS & set(self.query):
            msg = f"taxii paging leaves {sorted(TAXII_QUERY_KEYS)} to the broker"
            raise ValueError(msg)

    def _check_statements(self, envelope: "Envelope | None") -> None:
        chunks = self.paging.strategy is PagingStrategy.STATEMENT_CHUNKS
        if chunks != bool(self.statements):
            msg = "exactly a request with statements pages by statement_chunks"
            raise ValueError(msg)
        if not chunks:
            return
        if self.effect is not Effect.READ or self.method is not Method.POST:
            msg = "a statement is a read sent by POST"
            raise ValueError(msg)
        if not isinstance(self.body, dict) or STATEMENT_BODY_KEYS & set(self.body):
            msg = "a statement request has a body object without statement and parameters"
            raise ValueError(msg)
        items, next_link, truncated = STATEMENT_ENVELOPE
        if (
            envelope is None
            or envelope.items_field != items
            or envelope.next_link_field != next_link
            or envelope.truncated_pointer != truncated
        ):
            msg = f"statement_chunks reads the envelope {list(STATEMENT_ENVELOPE)}"
            raise ValueError(msg)

    def _templates(self) -> list[Template]:
        found = [self.path, *self.query.values(), *self.headers.values()]
        if isinstance(self.body, Template):
            found.append(self.body)
        elif self.body is not None:
            found.extend(v for v in self.body.values() if isinstance(v, Template))
        for statement in self.statements.values():
            found.extend(param.value for param in statement.parameters.values())
        return found

    def templates(self) -> list[Template]:
        """Every template of the request: path, query, headers, body and statement
        parameter values (the guardrails check each)."""
        return self._templates()


class PointerMapping(PlanModel):
    kind: Literal["pointer"] = "pointer"
    pointer: JsonPointer


class ConstMapping(PlanModel):
    kind: Literal["const"] = "const"
    value: JsonValue


class FromMapping(PlanModel):
    """``{ from: "", drop: [/@knots.event] }``: a subtree without some members."""

    kind: Literal["from"] = "from"
    pointer: JsonPointer
    drop: tuple[JsonPointer, ...] = Field(default=(), max_length=20)


FieldMapping = Annotated[PointerMapping | ConstMapping | FromMapping, Field(discriminator="kind")]


class RecordTarget(StrEnum):
    """The SDK model a record is mapped to (validated as such, CG8)."""

    EVENT = "event"
    """``ConnectorEvent``."""
    INVENTORY_ITEM = "inventory_item"
    """``InventoryItem``."""


_RECORD_FIELDS: dict[RecordTarget, tuple[frozenset[str], frozenset[str]]] = {
    RecordTarget.EVENT: (
        frozenset({"id", "kind", "occurredAt"}),
        frozenset({"entityIds", "payload"}),
    ),
    RecordTarget.INVENTORY_ITEM: (
        frozenset({"entityId", "kind", "displayName"}),
        frozenset({"attributes"}),
    ),
}
"""Per target, the (required, optional) JSON names of the SDK model."""


class RecordMapping(PlanModel):
    """One product record to one SDK model, field by field. Nothing is evaluated."""

    target: RecordTarget
    fields: dict[str, FieldMapping] = Field(min_length=1, max_length=20)

    @model_validator(mode="after")
    def _fields(self) -> Self:
        required, optional = _RECORD_FIELDS[self.target]
        names = set(self.fields)
        if not required <= names or not names <= required | optional:
            msg = f"a {self.target.value} maps {sorted(required)} and may map {sorted(optional)}"
            raise ValueError(msg)
        return self


class EventsPlan(PlanModel):
    request: RequestName
    record: RecordMapping

    @model_validator(mode="after")
    def _target(self) -> Self:
        if self.record.target is not RecordTarget.EVENT:
            msg = "events map to events"
            raise ValueError(msg)
        return self


class InventoryPlan(PlanModel):
    request: RequestName
    record: RecordMapping

    @model_validator(mode="after")
    def _target(self) -> Self:
        if self.record.target is not RecordTarget.INVENTORY_ITEM:
            msg = "inventory maps to inventory items"
            raise ValueError(msg)
        return self


class SourcePlan(PlanModel):
    """What the signal intake reads (``vibesoar_worker.signals``)."""

    base_path: BasePath
    health: RequestName
    events: EventsPlan | None = None
    inventory: InventoryPlan | None = None

    @model_validator(mode="after")
    def _reads(self) -> Self:
        if self.events is None and self.inventory is None:
            msg = "a source reads events, inventory or both"
            raise ValueError(msg)
        return self

    def request_names(self) -> list[str]:
        names = [self.health]
        names += [self.events.request] if self.events else []
        names += [self.inventory.request] if self.inventory else []
        return names


class _Implementation(PlanModel):
    """What every action implementation carries: the effective values within its kind
    (``None``: the kind's floor or ceiling; checked against the kind by CN-011, CG10)."""

    dry_run_mode: DryRunMode = DryRunMode.PREVIEW
    risk_class: RiskClass | None = None
    blast_radius_limit: int | None = Field(default=None, ge=1)
    timeout_seconds: int | None = Field(default=None, ge=1, le=600)


class RequestImplementation(_Implementation):
    """One named request per run."""

    kind: Literal["request"] = "request"
    request: RequestName

    @property
    def implementation(self) -> ConnectorImplementation:
        return ConnectorImplementation.DECLARATIVE

    def request_names(self) -> list[str]:
        return [self.request]


class ForEachImplementation(_Implementation):
    """``forEach: params.<list>``: one request per item; each counts against the write
    budget (CG12)."""

    kind: Literal["for_each"] = "for_each"
    request: RequestName
    for_each: tuple[str, ...] = Field(min_length=2, max_length=4)
    """``("params", "deviceIds")``."""

    @model_validator(mode="after")
    def _params_list(self) -> Self:
        if self.for_each[0] != "params" or not all(_REF_SEGMENT.match(p) for p in self.for_each):
            msg = "forEach names a list in params"
            raise ValueError(msg)
        return self

    @property
    def implementation(self) -> ConnectorImplementation:
        return ConnectorImplementation.DECLARATIVE

    def request_names(self) -> list[str]:
        return [self.request]


class ScriptImplementation(_Implementation):
    """A sandboxed script (CG15) that may ask the broker for its ``uses`` only."""

    kind: Literal["script"] = "script"
    script: ConnectorContentPath
    script_sha256: Sha256Hex
    uses: tuple[RequestName, ...] = Field(min_length=1, max_length=20)

    @model_validator(mode="after")
    def _script(self) -> Self:
        if "/actions/" not in self.script or "/actions/test_" in self.script:
            msg = "a script is actions/<name>.py of its definition"
            raise ValueError(msg)
        if len(set(self.uses)) != len(self.uses):
            msg = "uses is unique"
            raise ValueError(msg)
        if self.dry_run_mode is DryRunMode.NATIVE:
            msg = "a script's dry run is a preview: the broker refuses its writes (CG7)"
            raise ValueError(msg)
        return self

    @property
    def implementation(self) -> ConnectorImplementation:
        return ConnectorImplementation.SCRIPT

    def request_names(self) -> list[str]:
        return list(self.uses)


ActionImplementation = Annotated[
    RequestImplementation | ForEachImplementation | ScriptImplementation,
    Field(discriminator="kind"),
]


class ConnectorPlan(PlanModel):
    """What the action engine, enrichment, the firewall and JIT call."""

    base_path: BasePath
    health: RequestName | None = None
    actions: dict[ActionId, ActionImplementation] = Field(default_factory=dict, max_length=100)
    queries: dict[QueryKindId, RequestName] = Field(default_factory=dict, max_length=100)
    events: EventsPlan | None = None
    """``fetch_events`` of an action product at the connector's own base path (VS-020
    detection reads it). A signal source's events are ``SourcePlan.events``."""
    inventory: InventoryPlan | None = None
    """``fetch_inventory`` of an action product (the inventory sync, UEBA, the firewall)."""

    @model_validator(mode="after")
    def _something(self) -> Self:
        if not self.actions and not self.queries and not (self.events or self.inventory):
            msg = "a connector block offers actions, queries, its own reads or several"
            raise ValueError(msg)
        return self

    def request_names(self) -> list[str]:
        names = [self.health] if self.health else []
        for implementation in self.actions.values():
            names += implementation.request_names()
        names += [self.events.request] if self.events else []
        names += [self.inventory.request] if self.inventory else []
        return names + list(self.queries.values())


class AuthScheme(StrEnum):
    """The closed set of authentication schemes (code, CG1). The broker attaches the
    value; content never sees it."""

    BEARER = "bearer"
    OAUTH2_CLIENT_CREDENTIALS = "oauth2_client_credentials"
    API_KEY_HEADER = "api_key_header"
    BASIC = "basic"
    """HTTP Basic (RFC 7617), TAXII 2.1's suggested scheme (section 1.6.9; ADR 0030 CT1):
    the slot's secret is ``<user-id>:<password>`` (a user-id holds no colon). OpenCTI's
    service accounts use ``bearer``."""


class AuthSpec(PlanModel):
    scheme: AuthScheme
    slot: Slug
    """A name only (``api-token``); the instance maps it to a secret reference."""
    header: HeaderName | None = None
    """``api_key_header``: the header the key goes into."""

    @model_validator(mode="after")
    def _header(self) -> Self:
        if (self.scheme is AuthScheme.API_KEY_HEADER) != (self.header is not None):
            msg = "exactly the api_key_header scheme names its header"
            raise ValueError(msg)
        return self


class Limits(PlanModel):
    """Content may only lower the ceilings in code (CG5)."""

    page_size: int = Field(default=MAX_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE)
    max_pages: int = Field(default=MAX_PAGES, ge=1, le=MAX_PAGES)


class CompiledDefinition(PlanModel):
    """A connector definition, compiled. Its canonical JSON and SHA-256 are made by the
    compiler (CN-011) and recorded on the version."""

    schema_version: Literal[1] = SCHEMA_VERSION
    id: ConnectorId
    product: str = Field(min_length=1, max_length=100)
    capabilities: tuple[Capability, ...] = Field(min_length=1, max_length=len(Capability))
    auth: AuthSpec
    headers: dict[HeaderName, Template] = Field(default_factory=dict, max_length=20)
    """Headers on every request; instance attributes and constants only (CG4)."""
    requests: dict[RequestName, RequestSpec] = Field(min_length=1, max_length=MAX_REQUESTS)
    source: SourcePlan | None = None
    connector: ConnectorPlan | None = None
    limits: Limits = Field(default_factory=Limits)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.source is None and self.connector is None:
            msg = "a definition has a source block, a connector block or both"
            raise ValueError(msg)
        if len(set(self.capabilities)) != len(self.capabilities):
            msg = "capabilities are unique"
            raise ValueError(msg)
        for name, request in self.requests.items():
            if request.name != name:
                msg = "a request is filed under its own name"
                raise ValueError(msg)
        for template in self.headers.values():
            if any(p.root not in {"instance"} for p in template.placeholders()):
                msg = "a definition header carries instance attributes and constants only"
                raise ValueError(msg)
        referenced = (self.source.request_names() if self.source else []) + (
            self.connector.request_names() if self.connector else []
        )
        if not set(referenced) <= set(self.requests):
            msg = "every request a block names is declared"
            raise ValueError(msg)
        for implementation in self.connector.actions.values() if self.connector else []:
            self._check_dry_run(implementation)
        return self

    def _check_dry_run(
        self, implementation: RequestImplementation | ForEachImplementation | ScriptImplementation
    ) -> None:
        if isinstance(implementation, ScriptImplementation):
            return
        request = self.requests[implementation.request]
        if implementation.dry_run_mode is DryRunMode.NATIVE and (
            request.native_dry_run_pointer is None
        ):
            msg = "a native dry run needs the request's dry-run field"
            raise ValueError(msg)

    @property
    def role(self) -> ConnectorRole:
        if self.source is not None and self.connector is not None:
            return ConnectorRole.BOTH
        return ConnectorRole.SOURCE if self.source is not None else ConnectorRole.CONNECTOR

    def requests_by_effect(self, effect: Effect) -> list[str]:
        return sorted(name for name, r in self.requests.items() if r.effect is effect)

    def non_get_reads(self) -> list[str]:
        """Reads that are not a ``GET``: each needs the purity proof (CG7)."""
        return sorted(
            name
            for name, r in self.requests.items()
            if r.effect is Effect.READ and r.method is not Method.GET
        )


class TaxiiPagingRefusal(StrEnum):
    """Why a TAXII page or the paging loop was refused. Codes only, never a value."""

    MEDIA_TYPE_REFUSED = "media_type_refused"
    """The answer is not ``application/taxii+json`` with ``version=2.1``."""
    ENVELOPE_INVALID = "envelope_invalid"
    PAGE_TOO_LARGE = "page_too_large"
    """More objects than ``limit`` or than ``MAX_PAGE_SIZE``."""
    DATE_ADDED_INVALID = "date_added_invalid"
    PAGING_STALLED = "paging_stalled"
    """``more`` without a ``next`` and without a ``X-TAXII-Date-Added-Last`` to continue
    after, or a next request equal to the last one: the loop would never end."""
    TOO_MANY_PAGES = "too_many_pages"


class TaxiiPagingError(ValueError):
    def __init__(self, code: TaxiiPagingRefusal) -> None:
        super().__init__(code.value)
        self.code = code


_AWARE: TypeAdapter[datetime] = TypeAdapter(AwareDatetime)


def taxii_time(value: datetime) -> str:
    """A TAXII timestamp: UTC, microseconds, ``Z`` (``2026-11-16T09:30:00.000000Z``)."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True, repr=False)
class TaxiiPage:
    """One TAXII answer, read: its objects, ``more``, the opaque ``next`` and the time the
    server added the page's newest object (``X-TAXII-Date-Added-Last``)."""

    objects: list[dict[str, JsonValue]]
    more: bool
    next: str | None
    date_added_last: datetime | None

    def __repr__(self) -> str:
        return f"TaxiiPage(objects={len(self.objects)}, more={self.more})"


def read_taxii_page(
    body: JsonValue,
    *,
    content_type: str | None,
    date_added_last: str | None,
    limit: int = MAX_PAGE_SIZE,
) -> TaxiiPage:
    """An answer of ``GET .../objects/`` as a page. The media type is compared by type and
    ``version`` only (``charset`` accepted). An empty body is an empty envelope (a server
    may answer an empty collection with no content); a page with more objects than
    ``limit`` (or 500) is refused."""
    if not taxii_media_type(content_type) and not (body is None and content_type is None):
        raise TaxiiPagingError(TaxiiPagingRefusal.MEDIA_TYPE_REFUSED)
    raw: JsonValue = {} if body is None else body
    if isinstance(raw, dict):
        objects = raw.get("objects")
        if isinstance(objects, list) and len(objects) > min(limit, MAX_PAGE_OBJECTS):
            raise TaxiiPagingError(TaxiiPagingRefusal.PAGE_TOO_LARGE)
    try:
        envelope = TaxiiEnvelope.model_validate(raw)
    except ValidationError:
        raise TaxiiPagingError(TaxiiPagingRefusal.ENVELOPE_INVALID) from None
    added: datetime | None = None
    if date_added_last is not None:
        try:
            added = _AWARE.validate_python(date_added_last.strip())
        except ValidationError:
            raise TaxiiPagingError(TaxiiPagingRefusal.DATE_ADDED_INVALID) from None
    return TaxiiPage(
        objects=envelope.objects, more=envelope.more, next=envelope.next, date_added_last=added
    )


class TaxiiRequest(PlanModel):
    """The paging part of one TAXII request: what the broker adds to the query."""

    added_after: AwareDatetime | None = None
    limit: int = Field(default=MAX_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE)
    next: str | None = Field(default=None, min_length=1, max_length=2048)

    def query(self) -> dict[str, str]:
        found = {"limit": str(self.limit)}
        if self.added_after is not None:
            found["added_after"] = taxii_time(self.added_after)
        if self.next is not None:
            found["next"] = self.next
        return found


class TaxiiPager:
    """The ``taxii`` loop (CT1), one page at a time:

    - the first request carries ``added_after`` from the cursor, and ``limit``;
    - while a page says ``more``, the next request sends its ``next`` back unchanged with
      the same ``added_after``; without a ``next`` it continues after the page's
      ``X-TAXII-Date-Added-Last``; with neither it is ``paging_stalled``;
    - ``more: false`` ends the loop, also on an empty page after a full one (OpenCTI). A
      short page with ``more: true`` does not;
    - :attr:`cursor` is the newest ``X-TAXII-Date-Added-Last`` seen, or the start;
    - more than ``max_pages`` pages is ``too_many_pages``.
    """

    def __init__(
        self,
        *,
        added_after: datetime | None,
        limit: int = MAX_PAGE_SIZE,
        max_pages: int = MAX_PAGES,
    ) -> None:
        if not 1 <= max_pages <= MAX_PAGES:
            msg = f"max_pages is 1 to {MAX_PAGES}"
            raise ValueError(msg)
        self._start = TaxiiRequest(added_after=added_after, limit=limit)
        self._last = self._start
        self._max_pages = max_pages
        self.pages = 0
        self.cursor: datetime | None = added_after

    def __repr__(self) -> str:
        return f"TaxiiPager(pages={self.pages})"

    def first(self) -> TaxiiRequest:
        return self._start

    def after(self, page: TaxiiPage) -> TaxiiRequest | None:
        """Record ``page``; the next request, or ``None`` when ``more`` is false."""
        self.pages += 1
        if page.date_added_last is not None and (
            self.cursor is None or page.date_added_last > self.cursor
        ):
            self.cursor = page.date_added_last
        if not page.more:
            return None
        if self.pages >= self._max_pages:
            raise TaxiiPagingError(TaxiiPagingRefusal.TOO_MANY_PAGES)
        if page.next is not None:
            following = self._last.model_copy(update={"next": page.next})
        elif page.date_added_last is not None:
            following = TaxiiRequest(added_after=page.date_added_last, limit=self._start.limit)
        else:
            raise TaxiiPagingError(TaxiiPagingRefusal.PAGING_STALLED)
        if following == self._last:
            raise TaxiiPagingError(TaxiiPagingRefusal.PAGING_STALLED)
        self._last = following
        return following
