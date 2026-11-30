"""The schema of ``connector.yaml``, schema version 1 (ADR 0018 section 4).

Pydantic, strict, camelCase, unknown keys refused. It describes the document as it is
written; the compiler (``compiler.py``) turns it into ``plan.CompiledDefinition``. Values
the guardrail suite judges (an auth scheme, a page size, a risk class, a path) are
accepted here in a wider form, so a refusal carries the guardrail's own reason
(``auth_scheme_not_allowed`` rather than "not an enum member"). The few fields that take
more than one shape (a body, a mapping, a request param, the idempotency carriage) are
``JsonValue`` here and parsed by the compiler, each with its own path.

```yaml
schemaVersion: 1
id: defender-xdr
product: Microsoft Defender XDR
capabilities: [detection]
auth: { scheme: bearer, slot: api-token }       # CG1
headers: { X-Mock-World-Tenant: "{{ instance.tenant }}" }
source:                                          # the signal intake
  basePath: /graph/defender-xdr/v1.0/security
  health: { request: health }
  events: { request: alerts, record: { id: /@knots.event/id, ... } }
  inventory: { request: ..., record: { entityId: ..., kind: ..., displayName: ... } }
connector:                                       # actions and queries
  basePath: /mde/api
  health: { request: health }
  actions:
    endpoint.isolate: { request: action }                      # one request
    endpoint.release_isolation: { request: action, forEach: params.deviceIds }
    endpoint.block_ioc: { script: actions/endpoint_block_ioc.py, uses: [lookup, block] }
  queries: { device: { request: query } }
requests:
  alerts:
    effect: read                                 # read | write (CG7)
    method: GET
    path: /alerts_v2                             # below the block's basePath (CG3)
    query: { since: "{{ cursor.since | iso8601 }}", top: "{{ page.size }}" }
    headers: { Accept: application/json }        # CG4
    body: "{{ params | json }}"                  # or { field: template }
    params: { name: hostname }                   # a script's request: type or { pattern }
    response: { envelope: { list: value, next: "@odata.nextLink" }, truncated: /x }
    paging: { strategy: next_link, keep: [since, top] }
    dryRun: { native: /dryRun }                  # a write's what-if flag (K6)
    idempotency: { header: Idempotency-Key }     # or { body: /key } or none (CG6)
limits: { pageSize: 500, maxPages: 200 }         # ceilings in code (CG5)
```
"""

from types import UnionType
from typing import Literal, Union, get_args, get_origin

from pydantic import BaseModel, ConfigDict, Field

from vibesoar_connector_sdk.content.refusals import schema_path
from vibesoar_connector_sdk.plan import MediaType, Method, PagingStrategy, ResponseModel
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import DryRunMode, RequestEffect
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.ids import ConnectorId

SCHEMA_VERSION: Literal[1] = 1
MAX_TEXT = 4000
"""One template or value as written; the compiled literal parts have their own limit."""
MAX_ENTRIES = 100
_WIDE_INT = 10**9
"""Numbers the guardrails judge are accepted up to here, so CG5 and CG10 name the reason."""


class DocumentModel(BaseModel):
    """camelCase keys only (each multi-word field names its alias), unknown keys refused,
    strict types, immutable."""

    model_config = ConfigDict(
        validate_by_alias=True,
        validate_by_name=False,
        serialize_by_alias=True,
        extra="forbid",
        strict=True,
        frozen=True,
    )


class AuthDocument(DocumentModel):
    scheme: str = Field(max_length=64)
    """Checked against the closed set in code (CG1)."""
    slot: str = Field(max_length=64)
    """A name only; the instance maps it to a secret reference (CG1)."""
    header: str | None = Field(default=None, max_length=64)
    """``api_key_header``: the header the key goes into."""


class EnvelopeDocument(DocumentModel):
    items: str = Field(alias="list", max_length=64)
    next: str | None = Field(default=None, max_length=64)


class ResponseDocument(DocumentModel):
    model: ResponseModel | None = None
    envelope: EnvelopeDocument | None = None
    truncated: str | None = Field(default=None, max_length=256)
    """A JSON pointer: the product says it cut the answer (a query's ``truncated``)."""


class PagingDocument(DocumentModel):
    strategy: PagingStrategy
    keep: list[str] = Field(default_factory=list, max_length=20)
    skip_param: str | None = Field(default=None, alias="skipParam", max_length=64)
    top_param: str | None = Field(default=None, alias="topParam", max_length=64)


class DryRunDocument(DocumentModel):
    native: str = Field(max_length=256)
    """The body field (a JSON pointer) the broker writes the run's dry-run flag to."""


class StatementParamDocument(DocumentModel):
    type: str = Field(max_length=32)
    """A SQL type of the closed set in code (``STRING``, ``TIMESTAMP``, ``DATE`` ...)."""
    value: str = Field(max_length=MAX_TEXT)
    """A template: the parameter's value from the inputs (``{{ params.entityId }}``)."""


class StatementDocument(DocumentModel):
    """A named statement (LY-032): fixed text, named parameters only, declared views."""

    text: str = Field(max_length=16 * 1024)
    views: list[str] = Field(max_length=20)
    entity_kind: str | None = Field(default=None, alias="entityKind", max_length=32)
    parameters: dict[str, StatementParamDocument] = Field(default_factory=dict, max_length=32)


class RequestDocument(DocumentModel):
    effect: RequestEffect
    method: Method
    path: str = Field(max_length=MAX_TEXT)
    query: dict[str, str] = Field(default_factory=dict, max_length=20)
    headers: dict[str, str] = Field(default_factory=dict, max_length=20)
    body: JsonValue = None
    """One template, or an object of field templates."""
    params: dict[str, JsonValue] = Field(default_factory=dict, max_length=20)
    """A script's request: param name to a type (``hostname``) or ``{ type, pattern,
    maxLength }``."""
    response: ResponseDocument | None = None
    paging: PagingDocument | None = None
    dry_run: DryRunDocument | None = Field(default=None, alias="dryRun")
    idempotency: JsonValue = None
    """``none``, ``{ header: <name> }`` or ``{ body: <pointer> }``; every write names one."""
    statements: dict[str, StatementDocument] = Field(default_factory=dict, max_length=50)
    """Named statements of a SQL statement API (LY-032); paged by ``statement_chunks``."""
    media_type: MediaType = Field(default=MediaType.JSON, alias="mediaType")
    """``taxii`` for a TAXII 2.1 server (AN-030); ``taxii`` paging needs it."""


class RequestRef(DocumentModel):
    request: str = Field(max_length=64)


class ReadDocument(DocumentModel):
    request: str = Field(max_length=64)
    record: dict[str, JsonValue] = Field(max_length=20)
    """SDK field to a JSON pointer, ``{ const: ... }`` or ``{ from, drop }``."""


class SourceDocument(DocumentModel):
    base_path: str = Field(alias="basePath", max_length=200)
    health: RequestRef
    events: ReadDocument | None = None
    inventory: ReadDocument | None = None


class ActionDocument(DocumentModel):
    request: str | None = Field(default=None, max_length=64)
    for_each: str | None = Field(default=None, alias="forEach", max_length=200)
    """``params.<list>``: one request per item."""
    script: str | None = Field(default=None, max_length=200)
    """``actions/<action id with _>.py`` of this definition."""
    uses: list[str] | None = Field(default=None, max_length=20)
    risk_class: RiskClass | None = Field(default=None, alias="riskClass")
    blast_radius_limit: int | None = Field(
        default=None, alias="blastRadiusLimit", ge=1, le=_WIDE_INT
    )
    timeout_seconds: int | None = Field(default=None, alias="timeoutSeconds", ge=1, le=_WIDE_INT)
    dry_run: DryRunMode | None = Field(default=None, alias="dryRun")
    """``native`` or ``preview``; absent: ``native`` when the request declares its
    dry-run field, otherwise ``preview``."""


class ConnectorDocument(DocumentModel):
    base_path: str = Field(alias="basePath", max_length=200)
    health: RequestRef | None = None
    actions: dict[str, ActionDocument] = Field(default_factory=dict, max_length=MAX_ENTRIES)
    queries: dict[str, RequestRef] = Field(default_factory=dict, max_length=MAX_ENTRIES)
    events: ReadDocument | None = None
    """An action product's own events, at this block's base path."""
    inventory: ReadDocument | None = None
    """An action product's own inventory, at this block's base path."""


class LimitsDocument(DocumentModel):
    page_size: int | None = Field(default=None, alias="pageSize", ge=1, le=_WIDE_INT)
    max_pages: int | None = Field(default=None, alias="maxPages", ge=1, le=_WIDE_INT)


class DefinitionDocument(DocumentModel):
    """``connectors/<id>/connector.yaml``."""

    schema_version: Literal[1] = Field(alias="schemaVersion")
    id: ConnectorId
    product: str = Field(min_length=1, max_length=100)
    capabilities: list[Capability] = Field(min_length=1, max_length=len(Capability))
    auth: AuthDocument
    headers: dict[str, str] = Field(default_factory=dict, max_length=20)
    source: SourceDocument | None = None
    connector: ConnectorDocument | None = None
    requests: dict[str, RequestDocument] = Field(min_length=1, max_length=MAX_ENTRIES)
    limits: LimitsDocument = Field(default_factory=LimitsDocument)


def _walk(annotation: object, value: JsonValue, path: tuple[str | int, ...]) -> list[str]:
    found: list[str] = []
    origin = get_origin(annotation)
    if origin is dict and isinstance(value, dict):
        item_type = get_args(annotation)[1]
        for key, item in value.items():
            found += _walk(item_type, item, (*path, key))
    elif origin is list and isinstance(value, list):
        item_type = get_args(annotation)[0]
        for index, item in enumerate(value):
            found += _walk(item_type, item, (*path, index))
    elif origin in {Union, UnionType}:
        for option in get_args(annotation):
            found += _walk(option, value, path)
    elif isinstance(annotation, type) and issubclass(annotation, DocumentModel):
        found += _hidden(annotation, value, path)
    return found


def _hidden(model: type[DocumentModel], value: JsonValue, path: tuple[str | int, ...]) -> list[str]:
    if not isinstance(value, dict):
        return []
    found: list[str] = []
    for name, info in model.model_fields.items():
        alias = info.alias or name
        if alias != name and name in value:
            found.append(schema_path(*path, name))
        if alias in value:
            found += _walk(info.annotation, value[alias], (*path, alias))
    return found


def hidden_keys(document: JsonValue) -> list[str]:
    """Paths of keys spelled as a field's Python name (``base_path``) instead of its
    camelCase key (``basePath``). Pydantic neither accepts nor reports them when it
    validates by alias only, so they are refused here as unknown keys (CN-T4: a second
    spelling next to the real key must not hide)."""
    return _hidden(DefinitionDocument, document, ())
