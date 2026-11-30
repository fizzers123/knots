"""The wire format of the mock world (LV-010, ADR 0014), shared by server and clients.

Every product is served under its own base path in its vendor's shape: Graph-style
``{"value": [...], "@odata.nextLink": ...}`` for the Microsoft products, FortiOS
``{"results": [...], "status": "success", ...}`` for Fortinet, ServiceNow
``{"result": [...]}``, CyberArk and ARM ``{"value": [...], "nextLink": ...}``, and the
product's own collection key elsewhere (``{"assets": [...]}``, ``{"incidents": [...]}``).

A record is the product's own JSON object. What KNOTS needs beyond it, and what a real
product carries in places the mocks do not model, travels in one instance annotation
per record: ``@knots.event`` (event id, kind, publication time, entity ids) or
``@knots.entity`` (entity id, kind, display name). Payloads may never use the reserved
``@knots.`` prefix, so the split is lossless: the client hands the connector exactly the
payload the in-process mock would.

Routes below a product's base path:

- ``GET  {base}/health``
- ``GET  {base}/{events}?since=&until=&skip=&top=`` (paged, oldest first)
- ``GET  {base}/{inventory}?skip=&top=`` (paged)
- ``POST {base}/query/{kind}`` with the query parameters as the JSON body
- ``POST {base}/actions/{actionId}`` with ``Idempotency-Key`` and an ``ActionRequest``

**The products' own shapes (CN-031)**, next to these, for the definitions that call a
product as a real one is called (ADR 0018 section 4, K16):

- ``GET /graph/defender-xdr/v1.0/security/alerts_v2?$filter=createdDateTime ge <time>
  &$orderby=createdDateTime asc&$top=<n>`` (next links with ``$skiptoken``): Graph's
  alerts, each the product's own record with its ``id`` and ``createdDateTime`` and
  without the annotation, each alert id once;
- ``GET /mde/api/machines?$filter=computerDnsName eq '<name>'&$top=<n>``: Defender for
  Endpoint's machines by name, without the annotation;
- ``POST /mde/api/machines/{id}/isolate`` with ``{"Comment", "IsolationType"}``
  (``MdeIsolateRequest``): one machine action on the same mock state.

A request carries one of the two query shapes: any ``$`` option (``GRAPH_OPTIONS``) picks
the product's own. **The native switch** (per tenant, ``TenantCreate.native``,
``POST /_world/{tenant}/native``, ``NativeSet``) makes a product's two shapes one product:
in a tenant where ``defender-xdr`` is native, the annotated shape of its alerts also
carries the Graph alert, so its annotation only repeats what the record says (the alert
id, ``alert``, ``createdDateTime``, no entity ids, which a real Defender XDR does not
name). A KNOTS version reading either shape then reads the same events (the read shadow
of K16). A tenant that is not native answers the annotated shape exactly as before.

The tenant travels in the ``X-Mock-World-Tenant`` header (``prod`` when absent). PROD
takes the connector tokens ``<connector id>/api-token``; a TEST tenant takes only its own
tokens, which the mock world creates with the tenant and returns once, to the client that
created it (``TenantCreated.tokens``). No token opens another tenant (LR-6).

The **lakehouse** (LY-030) is served beside the products under ``/databricks``: the Files
API, the SQL Statement Execution API and the OAuth M2M token route of a Databricks
workspace, in Databricks' own shapes (``LakehouseProfile``, ``StatementRequest``). Its two
service principals authenticate with a client secret kept like a product token
(``<credential>/api-token`` on PROD, the tenant's own on TEST) and call with the access
token the token route issued for that tenant.

Three kinds of credential, each its own secret reference:

- ``<connector id>/api-token``: one product of PROD (the connectors' dev secrets file);
- ``mock-world/scenario-token``: creates TEST tenants and injects into and deletes the
  tenants it created; never PROD, never a reset or a plant (the scenario runs);
- ``mock-world/admin-token``: the whole admin API, PROD included (canaries, the demo
  reset). Kept in a file of its own (``ADMIN_SECRETS_FILE``), never in the connectors'.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    TypeAdapter,
    ValidationError,
    field_validator,
)

from vibesoar_connector_sdk import (
    ConnectorEvent,
    InvalidConnectorResponseError,
    InventoryItem,
)
from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import EntityKind
from vibesoar_contracts.ids import EntityId

TENANT_HEADER: Final = "X-Mock-World-Tenant"
PROD_TENANT: Final = "prod"
TENANT_PATTERN: Final = r"^[a-z0-9][a-z0-9-]{0,62}$"
ADMIN_TOKEN_REF: Final = "mock-world/admin-token"  # noqa: S105 - a reference, not a value
"""The admin API's token: a reference of its own, never one of the connector tokens."""
SCENARIO_TOKEN_REF: Final = "mock-world/scenario-token"  # noqa: S105 - a reference
"""TEST tenants only: create, inject into and delete the tenants it created (LR-6)."""
ADMIN_SECRETS_FILE: Final = Path("secrets/mock-world-admin.json")
"""The admin token's own file (``VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE``), mounted only
for the mock world, the worker's canaries and the demo reset; never the connectors' file."""
TENANT_TOKEN_PATTERN: Final = r"^[A-Za-z0-9_-]{32,128}$"  # noqa: S105 - a shape
EVENT_ANNOTATION: Final = "@knots.event"
ENTITY_ANNOTATION: Final = "@knots.entity"
TRUNCATED_ANNOTATION: Final = "@knots.truncated"
RESERVED_PREFIX: Final = "@knots."
MAX_PAGE_SIZE: Final = 500
MAX_INJECT_EVENTS: Final = 500
QUERY_KIND_PATTERN: Final = r"^[a-z][a-z0-9_]{0,63}$"
ACTION_ID_PATTERN: Final = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$"
PAGE_PARAMS: Final = frozenset({"since", "until", "skip", "top"})
GRAPH_OPTIONS: Final = frozenset({"$filter", "$orderby", "$top", "$skiptoken"})
"""The OData query options of the products' own shapes (CN-031); any one of them picks
the product's shape over the annotated one."""
NATIVE_PRODUCTS: Final = ("defender-xdr",)
"""The products a tenant can switch to native (CN-031)."""
NativeProduct = Literal["defender-xdr"]
MDE_MACHINE_ID_PATTERN: Final = r"^[0-9a-f]{40}$"
"""Defender for Endpoint's machine id: 40 hexadecimal digits."""

Baseline = Literal["demo", "inventory"]
"""``demo``: the demo seed's world (``build_demo_suite``, SEC-INC-48213 replayed at its
seeded time). ``inventory``: the baseline only (inventory, no incident)."""
Signals = Literal["live", "off"]
"""``live``: the signal sources generate a bank's rhythm. ``off``: only injected items."""

_RECORDS: TypeAdapter[list[dict[str, JsonValue]]] = TypeAdapter(list[dict[str, JsonValue]])
_TENANT = re.compile(TENANT_PATTERN)


def token_ref(connector_id: str) -> str:
    """The secret reference of a connector's bearer token, as the in-process mocks use it."""
    return f"{connector_id}/api-token"


def valid_tenant(tenant_id: str) -> bool:
    return _TENANT.fullmatch(tenant_id) is not None


@dataclass(frozen=True)
class Envelope:
    """How a product wraps a list: the collection key, the next-page key, fixed fields."""

    name: str
    list_key: str
    next_key: str
    meta: tuple[tuple[str, JsonValue], ...] = ()

    def wrap(
        self,
        records: list[dict[str, JsonValue]],
        next_link: str | None = None,
        extra: Mapping[str, JsonValue] | None = None,
    ) -> dict[str, JsonValue]:
        body: dict[str, JsonValue] = dict(self.meta)
        body[self.list_key] = list(records)
        if next_link is not None:
            body[self.next_key] = next_link
        body.update(extra or {})
        return body

    def unwrap(
        self, body: JsonValue, *, service: str
    ) -> tuple[list[dict[str, JsonValue]], str | None, dict[str, JsonValue]]:
        """Records, the next link and the remaining fields. Raises
        ``InvalidConnectorResponseError`` when the body is not this envelope."""
        if not isinstance(body, dict) or self.list_key not in body:
            msg = f"{service}: invalid response: expected a {self.name} list"
            raise InvalidConnectorResponseError(msg)
        rest = dict(body)
        try:
            records = _RECORDS.validate_python(rest.pop(self.list_key))
        except ValidationError:
            msg = f"{service}: invalid response: {self.list_key} must be a list of objects"
            raise InvalidConnectorResponseError(msg) from None
        next_link = rest.pop(self.next_key, None)
        if next_link is not None and not isinstance(next_link, str):
            msg = f"{service}: invalid response: {self.next_key} must be a string"
            raise InvalidConnectorResponseError(msg)
        return records, next_link, rest


ODATA = Envelope("odata", "value", "@odata.nextLink")
ARM = Envelope("arm", "value", "nextLink")
CYBERARK = Envelope("cyberark", "value", "nextLink")
FORTIOS = Envelope(
    "fortios",
    "results",
    "next",
    (("http_method", "GET"), ("status", "success"), ("http_status", 200), ("vdom", "root")),
)
SERVICENOW = Envelope("servicenow", "result", "next")
LDAP = Envelope("ldap", "entries", "next")
ANYRUN = Envelope("anyrun", "data", "next", (("error", False),))


def keyed(key: str) -> Envelope:
    """A product that names its collection (``{"assets": [...], "next": ...}``)."""
    return Envelope(key, key, "next")


@dataclass(frozen=True)
class Resource:
    path: str
    """Relative to the product's base path, without a leading slash."""
    envelope: Envelope


@dataclass(frozen=True)
class ProductProfile:
    """Where and how one product is served."""

    connector_id: str
    role: Literal["connector", "source"]
    """``connector``: an action and context mock of ``MockSuite``; ``source``: a signal
    source of ``SourceSuite``. ``defender-office`` is both, at two base paths."""
    base: str
    events: Resource
    inventory: Resource
    query: Envelope

    @property
    def health_path(self) -> str:
        return f"{self.base}/health"

    @property
    def events_path(self) -> str:
        return f"{self.base}/{self.events.path}"

    @property
    def inventory_path(self) -> str:
        return f"{self.base}/{self.inventory.path}"

    def query_path(self, kind: str) -> str:
        return f"{self.base}/query/{kind}"

    def action_path(self, action_id: str) -> str:
        return f"{self.base}/actions/{action_id}"


def _connector(
    connector_id: str, base: str, events: Resource, inventory: Resource, query: Envelope
) -> ProductProfile:
    return ProductProfile(connector_id, "connector", base, events, inventory, query)


def _source(connector_id: str, base: str, events: Resource) -> ProductProfile:
    inventory = Resource("inventory", events.envelope)
    return ProductProfile(connector_id, "source", base, events, inventory, events.envelope)


CONNECTOR_PROFILES: tuple[ProductProfile, ...] = (
    _connector(
        "defender-endpoint",
        "/mde/api",
        Resource("alerts", ODATA),
        Resource("machines", ODATA),
        ODATA,
    ),
    _connector(
        "defender-office",
        "/mdo/api",
        Resource("messageTrace", ODATA),
        Resource("mailboxes", ODATA),
        ODATA,
    ),
    _connector(
        "fortigate",
        "/fortigate/api/v2",
        Resource("log/traffic", FORTIOS),
        Resource("cmdb/firewall/policy", FORTIOS),
        FORTIOS,
    ),
    _connector(
        "fortinac",
        "/fortinac/api/v2",
        Resource("event", FORTIOS),
        Resource("host", FORTIOS),
        FORTIOS,
    ),
    _connector(
        "active-directory",
        "/ldap/v1",
        Resource("changes", LDAP),
        Resource("entries", LDAP),
        LDAP,
    ),
    _connector(
        "entra-id",
        "/graph/entra-id/v1.0",
        Resource("auditLogs/signIns", ODATA),
        Resource("users", ODATA),
        ODATA,
    ),
    _connector(
        "entra-pim",
        "/graph/entra-pim/v1.0",
        Resource("roleManagement/directory/roleAssignmentScheduleRequests", ODATA),
        Resource("roleManagement/directory/roleEligibilitySchedules", ODATA),
        ODATA,
    ),
    _connector(
        "cyberark",
        "/PasswordVault/API",
        Resource("Activities", CYBERARK),
        Resource("Accounts", CYBERARK),
        CYBERARK,
    ),
    _connector(
        "tenable",
        "/tenable",
        Resource("audit-log/v1/events", keyed("events")),
        Resource("assets", keyed("assets")),
        keyed("vulnerabilities"),
    ),
    _connector(
        "anyrun",
        "/anyrun/v1",
        Resource("history", ANYRUN),
        Resource("environment", ANYRUN),
        ANYRUN,
    ),
    _connector(
        "threat-intel",
        "/ti/api/v1",
        Resource("feeds", keyed("data")),
        Resource("indicators", keyed("data")),
        keyed("data"),
    ),
    _connector(
        "citrix",
        "/cvad/manage",
        Resource("Sessions/events", keyed("Items")),
        Resource("Machines", keyed("Items")),
        keyed("Items"),
    ),
    _connector(
        "servicenow-cmdb",
        "/servicenow/api/now",
        Resource("table/sys_audit", SERVICENOW),
        Resource("table/cmdb_ci", SERVICENOW),
        SERVICENOW,
    ),
)
SOURCE_PROFILES: tuple[ProductProfile, ...] = (
    _source("sentinel", "/sentinel/v1", Resource("SecurityAlert", ARM)),
    _source("defender-xdr", "/graph/defender-xdr/v1.0/security", Resource("alerts_v2", ODATA)),
    _source(
        "defender-office",
        "/o365/api/v1.0/activity/feed",
        Resource("subscriptions/content", keyed("content")),
    ),
    _source(
        "entra-id-protection",
        "/graph/entra-id-protection/v1.0/identityProtection",
        Resource("riskDetections", ODATA),
    ),
    _source("fortianalyzer", "/fortianalyzer/api/v2", Resource("logview/alerts", FORTIOS)),
    _source("dlp-gateway", "/dlp/api/v1", Resource("incidents", keyed("incidents"))),
    _source("report-phishing", "/report-phishing/api/v1", Resource("messages", keyed("messages"))),
    _source("portal", "/portal/api/v1", Resource("reports", keyed("reports"))),
)
PROFILES: tuple[ProductProfile, ...] = (*CONNECTOR_PROFILES, *SOURCE_PROFILES)


def connector_profile(connector_id: str) -> ProductProfile:
    for profile in CONNECTOR_PROFILES:
        if profile.connector_id == connector_id:
            return profile
    msg = f"no mock world product {connector_id!r}"
    raise KeyError(msg)


def source_profile(source_id: str) -> ProductProfile:
    for profile in SOURCE_PROFILES:
        if profile.connector_id == source_id:
            return profile
    msg = f"no mock world source {source_id!r}"
    raise KeyError(msg)


class EventMeta(ContractModel):
    id: str = Field(min_length=1, max_length=256)
    kind: str = Field(min_length=1, max_length=100)
    occurred_at: AwareDatetime
    entity_ids: list[EntityId] = Field(default_factory=list)


class EntityMeta(ContractModel):
    entity_id: EntityId
    kind: EntityKind
    display_name: str = Field(min_length=1, max_length=300)


def event_record(event: ConnectorEvent) -> dict[str, JsonValue]:
    record: dict[str, JsonValue] = dict(event.payload)
    meta = EventMeta(
        id=event.id, kind=event.kind, occurred_at=event.occurred_at, entity_ids=event.entity_ids
    )
    record[EVENT_ANNOTATION] = meta.model_dump(mode="json")
    return record


def entity_record(item: InventoryItem) -> dict[str, JsonValue]:
    record: dict[str, JsonValue] = dict(item.attributes)
    meta = EntityMeta(entity_id=item.entity_id, kind=item.kind, display_name=item.display_name)
    record[ENTITY_ANNOTATION] = meta.model_dump(mode="json")
    return record


def _split(
    record: dict[str, JsonValue], key: str, service: str
) -> tuple[JsonValue, dict[str, JsonValue]]:
    rest = dict(record)
    if key not in rest:
        msg = f"{service}: invalid response: a record has no {key}"
        raise InvalidConnectorResponseError(msg)
    return rest.pop(key), rest


def decode_event(record: dict[str, JsonValue], *, service: str) -> ConnectorEvent:
    raw, payload = _split(record, EVENT_ANNOTATION, service)
    try:
        meta = EventMeta.model_validate(raw)
        return ConnectorEvent(
            id=meta.id,
            kind=meta.kind,
            occurred_at=meta.occurred_at,
            entity_ids=meta.entity_ids,
            payload=payload,
        )
    except ValidationError:
        msg = f"{service}: invalid response: an event record has an invalid {EVENT_ANNOTATION}"
        raise InvalidConnectorResponseError(msg) from None


def decode_entity(record: dict[str, JsonValue], *, service: str) -> InventoryItem:
    raw, attributes = _split(record, ENTITY_ANNOTATION, service)
    try:
        meta = EntityMeta.model_validate(raw)
        return InventoryItem(
            entity_id=meta.entity_id,
            kind=meta.kind,
            display_name=meta.display_name,
            attributes=attributes,
        )
    except ValidationError:
        msg = f"{service}: invalid response: an inventory record has an invalid {ENTITY_ANNOTATION}"
        raise InvalidConnectorResponseError(msg) from None


class ActionRequest(ContractModel):
    """``POST {base}/actions/{actionId}``. ``parametersType`` names the params model, so a
    request with the wrong model is refused as the in-process mock refuses it."""

    parameters: dict[str, JsonValue] = Field(default_factory=dict)
    parameters_type: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    dry_run: bool


class TenantCreate(ContractModel):
    """``POST /_world/tenants``: a fresh, isolated copy of the world (TEST scenario runs)."""

    baseline: Baseline = "inventory"
    signals: Signals = "off"
    label: str | None = Field(default=None, max_length=60, pattern=r"^[a-z0-9][a-z0-9-]*$")
    native: list[NativeProduct] = Field(
        default_factory=list,
        max_length=len(NATIVE_PRODUCTS),
        description="The products whose annotated shape also carries the product's own "
        "record (CN-031); none by default.",
    )

    @field_validator("native")
    @classmethod
    def _unique_native(cls, value: list[NativeProduct]) -> list[NativeProduct]:
        return _unique_products(value)


def _unique_products(value: list[NativeProduct]) -> list[NativeProduct]:
    if len(set(value)) != len(value):
        msg = "native names a product twice"
        raise ValueError(msg)
    return sorted(value)


class TenantInfo(ContractModel):
    tenant_id: str = Field(pattern=TENANT_PATTERN)
    kind: Literal["prod", "test"]
    baseline: Baseline
    signals: Signals
    label: str | None = None
    created_at: AwareDatetime
    native: list[NativeProduct] = Field(default_factory=list)


class TenantCreated(TenantInfo):
    """The answer to ``POST /_world/tenants``: the tenant and its own bearer token per
    product (connector id), returned only here and only to the creating client. They open
    this tenant only; PROD keeps the connector tokens of the secrets provider."""

    tokens: dict[str, SecretStr] = Field(min_length=1, max_length=64)

    @field_validator("tokens")
    @classmethod
    def _known_products(cls, value: dict[str, SecretStr]) -> dict[str, SecretStr]:
        """Every token names a known product and has the tenant token's shape; a refusal
        never quotes the value."""
        products = (
            {profile.connector_id for profile in PROFILES}
            | LAKEHOUSE_CREDENTIALS
            | OAUTH_PRODUCTS
            | TAXII_CREDENTIALS
        )
        for connector_id, token in value.items():
            if connector_id not in products:
                msg = "tokens name an unknown product"
                raise ValueError(msg)
            if not re.fullmatch(TENANT_TOKEN_PATTERN, token.get_secret_value()):
                msg = "a tenant token has the wrong shape"
                raise ValueError(msg)
        return value


class TenantList(ContractModel):
    tenants: list[TenantInfo]


class InjectEvent(ContractModel):
    """One raw product event. ``product`` is a source id (``defender-xdr``, ...) or a mock
    connector id (``defender-endpoint``, ...). ``defender-office`` is both: ``target``
    picks the connector; by default an id that names a source goes to the source."""

    product: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")
    kind: str = Field(min_length=1, max_length=100)
    payload: dict[str, JsonValue] = Field(default_factory=dict)
    at: AwareDatetime | None = None
    event_id: str | None = Field(default=None, min_length=1, max_length=256)
    entity_ids: list[EntityId] = Field(default_factory=list, max_length=50)
    target: Literal["source", "connector"] | None = None

    @field_validator("payload")
    @classmethod
    def _no_reserved_keys(cls, value: dict[str, JsonValue]) -> dict[str, JsonValue]:
        if any(key.startswith(RESERVED_PREFIX) for key in value):
            msg = f"payload keys must not start with {RESERVED_PREFIX!r}"
            raise ValueError(msg)
        return value


class InjectRequest(ContractModel):
    events: list[InjectEvent] = Field(min_length=1, max_length=MAX_INJECT_EVENTS)


class InjectResult(ContractModel):
    tenant_id: str
    event_ids: list[str]


class PlantRequest(ContractModel):
    story_id: str = Field(min_length=1, max_length=100, pattern=r"^[a-z0-9][a-z0-9_.-]*$")
    start: AwareDatetime
    tenant_id: str = Field(default=PROD_TENANT, pattern=TENANT_PATTERN)


class PlantResult(ContractModel):
    story_id: str
    tenant_id: str
    start: datetime


class PlanterList(ContractModel):
    planters: list[str]


class ResetRequest(ContractModel):
    """``POST /_world/reset``: PROD gets a fresh world. Omitted fields keep the
    configured defaults. Test tenants are left alone."""

    baseline: Baseline | None = None
    signals: Signals | None = None
    native: list[NativeProduct] | None = Field(default=None, max_length=len(NATIVE_PRODUCTS))
    """PROD's native products after the reset; omitted: the configured default."""

    @field_validator("native")
    @classmethod
    def _unique_native(cls, value: list[NativeProduct] | None) -> list[NativeProduct] | None:
        return None if value is None else _unique_products(value)


class NativeSet(ContractModel):
    """``POST /_world/{tenant}/native``: the tenant's native products from now on (an
    empty list switches every product back). Answer: the tenant's ``TenantInfo``."""

    products: list[NativeProduct] = Field(max_length=len(NATIVE_PRODUCTS))

    @field_validator("products")
    @classmethod
    def _unique(cls, value: list[NativeProduct]) -> list[NativeProduct]:
        return _unique_products(value)


class MdeIsolateRequest(BaseModel):
    """``POST /mde/api/machines/{id}/isolate``: Defender for Endpoint's own body, in its
    own field names. Unknown fields are refused."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    comment: str = Field(alias="Comment", min_length=1, max_length=1000)
    isolation_type: Literal["Full", "Selective"] = Field(alias="IsolationType")


LAKEHOUSE_PRODUCT: Final = "databricks-lakehouse"
"""The lakehouse: a Databricks workspace (LY-030, ADR 0019 sections 6 and 8).

Not a product of ``PROFILES``: it has no events, inventory, queries or actions. Under its
base path it answers the two REST APIs KNOTS uses (the Files API and the SQL Statement
Execution API) and the workspace's OAuth token route, in Databricks' own shapes
(snake_case bodies, ``{"error_code", "message"}`` errors). The model behind it is
``vibesoar_connectors_mock.databricks``; the routes are ``vibesoar_mockworld.lakehouse``."""
LAKEHOUSE_BASE: Final = "/databricks"
LAKEHOUSE_WAREHOUSE_ID: Final = "5f3a9c1e7b2d4a60"
"""The one SQL warehouse of the model (ADR 0019 section 6.1: one small warehouse)."""
LAKEHOUSE_SCOPE: Final = "all-apis"
LAKEHOUSE_TOKEN_LIFETIME_SECONDS: Final = 3600
LAKEHOUSE_CATALOGS: Final = ("knots_prod", "knots_test")
LAKEHOUSE_HUNT_CATALOG: Final = "sec_lake"
"""The bank's own hunting data (views only), read by the product connector (LY-032)."""
MAX_STATEMENT_CHARS: Final = 16 * 1024
MAX_STATEMENT_PARAMETERS: Final = 32
MAX_INLINE_BYTES: Final = 25 * 1024 * 1024
"""Databricks' limit for ``INLINE`` results, per statement."""

LakehouseCatalog = Literal["knots_prod", "knots_test"]
LakehouseJob = Literal["knots-bronze-ingest", "knots-retention"]
LakehouseFaultMode = Literal["delay", "drop_file", "alter_row", "unavailable", "none"]
"""The lakehouse's own faults (the model's side, not a product answer):

- ``delay``: the ingest job loads a file only ``seconds`` after it landed;
- ``drop_file``: the next ``times`` files the job would load are lost, silently;
- ``alter_row``: exactly one row of ``bronze.events`` is altered, payload and hash
  together (what only a reconciliation against the seal can catch);
- ``unavailable``: every lakehouse route answers 503 until cleared;
- ``none``: clears them all.
"""
ParameterType = Literal["STRING", "BIGINT", "INT", "BOOLEAN", "DATE", "TIMESTAMP"]
UUID_PATTERN: Final = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


@dataclass(frozen=True)
class LakehousePrincipal:
    """A service principal of the workspace, authenticated by OAuth M2M."""

    client_id: str
    credential: str
    """Where its client secret is: ``<credential>/api-token`` in the connectors' dev
    secrets on PROD, ``TenantCreated.tokens[<credential>]`` on a TEST tenant."""


SHIPPER: Final = LakehousePrincipal("sp-knots-shipper", "layers-databricks")
"""KNOTS' backend identity (LY-031): write the landing volumes, read Bronze and Silver."""
SHIPPER_PROD: Final = LakehousePrincipal("sp-knots-shipper-prod", "layers-databricks")
SHIPPER_TEST: Final = LakehousePrincipal("sp-knots-shipper-test", "layers-databricks")
"""LY-033's per-environment shippers (``sp-knots-shipper-<env>``), each with the grants of
its own catalog only; the adapter's default client id (LY-031)."""
HUNTER: Final = LakehousePrincipal("sp-knots-hunter", "databricks-lakehouse")
"""The product connector's identity (LY-032): read the hunting views only."""


@dataclass(frozen=True)
class LakehouseProfile:
    """Where the Databricks workspace is served, and its principals."""

    connector_id: str
    base: str
    principals: tuple[LakehousePrincipal, ...]

    @property
    def token_path(self) -> str:
        """The workspace's token route; the tenant comes from ``X-Mock-World-Tenant``."""
        return f"{self.base}/oidc/v1/token"

    def tenant_token_path(self, tenant_id: str) -> str:
        """The token route of one tenant, by path: KNOTS' broker sends no custom header
        on a token request, and a token URL may carry no query (like Databricks' account
        level ``/oidc/accounts/{id}/v1/token``)."""
        if not valid_tenant(tenant_id):
            msg = "invalid tenant id"
            raise ValueError(msg)
        return f"{self.base}/oidc/tenants/{tenant_id}/v1/token"

    def token_tenant(self, path: str) -> str | None:
        """The tenant of a tenant-scoped token path, or ``None`` for any other path."""
        prefix, suffix = f"{self.base}/oidc/tenants/", "/v1/token"
        if not (path.startswith(prefix) and path.endswith(suffix)):
            return None
        tenant = path[len(prefix) : -len(suffix)]
        return tenant if valid_tenant(tenant) else None

    @property
    def files_prefix(self) -> str:
        return f"{self.base}/api/2.0/fs/files"

    @property
    def directories_prefix(self) -> str:
        return f"{self.base}/api/2.0/fs/directories"

    @property
    def statements_path(self) -> str:
        return f"{self.base}/api/2.0/sql/statements"

    def file_path(self, volume_path: str) -> str:
        """``volume_path`` is ``/Volumes/<catalog>/<schema>/<volume>/<path>``."""
        return f"{self.files_prefix}{volume_path}"

    def statement_path(self, statement_id: str) -> str:
        return f"{self.statements_path}/{statement_id}"

    def chunk_path(self, statement_id: str, chunk_index: int) -> str:
        return f"{self.statements_path}/{statement_id}/result/chunks/{chunk_index}"

    def principal(self, client_id: str) -> LakehousePrincipal | None:
        for principal in self.principals:
            if principal.client_id == client_id:
                return principal
        return None


DATABRICKS: Final = LakehouseProfile(
    LAKEHOUSE_PRODUCT, LAKEHOUSE_BASE, (SHIPPER, HUNTER, SHIPPER_PROD, SHIPPER_TEST)
)
LAKEHOUSE_PROFILES: tuple[LakehouseProfile, ...] = (DATABRICKS,)
LAKEHOUSE_CREDENTIALS: Final = frozenset(
    principal.credential for profile in LAKEHOUSE_PROFILES for principal in profile.principals
)
"""The keys of the lakehouse principals' client secrets among a tenant's tokens."""
OAUTH_PRODUCTS: Final = frozenset({"exabeam"})
"""Products the mock world serves with an OAuth token route of their own, outside the
lakehouse (FT-021: Exabeam, ``vibesoar_connectors_mock.exabeam``). Their client secrets are
among a TEST tenant's tokens (``<id>``) and in the dev secrets on PROD (``<id>/api-token``)."""
TAXII_CREDENTIALS: Final = frozenset({"taxii-cti", "taxii-cti-publish"})
"""The TAXII 2.1 servers' reader and writer (AN-031; the writer is the definition
``taxii-cti-publish``'s, AN-034; ``vibesoar_connectors_mock.taxii``
``CREDENTIALS``): among a TEST tenant's tokens (``<key>``) and in the dev secrets on PROD
(``<key>/api-token``)."""


class _Databricks(BaseModel):
    """Databricks' own bodies: snake_case, unknown fields refused, inputs never echoed."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class StatementParameter(_Databricks):
    """One named parameter: ``{"name", "value", "type"}``; ``type`` defaults to STRING."""

    name: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    value: str | None = Field(default=None, max_length=64 * 1024)
    type: str = Field(default="STRING", min_length=1, max_length=32)


class StatementRequest(_Databricks):
    """``POST /api/2.0/sql/statements``. ``disposition`` and ``format`` are checked by the
    model (``INLINE`` and ``JSON_ARRAY`` only), so the refusal can say which."""

    warehouse_id: str = Field(min_length=1, max_length=64)
    statement: str = Field(min_length=1, max_length=MAX_STATEMENT_CHARS)
    parameters: list[StatementParameter] = Field(
        default_factory=list, max_length=MAX_STATEMENT_PARAMETERS
    )
    wait_timeout: str = Field(default="10s", pattern=r"^(0|[5-9]|[1-4][0-9]|50)s$")
    on_wait_timeout: Literal["CONTINUE", "CANCEL"] = "CONTINUE"
    disposition: str = Field(default="INLINE", max_length=32)
    format: str = Field(default="JSON_ARRAY", max_length=32)
    row_limit: int | None = Field(default=None, ge=1, le=1_000_000)
    byte_limit: int | None = Field(default=None, ge=1, le=MAX_INLINE_BYTES)


class LakehouseFaultRequest(ContractModel):
    """``POST /_world/{tenant}/lakehouse/faults``: one fault of the lakehouse model."""

    mode: LakehouseFaultMode
    catalog: LakehouseCatalog = "knots_prod"
    seconds: float = Field(default=600.0, ge=0, le=86400)
    """``delay``: how long after landing a file becomes loadable."""
    times: int = Field(default=1, ge=1, le=20)
    """``drop_file``: how many of the next files are lost."""
    row_id: str | None = Field(default=None, pattern=UUID_PATTERN)
    """``alter_row``: the row to alter; by default the first sealed one (by seal hour,
    source and id), or the first one the next ingest loads when the table has none."""
    source_id: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")


class LakehouseFaultSet(ContractModel):
    """What the fault did: ids, hours and hashes only, never a value."""

    tenant_id: str = Field(pattern=TENANT_PATTERN)
    mode: LakehouseFaultMode
    catalog: LakehouseCatalog
    pending: bool = False
    """``alter_row`` with no row to alter yet: the next ingest alters the first it loads."""
    altered_row_id: str | None = None
    source_id: str | None = None
    seal_hour: AwareDatetime | None = None
    sha256_before: str | None = None
    sha256_after: str | None = None


class LakehouseJobRunRequest(ContractModel):
    """``POST /_world/{tenant}/lakehouse/jobs/{job}/run``: run a job now ("Run now")."""

    before: AwareDatetime | None = None
    """``knots-retention`` only: delete rows received before this (default: the
    retention horizon of the model)."""


class LakehouseJobRun(ContractModel):
    """One run of a modelled job: counts only."""

    tenant_id: str = Field(pattern=TENANT_PATTERN)
    job: LakehouseJob
    run_id: int = Field(ge=1)
    ran_at: AwareDatetime
    files_loaded: int = 0
    files_failed: int = 0
    files_skipped: int = 0
    files_dropped: int = 0
    files_waiting: int = 0
    rows_loaded: int = 0
    rows_deleted: int = 0
    rows_altered: int = 0


class LakehouseCatalogStatus(ContractModel):
    catalog: LakehouseCatalog
    files: dict[str, int]
    """Files of the landing volume per state (``waiting``, ``loaded``, ``failed``, ...)."""
    volume_bytes: int
    bronze_events: int
    silver_signals: int
    silver_entities_daily: int
    shipments: int


class LakehouseStatus(ContractModel):
    """``GET /_world/{tenant}/lakehouse``: counts and the faults, never a value."""

    tenant_id: str = Field(pattern=TENANT_PATTERN)
    catalogs: list[LakehouseCatalogStatus]
    next_ingest_at: AwareDatetime
    delay_seconds: float
    drop_files: int
    alter_pending: bool
    unavailable: bool


__all__ = [
    "ACTION_ID_PATTERN",
    "ADMIN_SECRETS_FILE",
    "ADMIN_TOKEN_REF",
    "CONNECTOR_PROFILES",
    "DATABRICKS",
    "ENTITY_ANNOTATION",
    "EVENT_ANNOTATION",
    "GRAPH_OPTIONS",
    "HUNTER",
    "LAKEHOUSE_BASE",
    "LAKEHOUSE_CATALOGS",
    "LAKEHOUSE_CREDENTIALS",
    "LAKEHOUSE_HUNT_CATALOG",
    "LAKEHOUSE_PRODUCT",
    "LAKEHOUSE_PROFILES",
    "LAKEHOUSE_SCOPE",
    "LAKEHOUSE_TOKEN_LIFETIME_SECONDS",
    "LAKEHOUSE_WAREHOUSE_ID",
    "MAX_INJECT_EVENTS",
    "MAX_INLINE_BYTES",
    "MAX_PAGE_SIZE",
    "MAX_STATEMENT_CHARS",
    "MAX_STATEMENT_PARAMETERS",
    "MDE_MACHINE_ID_PATTERN",
    "NATIVE_PRODUCTS",
    "OAUTH_PRODUCTS",
    "PAGE_PARAMS",
    "PROD_TENANT",
    "PROFILES",
    "QUERY_KIND_PATTERN",
    "RESERVED_PREFIX",
    "SCENARIO_TOKEN_REF",
    "SHIPPER",
    "SHIPPER_PROD",
    "SHIPPER_TEST",
    "SOURCE_PROFILES",
    "TAXII_CREDENTIALS",
    "TENANT_HEADER",
    "TENANT_PATTERN",
    "TENANT_TOKEN_PATTERN",
    "TRUNCATED_ANNOTATION",
    "UUID_PATTERN",
    "ActionRequest",
    "Baseline",
    "EntityMeta",
    "Envelope",
    "EventMeta",
    "InjectEvent",
    "InjectRequest",
    "InjectResult",
    "LakehouseCatalog",
    "LakehouseCatalogStatus",
    "LakehouseFaultMode",
    "LakehouseFaultRequest",
    "LakehouseFaultSet",
    "LakehouseJob",
    "LakehouseJobRun",
    "LakehouseJobRunRequest",
    "LakehousePrincipal",
    "LakehouseProfile",
    "LakehouseStatus",
    "MdeIsolateRequest",
    "NativeProduct",
    "NativeSet",
    "ParameterType",
    "PlantRequest",
    "PlantResult",
    "PlanterList",
    "ProductProfile",
    "ResetRequest",
    "Resource",
    "Signals",
    "StatementParameter",
    "StatementRequest",
    "TenantCreate",
    "TenantCreated",
    "TenantInfo",
    "TenantList",
    "connector_profile",
    "decode_entity",
    "decode_event",
    "entity_record",
    "event_record",
    "keyed",
    "source_profile",
    "token_ref",
    "valid_tenant",
]
