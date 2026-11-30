"""Typed client of the mock world's admin API ``/_world/*`` (LV-010, LR-6).

For the scenario runner (LV-012), the canaries (LV-013) and the demo reset (LV-020)::

    admin = WorldAdmin(url, admin_secrets)    # token: mock-world/admin-token
    tenant = await admin.create_tenant()      # an isolated copy for a TEST run
    await admin.inject(tenant.tenant_id, [InjectEvent(product="defender-xdr", ...)])
    sources = admin.sources(tenant.tenant_id) # read it back with the tenant's own tokens
    await admin.delete_tenant(tenant.tenant_id)

Two credentials, each a secret reference of its own:

- ``mock-world/admin-token`` (the default): the whole admin API, PROD included. It lives in
  a file of its own (``ADMIN_SECRETS_FILE``), never in the connectors' file;
- ``mock-world/scenario-token`` (:meth:`WorldAdmin.for_scenarios`): creates TEST tenants and
  injects into and deletes the tenants it created; the mock world refuses it on PROD.

A TEST tenant's product tokens come back once, in the answer to ``create_tenant``, and stay
in this client (an in-memory secrets provider per tenant): ``suite(tenant)`` and
``sources(tenant)`` read the tenant with them. They open no other tenant, and PROD's
connector tokens do not open the tenant. Reading PROD needs the connector tokens, passed
as ``connector_secrets``. The mock world refuses every connector token on the admin routes.
Mutating calls are not retried.

**Digests and faults** (CN-022, scenario token only, own TEST tenants only): ``digest``
reads ``GET /_world/tenants/{id}/digest``, a hash per object of every product of the
tenant by object id, never a value (the purity, target confinement and idempotency
checks compare two digests); ``inject_fault`` sets ``POST /_world/{id}/faults``, the next
answers of one product as a refusal (400), a rate limit (429), an outage (503), a hang or
a malformed body (the error-mapping check)::

    scenarios = WorldAdmin(url, connector_secrets).for_scenarios()
    tenant = await scenarios.create_tenant(baseline="demo")
    before = await scenarios.digest(tenant.tenant_id)
    ...  # the definition under test, with scenarios.tenant_secrets(tenant.tenant_id)
    changed = before.changed(await scenarios.digest(tenant.tenant_id))
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Final, Literal

from pydantic import Field, SecretStr, StringConstraints

from vibesoar_connector_sdk import SecretNotFoundError, SecretRedactor, SecretsProvider
from vibesoar_connector_sdk.http import AsyncTransport, HttpPolicy, HttpTransport, parse_response
from vibesoar_connectors_mock.remote.client import (
    RemoteSuite,
    connect_sources,
    connect_suite,
    world_transport,
)
from vibesoar_connectors_mock.remote.wire import (
    ADMIN_TOKEN_REF,
    PROD_TENANT,
    SCENARIO_TOKEN_REF,
    TENANT_PATTERN,
    Baseline,
    InjectEvent,
    InjectRequest,
    InjectResult,
    PlanterList,
    PlantRequest,
    PlantResult,
    ResetRequest,
    Signals,
    TenantCreate,
    TenantCreated,
    TenantInfo,
    TenantList,
    valid_tenant,
)
from vibesoar_contracts.base import ContractModel, JsonValue

SERVICE = "mock-world admin"
CREDENTIALS: Final = frozenset({ADMIN_TOKEN_REF, SCENARIO_TOKEN_REF})
_SUFFIX: Final = "/api-token"

PRODUCT_PATTERN: Final = r"^[a-z][a-z0-9_-]{1,63}$"
_PART: Final = r"[A-Za-z0-9_.:@>#+=-]"
OBJECT_ID_PATTERN: Final = rf"^[A-Za-z0-9_]{_PART}{{0,63}}(/{_PART}{{1,128}}){{0,2}}$"
"""``<collection>[/<key>[/<member>]]``; a key outside this alphabet or longer is replaced
by ``#`` and the first 16 hex digits of its SHA-256."""
ENTITY_ID_PATTERN: Final = r"^[a-z_]+:[^\s/]{1,250}$"
MAX_DIGEST_OBJECTS: Final = 5000
"""Per product; a larger product is cut (``truncated``), and a cut digest proves nothing."""
MAX_OBJECT_ENTITIES: Final = 16
MAX_FAULT_TIMES: Final = 20
MAX_HANG_SECONDS: Final = 10.0

FaultMode = Literal["refused", "rate_limited", "unavailable", "timeout", "malformed", "none"]
"""How a product answers while a fault is set: ``refused`` 400, ``rate_limited`` 429 with
``Retry-After``, ``unavailable`` 503, ``timeout`` an answer only after ``hangSeconds`` (then
504), ``malformed`` a 200 with a JSON body of no product's shape. ``none`` clears it."""
DigestRole = Literal["connector", "source"]
EntityRef = Annotated[str, StringConstraints(pattern=ENTITY_ID_PATTERN)]


class FaultRequest(ContractModel):
    """``POST /_world/{tenant}/faults``: the next ``times`` answers of ``product``."""

    product: str = Field(pattern=PRODUCT_PATTERN)
    mode: FaultMode
    times: int = Field(default=1, ge=1, le=MAX_FAULT_TIMES)
    hang_seconds: float = Field(default=2.0, gt=0, le=MAX_HANG_SECONDS)


class FaultSet(ContractModel):
    tenant_id: str = Field(pattern=TENANT_PATTERN)
    product: str = Field(pattern=PRODUCT_PATTERN)
    mode: FaultMode
    times: int = Field(ge=0, le=MAX_FAULT_TIMES)


class ObjectDigest(ContractModel):
    """One object of a product: its id, the SHA-256 of its state, and the entity ids it
    belongs to (for target confinement). Never the state itself."""

    id: str = Field(pattern=OBJECT_ID_PATTERN, max_length=330)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    entity_ids: list[EntityRef] = Field(default_factory=list, max_length=MAX_OBJECT_ENTITIES)


class ProductDigest(ContractModel):
    product: str = Field(pattern=PRODUCT_PATTERN)
    role: DigestRole
    objects: list[ObjectDigest] = Field(default_factory=list, max_length=MAX_DIGEST_OBJECTS)
    truncated: bool = False


@dataclass(frozen=True)
class ChangedObject:
    """One object that differs between two digests (``added``, ``removed`` or ``changed``)."""

    product: str
    role: DigestRole
    object_id: str
    change: Literal["added", "removed", "changed"]
    entity_ids: frozenset[str]

    @property
    def collection(self) -> str:
        return self.object_id.split("/", 1)[0]


class TenantDigest(ContractModel):
    """``GET /_world/tenants/{id}/digest``: every product of one TEST tenant."""

    tenant_id: str = Field(pattern=TENANT_PATTERN)
    products: list[ProductDigest] = Field(default_factory=list, max_length=64)

    @property
    def truncated(self) -> bool:
        return any(p.truncated for p in self.products)

    def _index(self) -> dict[tuple[str, DigestRole, str], ObjectDigest]:
        return {(p.product, p.role, o.id): o for p in self.products for o in p.objects}

    def changed(self, after: "TenantDigest") -> list[ChangedObject]:
        """What differs from ``self`` (before) to ``after``, sorted by product and id. The
        entity ids are the union of both sides'."""
        before_index, after_index = self._index(), after._index()
        found: list[ChangedObject] = []
        for key in sorted(set(before_index) | set(after_index)):
            old, new = before_index.get(key), after_index.get(key)
            if old is not None and new is not None and old.sha256 == new.sha256:
                continue
            change: Literal["added", "removed", "changed"] = (
                "added" if old is None else "removed" if new is None else "changed"
            )
            entities = frozenset(
                [*(old.entity_ids if old else []), *(new.entity_ids if new else [])]
            )
            found.append(ChangedObject(key[0], key[1], key[2], change, entities))
        return found


def _tenant_path(tenant_id: str, suffix: str = "") -> str:
    if not valid_tenant(tenant_id):
        msg = "invalid tenant id"
        raise ValueError(msg)
    return f"/_world/{tenant_id}{suffix}"


class TenantSecrets:
    """The secrets provider of one TEST tenant: its product tokens, in memory only."""

    def __init__(self, tokens: Mapping[str, SecretStr], redactor: SecretRedactor) -> None:
        self._tokens = dict(tokens)
        self._redactor = redactor

    def __repr__(self) -> str:
        return f"TenantSecrets(products={len(self._tokens)})"

    @property
    def redactor(self) -> SecretRedactor:
        return self._redactor

    async def get(self, reference: str) -> SecretStr:
        product = reference.removesuffix(_SUFFIX) if reference.endswith(_SUFFIX) else None
        token = self._tokens.get(product) if product is not None else None
        if token is None:
            msg = f"secret reference {reference!r} not found for this tenant"
            raise SecretNotFoundError(msg)
        self._redactor.register(token.get_secret_value())
        return token


class WorldAdmin:
    """Creates and removes tenants, injects raw events, plants stories, resets PROD."""

    def __init__(
        self,
        base_url: str,
        secrets: SecretsProvider,
        *,
        token_ref: str = ADMIN_TOKEN_REF,
        connector_secrets: SecretsProvider | None = None,
        policy: HttpPolicy | None = None,
        transport: AsyncTransport | None = None,
    ) -> None:
        if token_ref not in CREDENTIALS:
            msg = "token_ref must be the admin or the scenario token of the mock world"
            raise ValueError(msg)
        self._base_url = base_url
        self._secrets = secrets
        self._policy = policy
        self._asgi = transport
        self.token_ref = token_ref
        self.transport: HttpTransport = world_transport(
            base_url, secrets, policy=policy, transport=transport
        )
        self._connector_secrets = connector_secrets
        self._prod: HttpTransport | None = None
        self._tenants: dict[str, HttpTransport] = {}
        self._tenant_secrets: dict[str, TenantSecrets] = {}

    def for_scenarios(self) -> "WorldAdmin":
        """The same mock world with the scenario token: TEST tenants only, never PROD."""
        if self.token_ref == SCENARIO_TOKEN_REF:
            return self
        return WorldAdmin(
            self._base_url,
            self._secrets,
            token_ref=SCENARIO_TOKEN_REF,
            policy=self._policy,
            transport=self._asgi,
        )

    async def aclose(self) -> None:
        transports = [self.transport, *self._tenants.values()]
        if self._prod is not None:
            transports.append(self._prod)
        self._tenants.clear()
        self._tenant_secrets.clear()
        self._prod = None
        for transport in transports:
            await transport.aclose()

    def _transport(self, secrets: SecretsProvider) -> HttpTransport:
        return world_transport(self._base_url, secrets, policy=self._policy, transport=self._asgi)

    async def _call(self, method: str, path: str, body: JsonValue = None) -> JsonValue:
        if method == "GET":
            return await self.transport.request("GET", path, token_ref=self.token_ref)
        if method == "DELETE":
            return await self.transport.request("DELETE", path, token_ref=self.token_ref)
        return await self.transport.request(
            "POST", path, token_ref=self.token_ref, body=body, idempotent=False
        )

    def _not_prod(self, tenant_id: str) -> None:
        if self.token_ref == SCENARIO_TOKEN_REF and tenant_id == PROD_TENANT:
            msg = "the scenario token never reaches PROD"
            raise ValueError(msg)

    async def create_tenant(
        self,
        *,
        baseline: Baseline = "inventory",
        signals: Signals = "off",
        label: str | None = None,
    ) -> TenantInfo:
        """A fresh, isolated world. ``inventory`` without generated signals is what a
        scenario test wants: only the events it injects reach the intake. The tenant's own
        product tokens stay in this client; the answer carries none."""
        request = TenantCreate(baseline=baseline, signals=signals, label=label)
        body = await self._call("POST", "/_world/tenants", request.model_dump(mode="json"))
        created = parse_response(TenantCreated, body, service=SERVICE)
        tenant = TenantSecrets(created.tokens, self._secrets.redactor)
        self._tenants[created.tenant_id] = self._transport(tenant)
        self._tenant_secrets[created.tenant_id] = tenant
        return TenantInfo.model_validate(created.model_dump(exclude={"tokens"}))

    async def tenants(self) -> list[TenantInfo]:
        body = await self._call("GET", "/_world/tenants")
        return parse_response(TenantList, body, service=SERVICE).tenants

    async def delete_tenant(self, tenant_id: str) -> None:
        """Remove a test tenant. Deleting one that is gone already is not an error."""
        path = f"/_world/tenants/{tenant_id}"
        if not valid_tenant(tenant_id):
            msg = "invalid tenant id"
            raise ValueError(msg)
        self._not_prod(tenant_id)
        await self._call("DELETE", path)
        self._tenant_secrets.pop(tenant_id, None)
        transport = self._tenants.pop(tenant_id, None)
        if transport is not None:
            await transport.aclose()

    def tenant_secrets(self, tenant_id: str) -> TenantSecrets:
        """The product tokens of a TEST tenant this client created (in memory only), as a
        secrets provider for a broker under test: ``<connector id>/api-token``. They open
        that tenant only, never PROD or another tenant."""
        found = self._tenant_secrets.get(tenant_id)
        if found is None:
            msg = "unknown tenant: this client did not create it, so it holds no tokens"
            raise ValueError(msg)
        return found

    def _scenario_only(self, tenant_id: str) -> None:
        if self.token_ref != SCENARIO_TOKEN_REF:
            msg = "digests and faults take the scenario token (for_scenarios())"
            raise ValueError(msg)
        if not valid_tenant(tenant_id) or tenant_id == PROD_TENANT:
            msg = "digests and faults are for a TEST tenant only"
            raise ValueError(msg)

    async def digest(self, tenant_id: str) -> TenantDigest:
        """A hash per object of every product of a TEST tenant this client created."""
        self._scenario_only(tenant_id)
        body = await self._call("GET", f"/_world/tenants/{tenant_id}/digest")
        return parse_response(TenantDigest, body, service=SERVICE)

    async def inject_fault(
        self,
        tenant_id: str,
        product: str,
        mode: FaultMode,
        *,
        times: int = 1,
        hang_seconds: float = 2.0,
    ) -> FaultSet:
        """The next ``times`` answers of ``product`` on the tenant fail as ``mode``;
        ``none`` clears a fault that was not used up."""
        self._scenario_only(tenant_id)
        request = FaultRequest(product=product, mode=mode, times=times, hang_seconds=hang_seconds)
        body = await self._call(
            "POST", _tenant_path(tenant_id, "/faults"), request.model_dump(mode="json")
        )
        return parse_response(FaultSet, body, service=SERVICE)

    async def inject(self, tenant_id: str, events: Sequence[InjectEvent]) -> InjectResult:
        """Publish raw product events (``SignalSourceMock.publish`` or ``MockConnector.emit``)."""
        request = InjectRequest(events=list(events))
        path = _tenant_path(tenant_id, "/inject")
        self._not_prod(tenant_id)
        body = await self._call("POST", path, request.model_dump(mode="json"))
        return parse_response(InjectResult, body, service=SERVICE)

    async def plant(
        self, story_id: str, start: datetime, *, tenant_id: str = PROD_TENANT
    ) -> PlantResult:
        """Run the planter registered as ``story_id`` against the tenant's world."""
        request = PlantRequest(story_id=story_id, start=start, tenant_id=tenant_id)
        body = await self._call("POST", "/_world/plant", request.model_dump(mode="json"))
        return parse_response(PlantResult, body, service=SERVICE)

    async def planters(self) -> list[str]:
        body = await self._call("GET", "/_world/planters")
        return parse_response(PlanterList, body, service=SERVICE).planters

    async def reset(
        self, *, baseline: Baseline | None = None, signals: Signals | None = None
    ) -> TenantInfo:
        """PROD gets a fresh world (the configured defaults for omitted fields)."""
        request = ResetRequest(baseline=baseline, signals=signals)
        body = await self._call(
            "POST", "/_world/reset", request.model_dump(mode="json", exclude_none=True)
        )
        return parse_response(TenantInfo, body, service=SERVICE)

    def _reader(self, tenant_id: str) -> HttpTransport:
        if not valid_tenant(tenant_id):
            msg = "invalid tenant id"
            raise ValueError(msg)
        if tenant_id == PROD_TENANT:
            if self._connector_secrets is None:
                msg = "reading PROD needs the connector tokens (connector_secrets)"
                raise ValueError(msg)
            if self._prod is None:
                self._prod = self._transport(self._connector_secrets)
            return self._prod
        found = self._tenants.get(tenant_id)
        if found is None:
            msg = "unknown tenant: this client did not create it, so it holds no tokens"
            raise ValueError(msg)
        return found

    def suite(self, tenant_id: str = PROD_TENANT) -> RemoteSuite:
        """The tenant's thirteen products: a TEST tenant with its own tokens, PROD with the
        connector tokens (never the admin one)."""
        return connect_suite(self._reader(tenant_id), tenant=tenant_id)

    def sources(self, tenant_id: str = PROD_TENANT) -> RemoteSuite:
        """The tenant's eight signal sources, with the same tokens as :meth:`suite`."""
        return connect_sources(self._reader(tenant_id), tenant=tenant_id)
