"""The worlds in memory: PROD and the isolated test tenants (LV-010).

A world is one ``MockSuite`` (the thirteen action and context products) and one
``SourceSuite`` (the eight signal sources), built from the existing in-process classes of
``vibesoar_connectors_mock``. A test tenant is a fresh, independent copy: nothing it does
reaches PROD or another tenant. Tenants are bounded in number and expire when idle, so a
crashed scenario run cannot fill the memory.

Each test tenant has its own bearer token per product, made with it and handed out once
(``TenantCreated``) to the client that created it. The product routes take only these on
the tenant; PROD takes the connector tokens of the secrets provider (LR-6). ``owner``
records whether the admin or the scenario credential created it: the scenario credential
reaches only its own tenants.

A test tenant also holds the **faults** the scenario credential set on its products
(CN-022, ``POST /_world/{tenant}/faults``): the next answers of a product fail as a
refusal, a rate limit, an outage, a hang or a malformed body, then the product answers
again.

Every world also holds its own **lakehouse** (LY-030): a ``DatabricksModel`` with its
volumes, tables, jobs and access tokens, as isolated as the products. Its two service
principals' client secrets are among a TEST tenant's tokens (``layers-databricks`` and
``databricks-lakehouse``), handed out once like the product tokens.
A world also names its **native** products (CN-031, ``vibesoar_mockworld.native``): in a
tenant where ``defender-xdr`` is native, the annotated shape of its alerts carries the
Graph alert itself, so both shapes read the same events. PROD's come from
``VIBESOAR_MOCK_WORLD_NATIVE`` (none by default) and ``POST /_world/prod/native``; a test
tenant names its own when it is created.
"""

import secrets
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

from vibesoar_connectors_mock import MockSuite, build_demo_suite, build_suite
from vibesoar_connectors_mock.databricks import DatabricksModel, LakehouseLimits
from vibesoar_connectors_mock.remote.wire import (
    LAKEHOUSE_CREDENTIALS,
    OAUTH_PRODUCTS,
    PROD_TENANT,
    PROFILES,
    TAXII_CREDENTIALS,
    Baseline,
    NativeProduct,
    Signals,
    TenantInfo,
)
from vibesoar_connectors_mock.sources import SourceSuite, build_sources

Clock = Callable[[], float]
Owner = Literal["admin", "scenario"]
TOKEN_BYTES = 32
FaultMode = Literal["refused", "rate_limited", "unavailable", "timeout", "malformed"]


def tenant_tokens() -> dict[str, str]:
    """A fresh bearer token for every product of a test tenant (connector id -> token),
    and a client secret for each lakehouse principal (its credential key -> secret) and each
    OAuth product (FT-021, Exabeam's API key secret) and the TAXII reader and writer (AN-031)."""
    products = sorted(
        {profile.connector_id for profile in PROFILES}
        | LAKEHOUSE_CREDENTIALS
        | OAUTH_PRODUCTS
        | TAXII_CREDENTIALS
    )
    return {product: secrets.token_urlsafe(TOKEN_BYTES) for product in products}


class TenantLimitError(Exception):
    """Too many test tenants exist."""


@dataclass
class Fault:
    """The next ``times`` answers of one product of a test tenant fail as ``mode``."""

    mode: FaultMode
    times: int
    hang_seconds: float = 2.0

    def take(self) -> bool:
        """Use up one answer; ``False`` once none is left."""
        if self.times <= 0:
            return False
        self.times -= 1
        return True


@dataclass
class World:
    tenant_id: str
    suite: MockSuite
    sources: SourceSuite
    baseline: Baseline
    signals: Signals
    label: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    last_used: float = field(default_factory=time.monotonic)
    tokens: dict[str, str] = field(default_factory=dict, repr=False)
    """A test tenant's own token per product; empty for PROD (the secrets provider's)."""
    owner: Owner = "admin"
    faults: dict[str, Fault] = field(default_factory=dict)
    """Connector id -> the fault its next answers take (test tenants only, CN-022)."""
    lakehouse: DatabricksModel = field(default_factory=DatabricksModel, repr=False)
    """The tenant's Databricks workspace (LY-030)."""
    native: frozenset[NativeProduct] = frozenset()
    """The products whose annotated shape carries the product's own record (CN-031)."""

    def take_fault(self, product: str) -> Fault | None:
        """The fault the next answer of ``product`` takes, if one is left."""
        fault = self.faults.get(product)
        if fault is None:
            return None
        if not fault.take():
            del self.faults[product]
            return None
        if fault.times == 0:
            del self.faults[product]
        return fault

    def info(self) -> TenantInfo:
        return TenantInfo(
            tenant_id=self.tenant_id,
            kind="prod" if self.tenant_id == PROD_TENANT else "test",
            baseline=self.baseline,
            signals=self.signals,
            label=self.label,
            created_at=self.created_at,
            native=sorted(self.native),
        )


def build_world(
    tenant_id: str,
    baseline: Baseline,
    signals: Signals,
    *,
    label: str | None = None,
    native: Iterable[NativeProduct] = (),
) -> World:
    """A fresh world. The server authenticates callers itself, so the mocks get no secrets."""
    suite = build_demo_suite() if baseline == "demo" else build_suite()
    sources = build_sources(generate=signals == "live", scheduled_outages=signals == "live")
    return World(
        tenant_id, suite, sources, baseline, signals, label=label, native=frozenset(native)
    )


Builder = Callable[[str, Baseline, Signals, str | None], World]
"""How a new world is built: ``build_world`` (tests pass their own products)."""


def _build(tenant_id: str, baseline: Baseline, signals: Signals, label: str | None) -> World:
    return build_world(tenant_id, baseline, signals, label=label)


class Worlds:
    """PROD plus up to ``max_tenants`` test tenants."""

    def __init__(
        self,
        prod: World,
        *,
        max_tenants: int = 16,
        ttl_seconds: float = 3600.0,
        clock: Clock = time.monotonic,
        build: Builder = _build,
        lakehouse: LakehouseLimits | None = None,
    ) -> None:
        if prod.tenant_id != PROD_TENANT:
            msg = "the first world must be PROD"
            raise ValueError(msg)
        self._prod = prod
        self._tenants: dict[str, World] = {}
        self._max = max_tenants
        self._ttl = ttl_seconds
        self._clock = clock
        self._build = build
        self._lakehouse = lakehouse
        self._configure(prod)

    def _configure(self, world: World) -> World:
        """The configured lakehouse limits (``VIBESOAR_MOCK_WORLD_LAKEHOUSE_*``)."""
        if self._lakehouse is not None:
            world.lakehouse.configure(self._lakehouse)
        return world

    @property
    def prod(self) -> World:
        return self._prod

    def get(self, tenant_id: str) -> World:
        """The tenant's world (``KeyError`` if unknown or expired); marks it as used."""
        self.expire()
        world = self._prod if tenant_id == PROD_TENANT else self._tenants[tenant_id]
        world.last_used = self._clock()
        return world

    def peek(self, tenant_id: str) -> World | None:
        """The tenant's world without marking it as used (for the token check)."""
        self.expire()
        return self._prod if tenant_id == PROD_TENANT else self._tenants.get(tenant_id)

    def all(self) -> list[World]:
        self.expire()
        return [self._prod, *sorted(self._tenants.values(), key=lambda w: w.tenant_id)]

    def create(
        self,
        baseline: Baseline,
        signals: Signals,
        label: str | None = None,
        *,
        owner: Owner = "admin",
        native: Iterable[NativeProduct] = (),
    ) -> World:
        self.expire()
        if len(self._tenants) >= self._max:
            msg = f"at most {self._max} test tenants"
            raise TenantLimitError(msg)
        tenant_id = f"t-{secrets.token_hex(6)}"
        world = self._configure(self._build(tenant_id, baseline, signals, label))
        world.last_used = self._clock()
        world.tokens = tenant_tokens()
        world.owner = owner
        world.native = frozenset(native)
        self._tenants[tenant_id] = world
        return world

    def delete(self, tenant_id: str) -> bool:
        """Remove a test tenant. PROD cannot be deleted (``ValueError``)."""
        if tenant_id == PROD_TENANT:
            msg = "PROD cannot be deleted, reset it instead"
            raise ValueError(msg)
        return self._tenants.pop(tenant_id, None) is not None

    def reset(
        self, baseline: Baseline, signals: Signals, native: Iterable[NativeProduct] = ()
    ) -> World:
        self._prod = self._configure(build_world(PROD_TENANT, baseline, signals, native=native))
        return self._prod

    def expire(self) -> int:
        now = self._clock()
        stale = [t for t, w in self._tenants.items() if now - w.last_used > self._ttl]
        for tenant_id in stale:
            del self._tenants[tenant_id]
        return len(stale)
