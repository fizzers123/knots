"""The shared lakehouse fixture (LY-030): a Databricks workspace in process, for tests.

The mock world's app, served through ``httpx.ASGITransport`` (real HTTP requests, no
socket), around one PROD world whose lakehouse runs on a manual clock. LY-031's adapter
tests and its ``databricks`` conformance harness use it in ``make check``; this package's
own tests use it too. It imports no test framework, so wrap it in a fixture::

    from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld, lakehouse_world

    @pytest.fixture
    def lakehouse(tmp_path: Path) -> LakehouseWorld:
        return lakehouse_world(tmp_path)

What it gives:

- **The instance**: ``base_url`` (the workspace, ``http://mock-world/databricks``),
  ``token_url``, ``host``, ``transport`` (hand it to the broker's transports),
  ``secrets`` (the connectors' dev secrets, with ``layers-databricks/api-token``, the
  shipper's client secret, and ``databricks-lakehouse/api-token``, the hunter's) and the
  client ids ``SHIPPER.client_id`` and ``HUNTER.client_id``.
- **The world clock**: ``clock.advance(seconds)``; the ingest job runs when a statement
  arrives after its interval (``VIBESOAR_MOCK_WORLD_LAKEHOUSE_INGEST_SECONDS``, 300 s), or
  at once with ``run_ingest()``.
- **The backend's side**, read without the adapter: ``held(ids)``, ``events()``,
  ``files()``.
- **The fault switch**, the shared fault fixture of LY-030 for LY-031's reconciliation:

  - ``alter_one_row()`` alters **exactly one** sealed row of ``bronze.events`` (payload
    and ``payload_sha256`` together, so a re-hash of the row passes) and proves that
    exactly one row differs. Its sealed hour then fails the reconciliation against
    KNOTS' seal: ``bronze.reconcile_hour`` answers a root hash (and, for a dropped file,
    a count) that differs from the seal;
  - ``drop_next_files(n)``: the next ``n`` files are lost by the ingest job;
  - ``delay_ingest(seconds)``: a file loads only ``seconds`` after it landed;
  - ``outage()``: a context in which every lakehouse route answers 503.

On an isolated stack the same switch is ``POST /_world/{tenant}/lakehouse/faults`` (the
admin token, PROD included), and the job is ``POST /_world/{tenant}/lakehouse/jobs/
knots-bronze-ingest/run``.
"""

from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import httpx
from fastapi import FastAPI

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connectors_mock.databricks import (
    AlteredRow,
    DatabricksModel,
    HeldRow,
    JobReport,
    LakehouseBronzeRow,
    LandedFile,
    statement_text,
)
from vibesoar_connectors_mock.devsecrets import ensure_dev_secrets
from vibesoar_connectors_mock.remote.wire import (
    DATABRICKS,
    LAKEHOUSE_WAREHOUSE_ID,
    PROD_TENANT,
    SHIPPER,
    LakehousePrincipal,
    token_ref,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_lakehouse_secrets, ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds, build_world

ORIGIN: Final = "http://mock-world"
HOST: Final = "mock-world"
HUNTING: Final = ("hunt.", "ueba.")
"""The registered statements over ``sec_lake`` (one catalog only)."""


class ManualClock:
    """The world clock of the fixture: it moves only when told."""

    def __init__(self, start: datetime) -> None:
        if start.tzinfo is None:
            msg = "the clock needs an aware start"
            raise ValueError(msg)
        self.now = start.astimezone(UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> datetime:
        self.now += timedelta(seconds=seconds)
        return self.now


@dataclass
class LakehouseWorld:
    """One in-process mock world with its lakehouse (PROD), and the switches around it."""

    app: FastAPI
    transport: httpx.ASGITransport
    secrets: DevFileSecretsProvider
    """The connectors' dev secrets (the lakehouse principals' client secrets among them)."""
    admin_secrets: DevFileSecretsProvider
    clock: ManualClock
    worlds: Worlds
    secrets_file: Path
    """The connectors' dev secrets file (a test may rotate a secret in it)."""
    tenant: str = PROD_TENANT

    @property
    def base_url(self) -> str:
        return f"{ORIGIN}{DATABRICKS.base}"

    @property
    def token_url(self) -> str:
        return f"{ORIGIN}{DATABRICKS.token_path}"

    @property
    def host(self) -> str:
        return HOST

    @property
    def warehouse_id(self) -> str:
        return LAKEHOUSE_WAREHOUSE_ID

    @property
    def world(self) -> World:
        return self.worlds.get(self.tenant)

    @property
    def model(self) -> DatabricksModel:
        return self.world.lakehouse

    def client(self) -> httpx.AsyncClient:
        """A raw client of the mock world (origin ``http://mock-world``)."""
        return httpx.AsyncClient(transport=self.transport, base_url=ORIGIN)

    async def client_secret(self, principal: LakehousePrincipal = SHIPPER) -> str:
        return (await self.secrets.get(token_ref(principal.credential))).get_secret_value()

    async def access_token(self, principal: LakehousePrincipal = SHIPPER) -> str:
        """An access token through the token route, as the broker gets one."""
        form = {
            "grant_type": "client_credentials",
            "client_id": principal.client_id,
            "client_secret": await self.client_secret(principal),
            "scope": "all-apis",
        }
        async with self.client() as http:
            answer = await http.post(DATABRICKS.token_path, data=form)
        answer.raise_for_status()
        token = answer.json()["access_token"]
        if not isinstance(token, str):
            msg = "the token route answered no token"
            raise TypeError(msg)
        return token

    async def execute(
        self,
        name: str,
        parameters: Mapping[str, tuple[str, str]],
        *,
        catalog: str | None = "knots_prod",
        principal: LakehousePrincipal = SHIPPER,
        extra: Mapping[str, JsonValue] | None = None,
    ) -> httpx.Response:
        """Send the registered statement ``name`` with ``{param: (type, value)}``."""
        body: dict[str, JsonValue] = {
            "warehouse_id": LAKEHOUSE_WAREHOUSE_ID,
            "statement": statement_text(name, None if name.startswith(HUNTING) else catalog),
            "parameters": [
                {"name": key, "type": kind, "value": value}
                for key, (kind, value) in parameters.items()
            ],
            "disposition": "INLINE",
            "format": "JSON_ARRAY",
            **(extra or {}),
        }
        token = await self.access_token(principal)
        async with self.client() as http:
            return await http.post(
                DATABRICKS.statements_path,
                json=body,
                headers={"Authorization": f"Bearer {token}"},
            )

    def run_ingest(self) -> JobReport:
        return self.model.run_ingest()

    def run_retention(self, before: datetime | None = None) -> JobReport:
        return self.model.run_retention(before)

    def held(self, ids: Iterable[str], catalog: str = "knots_prod") -> dict[str, HeldRow]:
        return self.model.held(catalog, ids)

    def events(self, catalog: str = "knots_prod") -> tuple[LakehouseBronzeRow, ...]:
        return self.model.events(catalog)

    def files(self, catalog: str = "knots_prod") -> list[LandedFile]:
        return self.model.files(catalog)

    def alter_one_row(
        self,
        catalog: str = "knots_prod",
        *,
        row_id: str | None = None,
        source_id: str | None = None,
    ) -> AlteredRow:
        """Alter exactly one sealed row (see the module docstring); raises when the table
        holds no such row or when anything but exactly one row changed."""
        before = self.model.events(catalog)
        altered = self.model.alter_one_row(catalog, row_id=row_id, source_id=source_id)
        if altered is None:
            msg = "no row to alter: ship and ingest a sealed row first"
            raise LookupError(msg)
        after = self.model.events(catalog)
        changed = sum(1 for old, new in zip(before, after, strict=True) if old != new)
        if changed != 1:
            msg = f"the fault altered {changed} rows, not exactly one"
            raise AssertionError(msg)
        return altered

    def drop_next_files(self, times: int = 1, catalog: str = "knots_prod") -> None:
        self.model.set_fault("drop_file", catalog=catalog, times=times)

    def delay_ingest(self, seconds: float, catalog: str = "knots_prod") -> None:
        self.model.set_fault("delay", catalog=catalog, seconds=seconds)

    def clear_faults(self) -> None:
        self.model.set_fault("none")

    @contextmanager
    def outage(self) -> Iterator[None]:
        """Every lakehouse route answers 503 inside the context."""
        self.model.set_fault("unavailable")
        try:
            yield
        finally:
            self.model.faults.unavailable = False


def lakehouse_world(
    directory: Path,
    *,
    start: datetime | None = None,
    settings: MockWorldSettings | None = None,
) -> LakehouseWorld:
    """A fresh in-process mock world with its lakehouse, secrets in ``directory``."""
    connectors = directory / "dev-secrets.json"
    admin = directory / "mock-world-admin.json"
    ensure_dev_secrets(connectors)
    ensure_world_secrets(connectors, admin)
    ensure_lakehouse_secrets(connectors)
    settings = settings if settings is not None else MockWorldSettings()
    clock = ManualClock(start or datetime.now(UTC).replace(microsecond=0))
    world = build_world(PROD_TENANT, "inventory", "off")
    world.lakehouse = DatabricksModel(limits=settings.lakehouse_limits(), clock=clock)
    worlds = Worlds(world, lakehouse=settings.lakehouse_limits())
    secrets = DevFileSecretsProvider(connectors)
    admin_secrets = DevFileSecretsProvider(admin)
    app = create_app(
        settings,
        secrets_provider=secrets,
        admin_secrets=admin_secrets,
        worlds=worlds,
        load_planters=False,
    )
    return LakehouseWorld(
        app, httpx.ASGITransport(app=app), secrets, admin_secrets, clock, worlds, connectors
    )


__all__ = ["HOST", "ORIGIN", "LakehouseWorld", "ManualClock", "lakehouse_world"]
