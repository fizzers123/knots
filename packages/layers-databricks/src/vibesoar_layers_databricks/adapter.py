"""``DatabricksAdapter``: how ``vs-layers`` and the worker's loader get the backend (LY-022's
``BackendAdapter``), registered as the entry point ``vibesoar.layer_backends: databricks``.

The adapter builds the instance's broker once, from :class:`DatabricksSettings`:

- ``ConnectorInstance`` ``layers-databricks`` with the workspace URL, the OAuth client
  (token URL, the shipper's client id, scope ``all-apis``) and the slot ``api-token``
  mapped to the secret **reference** (CG1);
- ``HttpTransport`` with the deployment's egress policy (``EgressPolicy.from_env()``,
  required in production, CG2) over :class:`LandingTransport` and the SDK's
  ``PinnedTransport``;
- ``RequestBroker`` over the code-defined requests of :mod:`.definition`.

A missing allowlist, a cap above ``confidential`` or a setting out of bounds raises in the
factory, so ``find_adapter`` treats the adapter as missing and the loader fails closed
(``layers_backend_unavailable``).

:meth:`DatabricksAdapter.configuration` is everything but the secret reference; its hash
is what a conformance report and an activation name.
"""

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Final

import httpx
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    ConnectorInstance,
    EgressPolicy,
    OAuthClient,
    RequestBroker,
)
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport, PinnedTransport
from vibesoar_connector_sdk.secrets import SecretsProvider
from vibesoar_contracts.enums import Classification
from vibesoar_layers.backend import LayerBackend
from vibesoar_layers.conformance.harness import ConformanceHarness
from vibesoar_layers.settings import BronzeSettings
from vibesoar_layers.settings import load_settings as load_bronze_settings
from vibesoar_layers_databricks import VERSION
from vibesoar_layers_databricks.backend import BACKEND_ID, DatabricksBackend
from vibesoar_layers_databricks.client import LakehouseClient, integer
from vibesoar_layers_databricks.definition import CONNECTOR_ID, PROVEN, TOKEN_SLOT, definition
from vibesoar_layers_databricks.gaps import record_gaps
from vibesoar_layers_databricks.harness import DatabricksHarness, Settle, WaitSettle
from vibesoar_layers_databricks.settings import DatabricksSettings, load_settings
from vibesoar_layers_databricks.statements import COUNT_ALL
from vibesoar_layers_databricks.transport import LandingTransport, Recorder

Sessions = async_sessionmaker[AsyncSession]
SettleFactory = Callable[[Recorder], Settle]
SCOPE: Final = "all-apis"
TABLES: Final = ("bronze.events", "silver.signals", "silver.entities_daily")


class DatabricksAdapter:
    """:class:`vibesoar_layers.conformance.adapters.BackendAdapter` of ``databricks``.

    The keyword arguments are for tests and tools: ``transport`` replaces the pinned
    connection of the workspace (the mock world's in-process transport),
    ``token_transport`` the token request's, ``settle`` how the harness waits for the
    backend's side (default: ``ingest_wait_seconds`` after an upload).
    """

    def __init__(
        self,
        settings: DatabricksSettings | None = None,
        *,
        secrets: SecretsProvider | None = None,
        egress: EgressPolicy | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        token_transport: httpx.AsyncBaseTransport | None = None,
        bronze: BronzeSettings | None = None,
        settle: SettleFactory | None = None,
    ) -> None:
        self._settings = settings if settings is not None else load_settings()
        self._bronze = bronze if bronze is not None else load_bronze_settings()
        self._secrets = (
            secrets if secrets is not None else DevFileSecretsProvider(self._settings.secrets_file)
        )
        self._egress = egress if egress is not None else EgressPolicy.from_env()
        self._transport = transport
        self._token_transport = token_transport
        self._settle = settle
        self._client = self.client()

    def __repr__(self) -> str:
        return f"DatabricksAdapter(instance={self._settings.instance_id!r})"

    @property
    def id(self) -> str:
        return BACKEND_ID

    @property
    def version(self) -> str:
        return VERSION

    @property
    def classification_cap(self) -> Classification:
        return self._settings.cap

    @property
    def settings(self) -> DatabricksSettings:
        return self._settings

    def configuration(self) -> Mapping[str, JsonValue]:
        s = self._settings
        return {
            "backend": BACKEND_ID,
            "instanceId": s.instance_id,
            "workspaceUrl": s.workspace_url,
            "tokenUrl": s.token_url,
            "clientId": s.shipper,
            "catalog": s.catalog,
            "warehouseId": s.warehouse_id,
            "tenant": s.tenant,
            "cap": s.cap.value,
            "maxFileBytes": s.max_file_bytes,
            "readPageRows": s.read_page_rows,
        }

    def client(self, recorder: Recorder | None = None) -> LakehouseClient:
        """A client of the instance; ``recorder`` sees every request it sends."""
        s = self._settings
        inner = (
            self._transport
            if self._transport is not None
            else PinnedTransport(self._egress, service=CONNECTOR_ID)
        )
        policy = HttpPolicy(
            timeout_seconds=s.timeout_seconds, max_response_bytes=s.max_response_bytes
        )
        http = HttpTransport(
            s.workspace_url,
            self._secrets,
            service=CONNECTOR_ID,
            policy=policy,
            transport=LandingTransport(inner, recorder),
            egress=self._egress,
        )
        instance = ConnectorInstance(
            connector_id=CONNECTOR_ID,
            base_url=s.workspace_url,
            attributes={"tenant": s.tenant} if s.tenant is not None else {},
            secret_refs={TOKEN_SLOT: s.secret_ref},
            oauth=OAuthClient(token_url=s.token_url, client_id=s.shipper, scope=SCOPE),
        )
        broker = RequestBroker(
            instance,
            definition(tenant_header=s.tenant is not None),
            self._secrets,
            http,
            proven=PROVEN,
            token_transport=self._token_transport,
        )
        return LakehouseClient(broker, s)

    def backend(self, sessions: Sessions) -> LayerBackend:
        return DatabricksBackend(sessions, self._client, self._settings)

    def harness(self, sessions: Sessions) -> ConformanceHarness:
        recorder = Recorder()
        settle = (
            self._settle(recorder)
            if self._settle is not None
            else WaitSettle(recorder, self._settings.ingest_wait_seconds)
        )
        return DatabricksHarness(
            sessions,
            DatabricksBackend(sessions, self.client(recorder), self._settings),
            probe=self._client,
            recorder=recorder,
            settle=settle,
            bronze=self._bronze,
        )

    def purge_statements(self) -> Sequence[str]:
        """What the bank's operator runs to delete the copy (``vs-layers decommission``):
        KNOTS holds no ``MODIFY``. ``VACUUM`` removes the files after the tables' physical
        horizon (``delta.deletedFileRetentionDuration``, 7 days). Evidence text for the
        bank's operator, never sent: the catalog is from a closed set (``knots_prod``,
        ``knots_test``) and the tables are constants."""
        catalog = self._settings.catalog
        deletes = [f"DELETE FROM {catalog}.{table}" for table in TABLES]  # noqa: S608 - never sent
        vacuums = [f"VACUUM {catalog}.{table} RETAIN 168 HOURS" for table in TABLES]
        return (*deletes, *vacuums)

    async def remaining(self, backend: LayerBackend) -> int:
        client = backend.client if isinstance(backend, DatabricksBackend) else self._client
        rows = await client.execute(COUNT_ALL, {})
        return integer(rows[0][0], COUNT_ALL.name) if rows else 0

    async def record_gaps(
        self, session: AsyncSession, *, retention_days: int, before: datetime | None = None
    ) -> int:
        """In the local purge's transaction, right before ``bronze_purge``
        (:mod:`.gaps`): the unshipped rows it is about to drop."""
        days = await record_gaps(
            session,
            backend_id=BACKEND_ID,
            cap=self._settings.cap,
            retention_days=retention_days,
            before=before,
        )
        return sum(d.gaps for d in days)


def adapter() -> DatabricksAdapter:
    """The entry point (``vibesoar.layer_backends: databricks``)."""
    return DatabricksAdapter()


__all__ = ["DatabricksAdapter", "adapter"]
