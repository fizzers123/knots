"""How a canary's events reach PROD's sources.

:class:`CanaryInjector` is the seam. Two implementations:

- :class:`SourceInjector` (in process): publishes into the signal sources the running
  worker reads (``SignalSourceMock.publish``), exactly as the product would publish an
  item. Used in tests and when the worker reads the in-process simulator
  (``VIBESOAR_DEMO_CONNECTORS=mock`` / ``VIBESOAR_SIGNALS_SIMULATOR=live``).
- :class:`WorldInjector`: for ``VIBESOAR_DEMO_CONNECTORS=http`` (LV-010), it hands the
  events to the mock world's admin API (``POST /_world/{tenant}/inject``) for the
  **PROD tenant** (``prod``, the mock world's default), through any client that
  implements :class:`WorldClient` (``vibesoar_connectors_mock.remote``'s admin client,
  wrapped by :class:`vibesoar_worker.canary.world.AdminWorldClient`). The admin token stays inside
  that client (secrets provider, NFR-08); the canary never sees it.

An injector raises :class:`InjectionError` when it cannot deliver; the run is then
``error`` (the canary could not run), never ``failed``.
"""

from collections.abc import Mapping, Sequence
from typing import Final, Protocol

from pydantic import JsonValue

from vibesoar_connector_sdk import Connector, ConnectorEvent
from vibesoar_connectors_mock.sources.mock import SignalSourceMock

DEFAULT_TENANT: Final = "prod"
"""The mock world's PROD tenant (``vibesoar_connectors_mock.remote.wire.PROD_TENANT``)."""


class InjectionError(Exception):
    """The canary's events could not be delivered. The message names no value."""


class CanaryInjector(Protocol):
    async def inject(self, source_id: str, events: Sequence[ConnectorEvent]) -> None: ...


class SourceInjector:
    """Publishes into in-process source mocks (the worker's own intake sources)."""

    def __init__(self, sources: Mapping[str, Connector]) -> None:
        self._sources = sources

    async def inject(self, source_id: str, events: Sequence[ConnectorEvent]) -> None:
        source = self._sources.get(source_id)
        if not isinstance(source, SignalSourceMock):
            msg = f"no in-process source {source_id} to publish into"
            raise InjectionError(msg)
        for event in events:
            try:
                source.publish(
                    event.kind,
                    dict(event.payload),
                    entity_ids=list(event.entity_ids),
                    event_id=event.id,
                )
            except ValueError as error:
                raise InjectionError(type(error).__name__) from None


class WorldClient(Protocol):
    """What the mock world's admin client (LV-010) offers for injection."""

    async def inject(
        self, tenant: str, source_id: str, events: Sequence[Mapping[str, JsonValue]]
    ) -> None: ...


class WorldInjector:
    """Injects into the mock world's PROD tenant over its admin API (LV-010)."""

    def __init__(self, client: WorldClient, tenant: str = DEFAULT_TENANT) -> None:
        self._client = client
        self._tenant = tenant

    async def inject(self, source_id: str, events: Sequence[ConnectorEvent]) -> None:
        """An outage is the canary's error (:class:`InjectionError`), never a crash."""
        raw: list[Mapping[str, JsonValue]] = [
            e.model_dump(mode="json", by_alias=True) for e in events
        ]
        try:
            await self._client.inject(self._tenant, source_id, raw)
        except Exception as error:
            raise InjectionError(type(error).__name__) from None


class UnavailableInjector:
    """No way to reach the sources (for example ``http`` before LV-010's client)."""

    def __init__(self, reason: str) -> None:
        self.reason = reason

    async def inject(self, source_id: str, events: Sequence[ConnectorEvent]) -> None:
        del source_id, events
        raise InjectionError(self.reason)
