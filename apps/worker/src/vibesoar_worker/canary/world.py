"""The mock world's admin client as the canaries' :class:`WorldClient` (LV-020).

In ``VIBESOAR_DEMO_CONNECTORS=http`` the canary runtime builds this on its first run (the
worker's start-up of the canary service): ``WorldAdmin`` over ``VIBESOAR_MOCK_WORLD_URL``
with the token ``mock-world/admin-token`` from the admin token's own file
(``VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE``), never the connectors' dev secrets file
(NFR-08, LR-6). Only this path of the worker reads that file; the scenario children get
neither its path nor its value. The canary sees neither the token nor the admin API; it
hands over its synthetic events, which go to the source's ``publish`` in the PROD tenant
(``prod``).
"""

from collections.abc import Mapping, Sequence
from pathlib import Path

from pydantic import JsonValue, TypeAdapter

from vibesoar_connector_sdk import ConnectorEvent, DevFileSecretsProvider, SecretsProvider
from vibesoar_connectors_mock.remote import WorldAdmin
from vibesoar_connectors_mock.remote.wire import ADMIN_TOKEN_REF, InjectEvent

_EVENTS: TypeAdapter[list[ConnectorEvent]] = TypeAdapter(list[ConnectorEvent])


class AdminWorldClient:
    """Implements :class:`vibesoar_worker.canary.injector.WorldClient` over ``WorldAdmin``."""

    def __init__(self, admin: WorldAdmin) -> None:
        self.admin = admin

    @classmethod
    def connect(cls, url: str, admin_secrets: SecretsProvider) -> "AdminWorldClient":
        """``admin_secrets`` resolves ``mock-world/admin-token`` (the admin file only)."""
        return cls(WorldAdmin(url, admin_secrets, token_ref=ADMIN_TOKEN_REF))

    @classmethod
    def from_file(cls, url: str, admin_secrets_file: Path) -> "AdminWorldClient":
        return cls.connect(url, DevFileSecretsProvider(admin_secrets_file))

    async def inject(
        self, tenant: str, source_id: str, events: Sequence[Mapping[str, JsonValue]]
    ) -> None:
        parsed = _EVENTS.validate_python(list(events))
        await self.admin.inject(
            tenant,
            [
                InjectEvent(
                    product=source_id,
                    kind=event.kind,
                    payload=dict(event.payload),
                    at=event.occurred_at,
                    event_id=event.id,
                    entity_ids=list(event.entity_ids),
                )
                for event in parsed
            ],
        )
