"""``getSourceConnection``: how the broker reaches a source's instance (ADR 0021 section 8).

Platform admins only (``access.require_connection``). The instance comes from the API's
instance resolver (``vibesoar_api.connector_runtime.instances``, ADR 0018 K9), the slot
from the source's definition (``auth.slot``). The answer names the base URL (scheme, host,
port and path, never a user, a password, a query or a fragment), the egress entries the
broker connects to (``host:port``), the slot names and whether the instance maps each of
them. **Never** the secret, never the reference a slot maps to, never a rendered request
path: the secrets provider is not asked at all (NFR-08).
"""

import re
from typing import Final
from urllib.parse import urlsplit

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.capabilities import legacy
from vibesoar_api.capabilities.service import source_info
from vibesoar_api.connector_runtime.instances import (
    CodeConnectorError,
    InstanceSettings,
    resolve_instance,
)
from vibesoar_api.kernel.errors import ApiError
from vibesoar_connector_sdk.broker import ConnectorInstance
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.connector_content import CODE_CONNECTORS
from vibesoar_contracts.enums import Capability, ErrorCode
from vibesoar_contracts.ids import SLUG_PATTERN
from vibesoar_contracts.notebooks import SlotStatus, SourceConnection

DEFAULT_PORTS: Final = {"http": 80, "https": 443}
TENANT: Final = "tenant"


def not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Source not found")


def egress_entry(url: str) -> str | None:
    """``host:port`` of ``url``, or ``None`` when it has no usable host."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port or DEFAULT_PORTS.get(parts.scheme)
    except ValueError:
        return None
    if not host or port is None:
        return None
    return f"{host}:{port}"


def _instance(source_id: str) -> ConnectorInstance | None:
    try:
        return resolve_instance(source_id, base_url=InstanceSettings().mock_world_url)
    except (CodeConnectorError, ValueError):
        return None


def _instance_id(instance: ConnectorInstance | None) -> str | None:
    tenant = None if instance is None else instance.attributes.get(TENANT)
    return tenant if tenant is not None and re.fullmatch(SLUG_PATTERN, tenant) else None


async def get_connection(
    session: AsyncSession, capability: Capability, source_id: str
) -> SourceConnection:
    """The connection of one home source of ``capability``. A base URL the contract
    refuses (a user, a query, a fragment) is not shown: no URL, no TLS, no egress."""
    contract = CAPABILITY_CONTRACTS.get(capability)
    if (
        contract is None
        or source_id not in contract.home_sources
        or source_id in CODE_CONNECTORS
        or legacy.home_of(source_id) is not capability
    ):
        raise not_found()
    info = await source_info(session, source_id)
    if info.compiled is None:
        raise not_found()
    instance = _instance(source_id)
    base_url = None if instance is None else instance.base_url.rstrip("/") or None
    egress: list[str] = []
    if instance is not None:
        urls = [instance.base_url]
        if instance.oauth is not None:
            urls.append(instance.oauth.token_url)
        egress = list(dict.fromkeys(e for e in map(egress_entry, urls) if e is not None))
    slot = info.compiled.auth.slot
    mapped = instance is not None and slot in instance.secret_refs
    answer = {
        "source_id": source_id,
        "capability": capability,
        "product": info.compiled.product[:100],
        "instance_id": _instance_id(instance),
        "egress": egress,
        "slots": [SlotStatus(slot=slot, configured=mapped)],
        "enabled": instance is not None and instance.enabled and not info.stopped,
        "stopped": info.stopped,
    }
    tls = base_url is not None and base_url.startswith("https://")
    try:
        return SourceConnection.model_validate({**answer, "base_url": base_url, "tls": tls})
    except ValidationError:
        return SourceConnection.model_validate(
            {**answer, "base_url": None, "tls": False, "egress": []}
        )


__all__ = ["egress_entry", "get_connection"]
