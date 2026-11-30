"""Microsoft Sentinel ``SecurityAlert`` rows (Log Analytics query API).

``Entities`` and ``Techniques`` arrive as JSON *strings*, as Log Analytics returns them;
they are parsed here with a size limit and validated like the rest of the payload.
"""

import json
from typing import ClassVar, Literal

from pydantic import AwareDatetime, Field, JsonValue, TypeAdapter, ValidationError

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_worker.signals.normalisers.base import (
    ExternalId,
    Payload,
    ProductNormaliser,
    RejectedError,
    device_ref,
    error_fields,
    ip_ref,
    refs,
    slug,
    techniques,
    title,
    user_ref,
)

MAX_EMBEDDED_JSON = 32_768
SEVERITIES = {"Informational": "informational", "Low": "low", "Medium": "medium", "High": "high"}


class SentinelEntity(Payload):
    type: str = Field(alias="Type", max_length=50)
    name: str | None = Field(default=None, alias="Name", max_length=256)
    upn_suffix: str | None = Field(default=None, alias="UPNSuffix", max_length=253)
    nt_domain: str | None = Field(default=None, alias="NTDomain", max_length=64)
    host_name: str | None = Field(default=None, alias="HostName", max_length=256)
    address: str | None = Field(default=None, alias="Address", max_length=64)


_ENTITIES: TypeAdapter[list[SentinelEntity]] = TypeAdapter(
    list[SentinelEntity], config={"extra": "ignore"}
)
_TECHNIQUES: TypeAdapter[list[str]] = TypeAdapter(list[str])


class SentinelAlert(Payload):
    system_alert_id: ExternalId = Field(alias="SystemAlertId")
    alert_name: str = Field(alias="AlertName", min_length=1, max_length=500)
    alert_severity: Literal["Informational", "Low", "Medium", "High"] = Field(alias="AlertSeverity")
    start_time: AwareDatetime = Field(alias="StartTime")
    tactics: str | None = Field(default=None, alias="Tactics", max_length=500)
    techniques: str | None = Field(default=None, alias="Techniques", max_length=MAX_EMBEDDED_JSON)
    entities: str | None = Field(default=None, alias="Entities", max_length=MAX_EMBEDDED_JSON)


def _embedded[T](adapter: TypeAdapter[T], raw: str | None, name: str, empty: T) -> T:
    if raw is None or not raw.strip():
        return empty
    try:
        parsed: JsonValue = json.loads(raw)
        return adapter.validate_python(parsed)
    except (ValueError, ValidationError) as error:
        fields = error_fields(error) if isinstance(error, ValidationError) else []
        raise RejectedError("schema", name, *(f"{name}.{f}" for f in fields)) from None


class SentinelNormaliser(ProductNormaliser[SentinelAlert]):
    source_id: ClassVar[str] = "sentinel"
    payload_model = SentinelAlert
    kinds: ClassVar[frozenset[str]] = frozenset({"alert"})

    def record(self, payload: SentinelAlert, event: ConnectorEvent) -> dict[str, JsonValue]:
        entities = _embedded(_ENTITIES, payload.entities, "Entities", [])[:50]
        found: list[str | None] = []
        host = None
        for entity in entities:
            kind = entity.type.lower()
            if kind == "account" and entity.name:
                if entity.upn_suffix:
                    found.append(user_ref(f"{entity.name}@{entity.upn_suffix}"))
                elif entity.nt_domain:
                    found.append(user_ref(f"{entity.nt_domain}\\{entity.name}"))
            elif kind == "host":
                ref = device_ref(entity.host_name)
                host = host or ref
                found.append(ref)
            elif kind == "ip":
                found.append(ip_ref(entity.address))
        tactic = (payload.tactics or "").split(",")[0]
        named: list[str] = _embedded(_TECHNIQUES, payload.techniques, "Techniques", [])
        on = f"on {host.split(':', 1)[1].upper()}" if host else ""
        return {
            "externalId": payload.system_alert_id,
            "kind": "alert",
            "severity": SEVERITIES[payload.alert_severity],
            "title": title(payload.alert_name, on),
            "observedAt": payload.start_time.isoformat(),
            "entityRefs": list(refs(*found)),
            "category": slug(tactic),
            "techniques": list(techniques(named)),
        }
