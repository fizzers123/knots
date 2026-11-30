"""FortiAnalyzer log records. ``alerttime`` is epoch seconds; traffic logs are events,
IPS, antivirus and anomaly logs are alerts."""

from datetime import UTC, datetime
from typing import ClassVar, Literal

from pydantic import Field, JsonValue

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_worker.signals.normalisers.base import (
    ExternalId,
    Payload,
    ProductNormaliser,
    ip_ref,
    refs,
    title,
    user_ref,
)

SEVERITIES = {
    "info": "informational",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
EPOCH_2000 = 946_684_800
EPOCH_2100 = 4_102_444_800


class FortiLog(Payload):
    alertid: ExternalId
    alerttime: int = Field(ge=EPOCH_2000, lt=EPOCH_2100)
    logtype: Literal["traffic", "ips", "virus", "anomaly"]
    severity: Literal["info", "low", "medium", "high", "critical"]
    attack: str = Field(default="", max_length=300)
    devname: str = Field(default="", max_length=64)
    srcip: str | None = Field(default=None, max_length=64)
    dstip: str | None = Field(default=None, max_length=64)
    user: str | None = Field(default=None, max_length=256)


class FortiAnalyzerNormaliser(ProductNormaliser[FortiLog]):
    source_id: ClassVar[str] = "fortianalyzer"
    payload_model = FortiLog
    kinds: ClassVar[frozenset[str]] = frozenset({"alert", "event"})

    def record(self, payload: FortiLog, event: ConnectorEvent) -> dict[str, JsonValue]:
        source = ip_ref(payload.srcip)
        name = payload.attack or payload.logtype
        origin = f"from {source.split(':', 1)[1]}" if source else ""
        return {
            "externalId": payload.alertid,
            "kind": "event" if payload.logtype == "traffic" else "alert",
            "severity": SEVERITIES[payload.severity],
            "title": title(name, origin, f"({payload.logtype})"),
            "observedAt": datetime.fromtimestamp(payload.alerttime, tz=UTC).isoformat(),
            "entityRefs": list(refs(source, ip_ref(payload.dstip), user_ref(payload.user))),
            "category": f"network-{payload.logtype}",
        }
