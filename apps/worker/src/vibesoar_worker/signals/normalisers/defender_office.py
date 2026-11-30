"""Microsoft Defender for Office 365 alerts (Office 365 management activity records).

The management activity API writes UTC timestamps without a zone designator; a naive
time is read as UTC, an explicit offset is kept.
"""

from datetime import UTC, datetime
from typing import ClassVar, Literal

from pydantic import Field, JsonValue

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_worker.signals.normalisers.base import (
    ExternalId,
    Payload,
    ProductNormaliser,
    domain_ref,
    mail_ref,
    refs,
    title,
    user_ref,
)


class AlertData(Payload):
    recipient: str | None = Field(default=None, max_length=320)
    sender: str | None = Field(default=None, max_length=320)
    network_message_id: str | None = Field(default=None, alias="networkMessageId", max_length=64)


class OfficeAlert(Payload):
    alert_id: ExternalId = Field(alias="AlertId")
    name: str = Field(alias="Name", min_length=1, max_length=500)
    severity: Literal["Informational", "Low", "Medium", "High"] = Field(alias="Severity")
    alert_time: datetime = Field(alias="AlertTime")
    data: AlertData = Field(default_factory=AlertData, alias="Data")


class DefenderOfficeNormaliser(ProductNormaliser[OfficeAlert]):
    source_id: ClassVar[str] = "defender-office"
    payload_model = OfficeAlert
    kinds: ClassVar[frozenset[str]] = frozenset({"alert"})

    def record(self, payload: OfficeAlert, event: ConnectorEvent) -> dict[str, JsonValue]:
        observed = payload.alert_time
        if observed.tzinfo is None:
            observed = observed.replace(tzinfo=UTC)
        data = payload.data
        return {
            "externalId": payload.alert_id,
            "kind": "alert",
            "severity": payload.severity.lower(),
            "title": title(payload.name),
            "observedAt": observed.isoformat(),
            "entityRefs": list(
                refs(
                    user_ref(data.recipient),
                    mail_ref(data.network_message_id),
                    domain_ref(data.sender),
                )
            ),
            "category": "threatmanagement",
        }
