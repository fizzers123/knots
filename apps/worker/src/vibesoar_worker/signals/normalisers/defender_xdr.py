"""Microsoft Defender XDR alerts (Microsoft Graph ``security/alerts_v2``)."""

from typing import ClassVar, Literal

from pydantic import AwareDatetime, Field, JsonValue

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_worker.signals.normalisers.base import (
    ExternalId,
    Payload,
    ProductNormaliser,
    device_ref,
    ip_ref,
    refs,
    slug,
    techniques,
    title,
    user_ref,
)

DEVICE = "#microsoft.graph.security.deviceEvidence"
USER = "#microsoft.graph.security.userEvidence"
IP = "#microsoft.graph.security.ipEvidence"


class UserAccount(Payload):
    account_name: str | None = Field(default=None, alias="accountName", max_length=256)
    domain_name: str | None = Field(default=None, alias="domainName", max_length=64)
    user_principal_name: str | None = Field(default=None, alias="userPrincipalName", max_length=320)

    def ref(self) -> str | None:
        if self.user_principal_name:
            return user_ref(self.user_principal_name)
        if self.domain_name and self.account_name:
            return user_ref(f"{self.domain_name}\\{self.account_name}")
        return None


class Evidence(Payload):
    odata_type: str = Field(alias="@odata.type", max_length=200)
    device_dns_name: str | None = Field(default=None, alias="deviceDnsName", max_length=256)
    user_account: UserAccount | None = Field(default=None, alias="userAccount")
    ip_address: str | None = Field(default=None, alias="ipAddress", max_length=64)


class XdrAlert(Payload):
    id: ExternalId
    title: str = Field(min_length=1, max_length=500)
    severity: Literal["informational", "low", "medium", "high", "critical"]
    category: str | None = Field(default=None, max_length=100)
    first_activity_date_time: AwareDatetime = Field(alias="firstActivityDateTime")
    mitre_techniques: list[str] = Field(
        default_factory=list, alias="mitreTechniques", max_length=50
    )
    evidence: list[Evidence] = Field(default_factory=list, max_length=100)


class DefenderXdrNormaliser(ProductNormaliser[XdrAlert]):
    source_id: ClassVar[str] = "defender-xdr"
    payload_model = XdrAlert
    kinds: ClassVar[frozenset[str]] = frozenset({"alert"})

    def record(self, payload: XdrAlert, event: ConnectorEvent) -> dict[str, JsonValue]:
        found: list[str | None] = []
        for item in payload.evidence:
            if item.odata_type == DEVICE:
                found.append(device_ref(item.device_dns_name))
            elif item.odata_type == USER and item.user_account is not None:
                found.append(item.user_account.ref())
            elif item.odata_type == IP:
                found.append(ip_ref(item.ip_address))
        entity_refs = refs(*found)
        device = next((r for r in entity_refs if r.startswith("device:")), None)
        on = f"on {device.split(':', 1)[1].upper()}" if device else ""
        return {
            "externalId": payload.id,
            "kind": "alert",
            "severity": payload.severity,
            "title": title(payload.title, on),
            "observedAt": payload.first_activity_date_time.isoformat(),
            "entityRefs": list(entity_refs),
            "category": slug(payload.category),
            "techniques": list(techniques(payload.mitre_techniques)),
        }
