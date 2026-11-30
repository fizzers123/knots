"""Security reports from the staff portal (KN-015). Every field is chosen from a catalog
in the portal; the employee's free-text description never reaches the signal."""

from typing import ClassVar, Literal

from pydantic import AwareDatetime, Field, JsonValue

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.ids import UserId
from vibesoar_worker.signals.normalisers.base import (
    Payload,
    ProductNormaliser,
    device_ref,
    refs,
    title,
    user_ref,
)

Category = Literal["phishing", "malware", "lost_device", "suspicious_call", "data_leak", "other"]
LABELS: dict[str, tuple[str, str]] = {
    "phishing": ("suspected phishing", "medium"),
    "malware": ("suspected malware", "high"),
    "lost_device": ("lost or stolen device", "medium"),
    "suspicious_call": ("suspicious phone call", "low"),
    "data_leak": ("possible data leak", "high"),
    "other": ("other security concern", "low"),
}


class PortalReport(Payload):
    report_id: str = Field(alias="reportId", pattern=r"^[0-9a-f-]{36}$")
    submitted_at: AwareDatetime = Field(alias="submittedAt")
    submitted_by: UserId = Field(alias="submittedBy")
    category: Category
    device_name: str | None = Field(default=None, alias="deviceName", max_length=64)


class PortalNormaliser(ProductNormaliser[PortalReport]):
    source_id: ClassVar[str] = "portal"
    payload_model = PortalReport
    kinds: ClassVar[frozenset[str]] = frozenset({"portal_report"})

    def record(self, payload: PortalReport, event: ConnectorEvent) -> dict[str, JsonValue]:
        label, severity = LABELS[payload.category]
        return {
            "externalId": payload.report_id,
            "kind": "portal_report",
            "severity": severity,
            "title": title("Security report:", label),
            "observedAt": payload.submitted_at.isoformat(),
            "entityRefs": list(
                refs(user_ref(payload.submitted_by, trusted=True), device_ref(payload.device_name))
            ),
            "category": f"portal-{payload.category.replace('_', '-')}",
        }
