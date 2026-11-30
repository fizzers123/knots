"""Microsoft Entra ID Protection risk detections (Microsoft Graph ``riskDetection``)."""

import re
from typing import ClassVar, Literal

from pydantic import AwareDatetime, Field, JsonValue

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_worker.detection.text import plain_text
from vibesoar_worker.signals.normalisers.base import (
    ExternalId,
    Payload,
    ProductNormaliser,
    ip_ref,
    refs,
    title,
    user_ref,
)

LEVELS = {"none": "informational", "low": "low", "medium": "medium", "high": "high"}
_WORDS = re.compile(r"(?<!^)(?=[A-Z])")


class RiskDetection(Payload):
    id: ExternalId
    risk_event_type: str = Field(alias="riskEventType", pattern=r"^[A-Za-z]{1,64}$")
    risk_level: Literal["none", "low", "medium", "high", "hidden"] = Field(alias="riskLevel")
    detected_date_time: AwareDatetime = Field(alias="detectedDateTime")
    user_principal_name: str = Field(alias="userPrincipalName", min_length=3, max_length=320)
    ip_address: str | None = Field(default=None, alias="ipAddress", max_length=64)


class EntraProtectionNormaliser(ProductNormaliser[RiskDetection]):
    source_id: ClassVar[str] = "entra-id-protection"
    payload_model = RiskDetection
    kinds: ClassVar[frozenset[str]] = frozenset({"alert"})

    def record(self, payload: RiskDetection, event: ConnectorEvent) -> dict[str, JsonValue]:
        """A ``hidden`` risk level means Entra does not disclose it: treated as medium."""
        severity = LEVELS.get(payload.risk_level, "medium")
        what = _WORDS.sub(" ", payload.risk_event_type).lower()
        user = user_ref(payload.user_principal_name)
        who = f"for {user.split(':', 1)[1]}" if user else ""
        return {
            "externalId": payload.id,
            "kind": "alert",
            "severity": severity,
            "title": title("Risky sign-in:", plain_text(what, 80), who),
            "observedAt": payload.detected_date_time.isoformat(),
            "entityRefs": list(refs(user, ip_ref(payload.ip_address))),
            "category": "identity-risk",
        }
