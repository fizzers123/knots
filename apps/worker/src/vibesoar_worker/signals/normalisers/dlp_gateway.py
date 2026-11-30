"""The DLP gateway's incident export. Times are local with an offset
(``2026-10-27 08:12:33 +0100``), severity is 1 to 4. The export carries the number of
matches, never the matched content. Client data makes the signal ``cid``."""

from datetime import datetime
from typing import ClassVar, Literal

from pydantic import Field, JsonValue

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_worker.signals.normalisers.base import (
    ExternalId,
    Payload,
    ProductNormaliser,
    RejectedError,
    device_ref,
    refs,
    title,
    user_ref,
)

SEVERITIES = {1: "low", 2: "medium", 3: "high", 4: "critical"}


class DlpUser(Payload):
    login: str = Field(min_length=1, max_length=256)


class DlpIncident(Payload):
    incident_id: ExternalId
    detected_at: str = Field(min_length=19, max_length=40)
    policy_name: str = Field(min_length=1, max_length=200)
    action: Literal["logged", "justified", "quarantined", "blocked"]
    severity: Literal[1, 2, 3, 4]
    classification_tag: Literal["internal", "confidential", "client_data"] = "confidential"
    user: DlpUser | None = None
    device: str | None = Field(default=None, max_length=256)


class DlpGatewayNormaliser(ProductNormaliser[DlpIncident]):
    source_id: ClassVar[str] = "dlp-gateway"
    payload_model = DlpIncident
    kinds: ClassVar[frozenset[str]] = frozenset({"alert"})

    def record(self, payload: DlpIncident, event: ConnectorEvent) -> dict[str, JsonValue]:
        try:
            observed = datetime.strptime(payload.detected_at, "%Y-%m-%d %H:%M:%S %z")
        except ValueError:
            raise RejectedError("bad_time", "detected_at") from None
        cid = payload.classification_tag == "client_data"
        return {
            "externalId": payload.incident_id,
            "kind": "alert",
            "severity": SEVERITIES[payload.severity],
            "title": title(f"DLP {payload.action}:", payload.policy_name),
            "observedAt": observed.isoformat(),
            "entityRefs": list(
                refs(
                    user_ref(payload.user.login if payload.user else None),
                    device_ref(payload.device),
                )
            ),
            "classification": "cid" if cid else "confidential",
            "category": "data-loss",
        }
