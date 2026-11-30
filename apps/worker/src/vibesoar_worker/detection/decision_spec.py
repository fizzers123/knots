"""KNOTS Simple Detection's decision spec (SM-013): discovered by ``flows.decisions``.

- **Default (S4):** the packaged rules (``rules/*.yaml``) through the Sigma-style runner,
  the same rules and the same subset the shipped flow ``flows/simple-detection`` has.
- **Catalog:** none. A detection carries a rule id, a severity, a plain-text title (made
  plain by the contract), entity refs and techniques; KNOTS turns it into an alert
  (``simple.alert_of``), with the entities limited to the input event's.
- **TEST pipeline:** two synthetic events, one each rule source kind fires on, one quiet.
"""

from vibesoar_contracts.flows import DecisionPoint
from vibesoar_worker.detection.simple import default_detections
from vibesoar_worker.flows.decisions import DecisionSpec, register
from vibesoar_worker.flows.records import JsonObject

SYNTHETIC_INPUTS: tuple[tuple[str, JsonObject], ...] = (
    (
        "signal:defender-endpoint:synthetic-motw",
        {
            "sourceId": "defender-endpoint",
            "kind": "device_event",
            "eventId": "synthetic-motw",
            "occurredAt": "2026-10-27T09:00:00+00:00",
            "entityRefs": ["device:synthetic-ws-01", "user:synthetic-user"],
            "payload": {
                "actionType": "FileCreated",
                "fileName": "synthetic-invoice.exe",
                "initiatingProcessFileName": "7zG.exe",
                "zoneIdentifierPropagated": False,
            },
        },
    ),
    (
        "signal:entra-id:synthetic-sign-in",
        {
            "sourceId": "entra-id",
            "kind": "risk_detection",
            "eventId": "synthetic-sign-in",
            "occurredAt": "2026-10-27T09:01:00+00:00",
            "entityRefs": ["user:synthetic-user"],
            "payload": {"riskLevelDuringSignIn": "low", "riskEventTypes": ["unfamiliarFeatures"]},
        },
    ),
)


def cti_parameters() -> JsonObject:
    """``cti_rule`` of the ``detection`` version in force (AN-032, ADR 0030 CT3): the CTI
    rule ``vs-cti-0001`` on or off and its ``high`` floor. Without a loaded version, or a
    version without ``cti.yaml`` (version 1), it is off."""
    from vibesoar_policy.config.detection.active import active_detection
    from vibesoar_policy.config.detection.compiled import NO_CTI

    loaded = active_detection()
    settings = loaded.cti_settings if loaded is not None else NO_CTI
    return {
        "cti_rule": {
            "enabled": settings.rule_enabled,
            "highFromConfidence": settings.high_from_confidence,
        }
    }


SPEC = DecisionSpec(
    point=DecisionPoint.DETECTION_RULES,
    default=default_detections,
    synthetic_inputs=SYNTHETIC_INPUTS,
    parameters=cti_parameters,
)


def register_spec() -> None:
    """Register (again) the spec: at import for discovery, and by ``DetectionService``, so a
    process that runs detection always has its default even if a registry was replaced
    after this module was first imported."""
    register(SPEC)


register_spec()
