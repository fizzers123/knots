"""Valid and invalid examples of the CTI models (ADR 0030, AN-030), merged into
``fixtures.VALID`` and ``fixtures.INVALID``.

Fictional and coherent with ``SEC-INC-48213``: the C2 ``203.0.113.47``, the stealer's
domain ``update-check.example``, the 7-Zip report (CVE-2025-0411), the mock instance
``cti-mock`` and its collections. Every STIX id here is made up.
"""

from vibesoar_contracts import cti, silver
from vibesoar_contracts.base import ContractModel, JsonValue

type Json = dict[str, JsonValue]

T_VALID_FROM = "2026-10-20T00:00:00Z"
T_MODIFIED = "2026-10-27T08:15:00Z"
T_CHECKED = "2026-10-28T09:30:00Z"
INDICATOR_C2 = "indicator--3f1c2b7e-8d4a-4e6b-9a1f-2c5d7e9b0a41"
INDICATOR_C2_ORIGINAL = "indicator--7a0e4c19-5b3d-4f2a-8c6e-1d9b3a5f7e20"
INDICATOR_SIGMA = "indicator--b2d4f6a8-1c3e-4a5b-9d7f-0e2c4a6b8d10"
REPORT_7ZIP = "report--5c7e9a1b-3d5f-4b7d-8f1a-2c4e6a8b0d32"
PRODUCER = "identity--9e1b3d5f-7a9c-4e1b-8d3f-5a7c9e1b3d54"
BANK_IDENTITY = "identity--0f2a4c6e-8b1d-4f3a-9c5e-7b9d1f3a5c76"
SIGHTING = "sighting--4d6f8a0c-2e4b-5d6f-8a0c-2e4b6d8f0a98"
STATEMENT_MARKING = "marking-definition--1a3c5e7b-9d2f-4a6c-8e0b-3d5f7a9c1e43"
SHA = "a" * 64
AMBER_REFS: list[JsonValue] = list(cti.outgoing_marking_refs(cti.Tlp.AMBER))

TLP_MARKING: Json = {
    "id": cti.TLP_2_IDS[cti.Tlp.AMBER],
    "tlp": "amber",
    "scheme": "tlp_2",
}
PUBLISH_RESULT: Json = {
    "instanceId": "cti-mock",
    "collectionId": "knots-sightings",
    "objectIds": [SIGHTING, BANK_IDENTITY],
    "httpStatus": 202,
    "statusId": "2d086da7-4bdc-4f91-900e-d77486753710",
    "status": "complete",
    "successCount": 2,
    "failureCount": 0,
    "pendingCount": 0,
    "servedId": SIGHTING,
    "markingConfirmed": True,
    "outcome": "published",
    "checkedAt": T_CHECKED,
}
ADVISORY_SOURCE: Json = {
    "kind": "cti",
    "connectorId": "taxii-cti",
    "instanceId": "cti-mock",
    "collectionId": "advisories",
    "collectionTitle": "Sector advisories",
    "stixId": REPORT_7ZIP,
    "version": T_MODIFIED,
    "producerId": PRODUCER,
    "producerName": "Sector CERT (fictional)",
}
SIGHTING_PREVIEW_REQUEST: Json = {"instanceId": "cti-mock", "indicatorId": INDICATOR_C2}
SIGHTING_ENVELOPE: Json = {
    "objects": [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": BANK_IDENTITY,
            "name": "Example Privatbank AG",
            "identity_class": "organization",
            "created": "2026-01-01T00:00:00.000Z",
            "modified": "2026-01-01T00:00:00.000Z",
        },
        {
            "type": "sighting",
            "spec_version": "2.1",
            "id": SIGHTING,
            "created": "2026-10-28T09:30:00.000Z",
            "modified": "2026-10-28T09:30:00.000Z",
            "sighting_of_ref": INDICATOR_C2,
            "created_by_ref": BANK_IDENTITY,
            "where_sighted_refs": [BANK_IDENTITY],
            "count": 3,
            "first_seen": "2026-10-27T07:41:00.000Z",
            "last_seen": "2026-10-27T07:44:00.000Z",
            "object_marking_refs": AMBER_REFS,
        },
    ]
}
SIGHTING_PREVIEW: Json = {
    "ticketId": "SEC-INC-48213",
    "instanceId": "cti-mock",
    "collectionId": "knots-sightings",
    "indicatorId": INDICATOR_C2,
    "sightingId": SIGHTING,
    "tlp": "amber",
    "markingRefs": AMBER_REFS,
    "count": 3,
    "firstSeen": "2026-10-27T07:41:00Z",
    "lastSeen": "2026-10-27T07:44:00Z",
    "envelope": SIGHTING_ENVELOPE,
    "envelopeSha256": "b" * 64,
}
SIGHTING_REQUEST: Json = {
    "instanceId": "cti-mock",
    "indicatorId": INDICATOR_C2,
    "envelopeSha256": "b" * 64,
    "justification": "C2 of SEC-INC-48213 seen at the proxy",
    "confirm": True,
}

INDICATOR_VALUE: Json = {
    "kind": "ipv4-addr",
    "value": "203.0.113.47",
    "entityId": "ip:203.0.113.47",
}
INDICATOR: Json = {
    "sourceId": "taxii-cti",
    "instanceId": "cti-mock",
    "collectionId": "indicators",
    "stixId": INDICATOR_C2,
    "originalIds": [INDICATOR_C2_ORIGINAL],
    "version": T_MODIFIED,
    "created": T_VALID_FROM,
    "name": "Credential stealer C2",
    "pattern": "[ipv4-addr:value = '203.0.113.47']",
    "patternType": "stix",
    "matchable": True,
    "values": [INDICATOR_VALUE],
    "indicatorTypes": ["malicious-activity"],
    "tlp": "amber",
    "classification": "confidential",
    "otherMarkingRefs": [STATEMENT_MARKING],
    "confidence": 85,
    "validFrom": T_VALID_FROM,
    "validUntil": "2027-01-20T00:00:00Z",
    "producerId": PRODUCER,
    "producerName": "Sector CERT (fictional)",
    "relatedRefs": [REPORT_7ZIP],
}
SIGMA_INDICATOR: Json = {
    "sourceId": "taxii-cti",
    "instanceId": "cti-mock",
    "collectionId": "indicators",
    "stixId": INDICATOR_SIGMA,
    "version": T_MODIFIED,
    "pattern": "title: Suspicious 7-Zip child process",
    "patternType": "sigma",
    "matchable": False,
    "notMatchableReason": "pattern_type_not_stix",
    "classification": "confidential",
    "validFrom": T_VALID_FROM,
}
REPORT: Json = {
    "sourceId": "taxii-cti",
    "instanceId": "cti-mock",
    "collectionId": "advisories",
    "advisories": True,
    "stixId": REPORT_7ZIP,
    "version": T_MODIFIED,
    "name": "7-Zip Mark-of-the-Web bypass used in phishing ZIPs",
    "description": "Archives that bypass Mark-of-the-Web in 7-Zip before 24.09.",
    "published": T_MODIFIED,
    "reportTypes": ["threat-report"],
    "objectRefs": [INDICATOR_C2, "vulnerability--6e8a0c2e-4b6d-4f8a-9c2e-4b6d8f0a2c65"],
    "cveIds": ["CVE-2025-0411"],
    "software": [{"name": "7-zip", "version": "24.08"}],
    "tlp": "green",
    "classification": "internal",
    "confidence": 90,
    "producerId": PRODUCER,
}

RUN_COUNTS: Json = {
    "finishedAt": T_CHECKED,
    "read": 14,
    "accepted": 9,
    "context": 2,
    "refused": {"tlp_red_refused": 1, "not_read": 2},
}
READ_COLLECTION: Json = {
    "collectionId": "ebc76be2-9180-5b2d-810d-269de39a3b17",
    "directions": ["read"],
    "advisories": True,
    "lastRun": None,
}
PUBLISH_COLLECTION: Json = {
    "collectionId": "f2f265ab-38aa-5470-bad4-875f14209a37",
    "directions": ["publish"],
    "advisories": False,
    "lastRun": None,
}
CTI_INSTANCE: Json = {
    "instanceId": "cti-mock",
    "connectorId": "taxii-cti",
    "enabled": True,
    "stopped": False,
    "publishWriter": True,
    "collections": [READ_COLLECTION, PUBLISH_COLLECTION],
}

PUBLISH_RESULT_WITHOUT_HTTP_STATUS: Json = {**PUBLISH_RESULT, "httpStatus": None}
"""The broker does not expose the platform's HTTP status (AN-034)."""

CTI_VALID: dict[type[ContractModel], list[Json]] = {
    cti.CtiRunCounts: [
        RUN_COUNTS,
        {**RUN_COUNTS, "read": 9, "context": 0, "refused": {}},
        {**RUN_COUNTS, "read": 20, "failed": "silver_failed"},
        {**RUN_COUNTS, "read": 0, "accepted": 0, "context": 0, "refused": {}, "failed": "x"},
    ],
    cti.CtiCollection: [
        READ_COLLECTION,
        PUBLISH_COLLECTION,
        {**READ_COLLECTION, "directions": ["read", "publish"], "lastRun": RUN_COUNTS},
    ],
    cti.CtiInstanceStatus: [
        CTI_INSTANCE,
        {**CTI_INSTANCE, "enabled": False, "stopped": True, "publishWriter": False},
        {**CTI_INSTANCE, "collections": []},
    ],
    cti.TlpMarking: [
        TLP_MARKING,
        {"id": cti.OPENCTI_AMBER_STRICT, "tlp": "amber_strict", "scheme": "opencti"},
    ],
    cti.CtiPublishResult: [
        PUBLISH_RESULT,
        {
            **PUBLISH_RESULT,
            "httpStatus": 200,
            "servedId": "sighting--8a0c2e4b-6d8f-5a0c-9e4b-6d8f0a2c4e17",
        },
        {**PUBLISH_RESULT, "servedId": None, "markingConfirmed": False, "outcome": "not_confirmed"},
        {**PUBLISH_RESULT, "markingConfirmed": False, "outcome": "not_confirmed"},
        PUBLISH_RESULT_WITHOUT_HTTP_STATUS,
    ],
    cti.AdvisorySource: [ADVISORY_SOURCE, {**ADVISORY_SOURCE, "producerId": None}],
    cti.SightingPreviewRequest: [SIGHTING_PREVIEW_REQUEST],
    cti.SightingPreview: [
        SIGHTING_PREVIEW,
        {
            **SIGHTING_PREVIEW,
            "tlp": "clear",
            "markingRefs": list(cti.outgoing_marking_refs(cti.Tlp.CLEAR)),
        },
    ],
    cti.SightingRequest: [SIGHTING_REQUEST],
    silver.CtiIndicatorValue: [
        INDICATOR_VALUE,
        {
            "kind": "domain-name",
            "value": "update-check.example",
            "entityId": "domain:update-check.example",
        },
        {"kind": "sha256", "value": SHA, "entityId": f"file:{SHA}"},
        {
            "kind": "url",
            "value": "https://update-check.example/gate.php",
            "entityId": "domain:update-check.example",
        },
    ],
    silver.CtiIndicatorRecord: [
        INDICATOR,
        SIGMA_INDICATOR,
        {**INDICATOR, "revoked": True, "tlp": None, "classification": "internal"},
    ],
    silver.CtiSoftware: [{"name": "7-zip", "version": "24.08"}, {"name": "7-zip"}],
    silver.CtiReportRecord: [REPORT, {**REPORT, "tlp": "amber", "classification": "confidential"}],
}

CTI_INVALID: dict[type[ContractModel], list[Json]] = {
    cti.CtiRunCounts: [
        {**RUN_COUNTS, "read": 15},
        {**RUN_COUNTS, "refused": {"Not A Code": 2, "not_read": 1}},
        {**RUN_COUNTS, "accepted": -1},
        {**RUN_COUNTS, "read": 10, "context": 0, "refused": {"not_read": -1, "schema": 2}},
        {**RUN_COUNTS, "read": 13, "failed": "silver_failed"},
        {**RUN_COUNTS, "read": 20, "failed": "Server said: no"},
        {**RUN_COUNTS, "read": 20, "failed": ""},
    ],
    cti.CtiCollection: [
        {**READ_COLLECTION, "directions": []},
        {**READ_COLLECTION, "directions": ["read", "read"]},
        {**PUBLISH_COLLECTION, "advisories": True},
        {**PUBLISH_COLLECTION, "lastRun": RUN_COUNTS},
        {**READ_COLLECTION, "collectionId": "../etc"},
    ],
    cti.CtiInstanceStatus: [
        {**CTI_INSTANCE, "collections": [READ_COLLECTION, READ_COLLECTION]},
        {**CTI_INSTANCE, "stopped": True},
        {**CTI_INSTANCE, "instanceId": "CTI Mock"},
    ],
    cti.TlpMarking: [{**TLP_MARKING, "id": "tlp-amber"}, {**TLP_MARKING, "scheme": "tlp_3"}],
    cti.CtiPublishResult: [
        {**PUBLISH_RESULT, "httpStatus": 201},
        {**PUBLISH_RESULT, "markingConfirmed": False},
        {**PUBLISH_RESULT, "servedId": None},
        {**PUBLISH_RESULT, "status": "pending"},
        {**PUBLISH_RESULT, "servedId": INDICATOR_C2},
        {**PUBLISH_RESULT, "objectIds": [SIGHTING, SIGHTING]},
    ],
    cti.AdvisorySource: [
        {**ADVISORY_SOURCE, "stixId": INDICATOR_C2},
        {**ADVISORY_SOURCE, "producerId": REPORT_7ZIP},
        {**ADVISORY_SOURCE, "kind": "manual"},
        {**ADVISORY_SOURCE, "collectionId": "../etc"},
    ],
    cti.SightingPreviewRequest: [
        {**SIGHTING_PREVIEW_REQUEST, "indicatorId": REPORT_7ZIP},
        {"instanceId": "cti-mock"},
    ],
    cti.SightingPreview: [
        {**SIGHTING_PREVIEW, "tlp": "amber_strict"},
        {**SIGHTING_PREVIEW, "tlp": "red"},
        {**SIGHTING_PREVIEW, "markingRefs": [cti.TLP_2_IDS[cti.Tlp.AMBER]]},
        {**SIGHTING_PREVIEW, "sightingId": INDICATOR_C2},
        {**SIGHTING_PREVIEW, "lastSeen": "2026-10-27T07:40:00Z"},
    ],
    cti.SightingRequest: [
        {**SIGHTING_REQUEST, "confirm": False},
        {**SIGHTING_REQUEST, "justification": "short"},
        {**SIGHTING_REQUEST, "envelopeSha256": "B" * 64},
    ],
    silver.CtiIndicatorValue: [
        {**INDICATOR_VALUE, "entityId": "domain:203.0.113.47"},
        {"kind": "md5", "value": SHA, "entityId": f"file:{SHA}"},
        {"kind": "sha256", "value": "A" * 64, "entityId": f"file:{'A' * 64}"},
    ],
    silver.CtiIndicatorRecord: [
        {**INDICATOR, "tlp": "red"},
        {**INDICATOR, "classification": "internal"},
        {**INDICATOR, "notMatchableReason": "operator_not_supported"},
        {**INDICATOR, "values": []},
        {**SIGMA_INDICATOR, "matchable": True, "notMatchableReason": None},
        {**SIGMA_INDICATOR, "values": [INDICATOR_VALUE]},
        {**INDICATOR, "validUntil": T_VALID_FROM},
        {**INDICATOR, "stixId": REPORT_7ZIP},
        {**INDICATOR, "originalIds": [INDICATOR_C2]},
        {**INDICATOR, "producerId": REPORT_7ZIP},
        {**INDICATOR, "confidence": 101},
        {**INDICATOR, "otherMarkingRefs": [PRODUCER]},
    ],
    silver.CtiSoftware: [{"name": ""}],
    silver.CtiReportRecord: [
        {**REPORT, "tlp": "red"},
        {**REPORT, "tlp": "amber_strict"},
        {**REPORT, "cveIds": ["CVE-25-0411"]},
        {**REPORT, "stixId": INDICATOR_C2},
    ],
}
"""``CtiReportRecord`` with ``amber_strict`` and ``internal`` is refused: AMBER+STRICT is
at least ``confidential`` (CT4)."""
