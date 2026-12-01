"""Valid and invalid examples for every contract model, in their JSON form.

The same examples drive the Python schema tests, the TypeScript zod tests and the MSW
mock API, so all three agree. Demo data only: fictional names, ``.example`` domains,
documentation IP ranges (NFR-07).
"""

import json
import typing

from pydantic import BaseModel

from vibesoar_contracts import (
    access,
    actions,
    activity,
    approvals,
    audit,
    automations,
    breaches,
    capability_data,
    common,
    compliance,
    config,
    connector_content,
    content_tests,
    context,
    datasets,
    decisions,
    entities,
    firewall,
    flows,
    identity,
    inbox,
    inventory,
    lakehouse_hunts,
    layers,
    notebooks,
    org,
    platform,
    portal,
    roles,
    shifts,
    signals,
    silver,
    suppressions,
    tags,
    ticket_details,
    tickets,
    topology,
    ueba,
    workflows,
)
from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.demo_context import SEC_INC_48213_CONTEXT
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.fixtures_cti import ADVISORY_SOURCE, CTI_INVALID, CTI_VALID
from vibesoar_contracts.fixtures_insider import (
    INSIDER_INVALID,
    INSIDER_OPERATIONS,
    INSIDER_VALID,
)
from vibesoar_contracts.fixtures_lint import LINT_INVALID, LINT_OPERATIONS, LINT_VALID
from vibesoar_contracts.layers import MASKED as MASKED_VALUE
from vibesoar_contracts.masked import MASK_MARKER
from vibesoar_contracts.routes import ROUTES

type Json = dict[str, JsonValue]

T0 = "2026-10-27T07:42:00Z"
T1 = "2026-10-27T08:05:00Z"
T2 = "2026-10-27T09:30:00Z"
UUID_A = "6f1c2b0e-1d2a-4c3b-9e8f-0a1b2c3d4e5f"
UUID_B = "0b7e4d1a-5c2f-4e8a-b9d3-1f2e3d4c5b6a"
UUID_C = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"

USER: Json = {
    "id": "rkeller",
    "displayName": "R. Keller",
    "roles": ["analyst_l2"],
    "groupIds": ["soc-l2"],
}
SLA_CLOCK: Json = {"name": "containment", "dueAt": T1, "metAt": T0, "breached": False}
INCIDENT: Json = {
    "id": "SEC-INC-48213",
    "type": "incident",
    "title": "Malware contained on LAPTOP-ZH-0412",
    "descriptionMd": "Credential stealer reached C2 `203.0.113.47` through the proxy.",
    "descriptionHtml": "<p>Credential stealer reached C2 <code>203.0.113.47</code> through "
    "the proxy.</p>",
    "state": "contained",
    "priority": "high",
    "classification": "confidential",
    "cidFields": [],
    "assignmentGroupId": "soc-l2",
    "assigneeId": "rkeller",
    "requesterId": None,
    "parentId": None,
    "createdAt": T0,
    "updatedAt": T1,
    "slaPolicyId": "incident-high",
    "sla": [SLA_CLOCK],
}
FIREWALL_REQUEST: Json = {
    "id": "FW-REQ-31402",
    "type": "firewall_request",
    "title": "Finance clients to Srv-Finance SMB",
    "state": "closed",
    "priority": "medium",
    "classification": "internal",
    "assignmentGroupId": "network-security",
    "requesterId": "rhuber",
    "createdBy": "rhuber",
    "createdAt": "2022-03-14T10:00:00Z",
}
CID_INCIDENT: Json = {
    "id": "SEC-INC-47702",
    "type": "incident",
    "title": "Mail with client statement sent to wrong recipient",
    "descriptionMd": "Client details are in the restricted field.",
    "state": "resolved",
    "priority": "medium",
    "classification": "cid",
    "cidFields": ["descriptionMd"],
    "assignmentGroupId": "soc-l2",
    "createdAt": "2026-09-02T13:10:00Z",
}
SECURITY_REPORT: Json = {
    "id": "SEC-RPT-50120",
    "type": "security_report",
    "title": "Phishing mail reported by J. Meier",
    "state": "converted",
    "priority": "medium",
    "classification": "internal",
    "assignmentGroupId": "soc-l1",
    "requesterId": "jmeier",
    "createdBy": "jmeier",
    "createdAt": "2026-10-27T07:31:00Z",
    "updatedAt": T0,
    "closedAt": T0,
    "source": "portal",
    "watching": True,
}
FINDING: Json = {
    "id": "SEC-FND-50140",
    "type": "finding",
    "title": "Asset inventory incomplete (FINMA)",
    "state": "remediation",
    "priority": "high",
    "classification": "confidential",
    "assignmentGroupId": "vulnerability-management",
    "assigneeId": "avogel",
    "createdAt": "2026-09-15T09:00:00Z",
    "updatedAt": T1,
    "dueAt": "2027-03-31T17:00:00Z",
    "serviceIds": ["AA-1107", "AA-1042"],
}
APPROVAL_DONE: Json = {
    "id": UUID_A,
    "subjectType": "ticket",
    "subjectId": "FW-REQ-31402",
    "step": 1,
    "requestedBy": "rhuber",
    "approverGroupId": "network-security",
    "approverId": "msteiner",
    "decision": "approve",
    "note": "Finance staff only, until FSSO is live.",
    "decidedAt": "2022-03-15T09:00:00Z",
}
APPROVAL_PENDING: Json = {
    "id": UUID_B,
    "subjectType": "action_run",
    "subjectId": UUID_C,
    "step": 1,
    "requestedBy": "rkeller",
    "approverGroupId": "soc-leads",
}
DEVICE: Json = {
    "id": "device:laptop-zh-0412",
    "kind": "device",
    "displayName": "LAPTOP-ZH-0412",
    "attributes": {"os": "Windows 11", "isolated": True, "zone": "office-clients"},
    "sources": ["defender-endpoint", "fortinac"],
}
RULE: Json = {
    "id": "firewall_rule:fw-zh-01-88",
    "kind": "firewall_rule",
    "displayName": "Rule #88 Office-Clients to Srv-Finance SMB",
    "attributes": {"hits90d": 18233, "service": "SMB"},
    "sources": ["fortigate"],
}
EDGE: Json = {
    "from": "firewall_rule:fw-zh-01-88",
    "to": "zone:srv-finance",
    "kind": "allowed_by",
    "sources": ["fortigate"],
}
ACTIVITY_SYSTEM: Json = {
    "id": UUID_A,
    "ticketId": "SEC-INC-48213",
    "kind": "system",
    "actorId": "rkeller",
    "via": "identity",
    "textMd": "R. Keller ran Reset password and revoke sessions via Identity",
    "entityRef": "user:jmeier",
    "eventRef": "evt-0193",
    "classification": "internal",
    "containsCid": False,
    "createdAt": T1,
}
ACTIVITY_COMMENT: Json = {
    "id": UUID_B,
    "ticketId": "SEC-INC-48213",
    "kind": "comment",
    "actorId": "avogel",
    "textMd": "Rule #88 is wider than FW-REQ-31402 asked for. @rkeller please check.",
    "createdAt": T0,
}
ACTIVITY_REPLY: Json = {
    "id": UUID_C,
    "ticketId": "SEC-RPT-50120",
    "kind": "comment",
    "actorId": "rkeller",
    "textMd": "Thank you. The mail was malicious; we opened a case and blocked the sender.",
    "visibility": "requester",
    "createdAt": T1,
}
ACTION_DEFINITION: Json = {
    "id": "endpoint.isolate",
    "capability": "orchestration",
    "title": "Isolate device",
    "riskClass": "high",
    "paramsSchema": {
        "type": "object",
        "properties": {"deviceIds": {"type": "array", "items": {"type": "string"}}},
        "required": ["deviceIds"],
    },
    "supportsDryRun": True,
    "blastRadiusLimit": 5,
    "connectorId": "defender-endpoint",
}
ACTION_RUN: Json = {
    "id": UUID_C,
    "actionId": "endpoint.isolate",
    "ticketId": "SEC-INC-48213",
    "params": {"deviceIds": ["device:laptop-zh-0412"]},
    "dryRun": False,
    "targets": ["device:laptop-zh-0412"],
    "targetDetails": [
        {
            "entityId": "device:laptop-zh-0412",
            "kind": "device",
            "label": "LAPTOP-ZH-0412",
            "ownerName": "J. Meier",
        }
    ],
    "status": "succeeded",
    "requestedBy": "rkeller",
    "approvedBy": None,
    "idempotencyKey": "sec-inc-48213-isolate-1",
    "result": {"isolated": 1},
    "createdAt": T0,
    "finishedAt": T1,
}
ACCESS_SESSION: Json = {
    "id": UUID_A,
    "ticketId": "SEC-INC-48213",
    "targetEntityId": "device:fs-zh01",
    "role": "server-admin",
    "pamProvider": "cyberark",
    "account": "adm-rkeller",
    "method": "rdp_via_pam",
    "status": "active",
    "startedAt": T1,
    "expiresAt": T2,
    "recordingRef": "psm-rec-20261027-0001",
}
CONTEXT_SECTION: Json = {
    "kind": "endpoint",
    "status": "ok",
    "source": "defender-endpoint",
    "fetchedAt": T0,
    "data": {"isolated": True, "riskLevel": "high"},
}
CONTROL: Json = {
    "id": "nis2-21-2-b",
    "title": "Incident handling",
    "capabilities": ["detection", "orchestration", "ticketing"],
    "evidenceQueries": ["incidents-handled-90d"],
}
DORA: Json = {
    "id": "dora",
    "name": "DORA major ICT-related incident",
    "authority": "Competent authority of the EU subsidiary",
    "criteria": [{"id": "major", "description": "Classified as major under the RTS criteria."}],
    "deadlines": [
        {
            "id": "initial",
            "name": "Initial notification",
            "offsets": [
                {"anchor": "classified", "amount": 4, "unit": "hours"},
                {"anchor": "discovered", "amount": 24, "unit": "hours"},
            ],
        },
        {
            "id": "intermediate",
            "name": "Intermediate report",
            "offsets": [
                {
                    "anchor": "previous_submission",
                    "amount": 72,
                    "unit": "hours",
                    "submissionRef": "initial",
                }
            ],
        },
        {
            "id": "final",
            "name": "Final report",
            "offsets": [
                {
                    "anchor": "previous_submission",
                    "amount": 1,
                    "unit": "months",
                    "submissionRef": "intermediate",
                }
            ],
            "extendOverWeekends": True,
        },
    ],
}
FINMA: Json = {
    "id": "finma",
    "name": "FINMA Guidance 05/2020 cyber attack report",
    "authority": "FINMA",
    "criteria": [{"id": "material", "description": "Successful or partly successful attack."}],
    "deadlines": [
        {
            "id": "initial",
            "name": "Initial report",
            "offsets": [{"anchor": "discovered", "amount": 24, "unit": "hours"}],
        },
        {
            "id": "full",
            "name": "Full report",
            "offsets": [{"anchor": "discovered", "amount": 72, "unit": "hours"}],
        },
    ],
}
SUBMISSION: Json = {
    "id": UUID_B,
    "ruleId": "initial",
    "submittedAt": T2,
    "submittedBy": "rkeller",
    "authorityReference": "FINMA-2026-10-0042",
}
OBLIGATION: Json = {
    "ticketId": "SEC-INC-48213",
    "regimeId": "finma",
    "assessment": {
        "status": "applies",
        "criteriaMet": ["material"],
        "suggestion": {
            "applies": True,
            "criteriaMet": ["material"],
            "evidence": [{"label": "C2 connection", "ref": "ip:203.0.113.47"}],
        },
        "decidedBy": "rkeller",
        "decidedAt": T1,
        "rationale": "Credential stealer reached C2.",
    },
    "deadlines": [
        {"ruleId": "initial", "dueAt": "2026-10-28T07:42:00Z", "metAt": T2},
        {"ruleId": "full", "dueAt": "2026-10-30T07:42:00Z", "metAt": None},
    ],
    "submissions": [SUBMISSION],
}


UUID_ATT_IMAGE = "3c5e7a9b-1d2f-4a6c-8e0b-2d4f6a8c0e1b"
UUID_ATT_PDF = "5e7a9c1d-3f5b-4c8e-a0d2-4f6b8d0a2c3e"
UUID_ATT_TXT = "7a9c1e3f-5b7d-4e0a-b2c4-6d8f0b2d4e5f"
ATTACHMENT_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9aw"
    "AAAABJRU5ErkJggg=="
)
ATTACHMENT_LOG_B64 = (
    "MjAyNi0xMC0yN1QwNzo0MTo1OFogcHJveHkgQ09OTkVDVCAyMDMuMC4xMTMuNDc6NDQzIGJsb2NrZWQK"
)
"""A proxy log line: the C2 address of SEC-INC-48213 (documentation range)."""
SHA_PNG = "6b7fa434f92a8b80aab02d9bf1a12e49ffcae424e4013a1c4f68b67e3d2bbcd0"
SHA_PDF = "c35b21d6ca39aa7cc3b79a705d989f1a6e88b99ab43988d74048799e3db926a3"
SHA_EICAR = "fe796dcce928a3876beb11ba9d0df018f810cc4760289b92eb16e1430a9c44f0"
UPLOAD_SCREENSHOT: Json = {
    "fileName": "screenshot-2026-10-27-0805.png",
    "mediaType": "image/png",
    "contentBase64": ATTACHMENT_PNG_B64,
}
UPLOAD_LOG: Json = {"fileName": "proxy-0742.log", "contentBase64": ATTACHMENT_LOG_B64}
ATTACHMENT_IMAGE: Json = {
    "id": UUID_ATT_IMAGE,
    "ticketId": "SEC-INC-48213",
    "entryId": UUID_B,
    "fileName": "screenshot-2026-10-27-0805.png",
    "mediaType": "image/png",
    "kind": "image",
    "sizeBytes": 70,
    "sha256": SHA_PNG,
    "width": 1,
    "height": 1,
    "scanStatus": "not_needed",
    "createdBy": "avogel",
    "createdAt": T0,
}
ATTACHMENT_PDF: Json = {
    "id": UUID_ATT_PDF,
    "ticketId": "SEC-INC-48213",
    "entryId": UUID_B,
    "fileName": "defender-isolation-report.pdf",
    "mediaType": "application/pdf",
    "kind": "document",
    "sizeBytes": 48213,
    "sha256": SHA_PDF,
    "scanStatus": "clean",
    "createdBy": "avogel",
    "createdAt": T0,
}
ATTACHMENT_INFECTED: Json = {
    **ATTACHMENT_PDF,
    "id": UUID_ATT_TXT,
    "fileName": "eicar.txt",
    "mediaType": "text/plain",
    "sizeBytes": 68,
    "sha256": SHA_EICAR,
    "scanStatus": "infected",
    "scannerSignature": "Win.Test.EICAR_HDB-1",
}
ACTIVITY_COMMENT_WITH_FILES: Json = {
    **ACTIVITY_COMMENT,
    "textMd": "Isolation report attached. "
    "![Screenshot 08:05](attachment:screenshot-2026-10-27-0805.png)",
    "attachments": [ATTACHMENT_IMAGE, ATTACHMENT_PDF],
}

VALID: dict[type[ContractModel], list[Json]] = {
    common.ErrorResponse: [
        {"code": "not_found", "message": "Ticket not found"},
        {
            "code": "invalid_transition",
            "message": "Cannot move from contained to new",
            "details": {"allowedNextStates": ["eradication"]},
        },
    ],
    common.PageQuery: [{}, {"cursor": "abc", "limit": 200}],
    workflows.Transition: [{"fromState": "new", "toState": "in_progress"}],
    workflows.WorkflowDefinition: [w.model_dump(mode="json") for w in workflows.WORKFLOWS],
    tickets.SlaTarget: [{"name": "containment", "minutes": 60}],
    tickets.SlaPolicy: [
        {
            "id": "incident-high",
            "name": "Incident high",
            "priority": "high",
            "targets": [
                {"name": "containment", "minutes": 60},
                {"name": "analyst-review", "minutes": 240},
                {"name": "resolution", "minutes": 1440 * 3, "businessHours": True},
            ],
        }
    ],
    tickets.SlaClock: [SLA_CLOCK],
    tickets.Ticket: [INCIDENT, FIREWALL_REQUEST, CID_INCIDENT, SECURITY_REPORT, FINDING],
    tickets.TicketCreate: [
        {
            "type": "firewall_change",
            "title": "Narrow rule #88 to Finance clients",
            "priority": "high",
            "assignmentGroupId": "network-security",
            "parentId": "SEC-INC-48213",
        },
        {
            "type": "finding",
            "title": "PAM sessions not reviewed within 30 days",
            "priority": "medium",
            "assignmentGroupId": "identity-management",
            "dueAt": "2027-01-31T17:00:00Z",
            "serviceIds": ["AA-1210"],
        },
    ],
    tickets.TicketUpdate: [{}, {"priority": "critical"}],
    tickets.TicketQuery: [
        {},
        {"type": ["incident"], "assigneeId": "rkeller", "limit": 10},
        {
            "type": ["incident", "security_report"],
            "state": ["new", "triage"],
            "priority": ["high", "critical"],
            "classification": ["internal", "confidential"],
            "assignmentGroupId": ["soc-l1", "soc-l2"],
            "requesterId": "jmeier",
            "q": "LAPTOP-ZH",
            "createdFrom": "2026-10-01T00:00:00Z",
            "createdTo": T2,
            "status": "all",
            "involved": "me",
            "sort": "updatedAt",
            "order": "asc",
        },
    ],
    tickets.TransitionRequest: [{"toState": "eradication"}],
    tickets.AssignRequest: [{"assigneeId": "rkeller"}, {"assignmentGroupId": "soc-l1"}],
    tickets.TicketDecisionRequest: [{"decision": "approve", "noteMd": "Scope checked."}],
    tickets.InvalidTransitionDetails: [
        {"fromState": "contained", "toState": "new", "allowedNextStates": ["eradication"]}
    ],
    org.User: [USER],
    org.Session: [
        {"user": USER, "expiresAt": T2, "idleExpiresAt": T1, "stepUpAt": T0},
        {
            "user": USER,
            "expiresAt": T2,
            "idleExpiresAt": T1,
            "directReports": [{"id": "jmeier", "displayName": "Jana Meier"}],
        },
    ],
    org.UserSummary: [{"id": "rkeller", "displayName": "R. Keller"}],
    org.UserQuery: [{}, {"q": "kel", "groupId": "soc-l2", "cursor": "pfrei", "limit": 20}],
    org.AssignmentGroup: [
        {
            "id": "soc-l2",
            "name": "SOC L2",
            "capability": "detection",
            "topic": "detection_response",
            "members": ["rkeller"],
        },
        {
            "id": "vulnerability-management",
            "name": "Vulnerability Management",
            "capability": "ticketing",
            "topic": "exposure",
            "members": [],
        },
    ],
    org.StepProvider: [
        {"capability": "detection", "step": "detect", "provider": "defender-endpoint"},
        {"capability": "firewall_policy", "step": "act", "provider": "builtin"},
    ],
    entities.Entity: [DEVICE, RULE],
    entities.Edge: [EDGE],
    entities.Neighbourhood: [
        {"root": RULE["id"], "depth": 1, "entities": [RULE], "edges": [EDGE]},
    ],
    entities.NeighbourhoodQuery: [{}, {"depth": 2, "kinds": ["zone", "user"]}],
    entities.Provenance: [
        {
            "objectId": RULE["id"],
            "requestTicketId": "FW-REQ-31402",
            "businessOwnerId": "rhuber",
            "technicalOwnerGroupId": "network-security",
            "reason": "Finance staff need SMB to Srv-Finance. Opened to all clients until FSSO.",
            "approvals": [APPROVAL_DONE],
            "nextReviewAt": "2026-12-31T00:00:00Z",
        }
    ],
    approvals.Approval: [APPROVAL_DONE, APPROVAL_PENDING],
    approvals.ApprovalQuery: [{}, {"pending": False, "subjectType": "ticket"}],
    approvals.ApprovalDecisionRequest: [{"decision": "reject", "note": "Too broad."}],
    activity.ActivityEntry: [
        ACTIVITY_SYSTEM,
        ACTIVITY_COMMENT,
        ACTIVITY_REPLY,
        ACTIVITY_COMMENT_WITH_FILES,
    ],
    activity.ActivityQuery: [{}, {"filter": "comments"}],
    activity.CommentCreate: [
        {"textMd": "Isolation confirmed. Next: **reset password**."},
        {"textMd": "Thank you, we are looking into it.", "visibility": "requester"},
        {
            "textMd": "Proxy log attached. "
            "![Screenshot 08:05](attachment:screenshot-2026-10-27-0805.png)",
            "attachments": [UPLOAD_SCREENSHOT, UPLOAD_LOG],
        },
        {"textMd": "Nothing attached.", "attachments": []},
    ],
    activity.AttachmentUpload: [
        UPLOAD_SCREENSHOT,
        UPLOAD_LOG,
        {**UPLOAD_LOG, "fileName": "Bericht Zürich (v2).log", "mediaType": "text/x-log"},
    ],
    activity.CommentAttachment: [ATTACHMENT_IMAGE, ATTACHMENT_PDF, ATTACHMENT_INFECTED],
    activity.CommentUpdate: [{"textMd": "Isolation confirmed."}],
    activity.MarkdownPreviewRequest: [{"textMd": "See #88", "ticketId": "SEC-INC-48213"}],
    activity.MarkdownPreviewResponse: [{"html": '<p>See <a href="/rules/88">#88</a></p>'}],
    actions.ActionDefinition: [ACTION_DEFINITION],
    actions.ActionRunCreate: [
        {
            "actionId": "endpoint.isolate",
            "params": {"deviceIds": ["device:laptop-zh-0412"]},
            "dryRun": True,
            "idempotencyKey": "sec-inc-48213-isolate-1",
        }
    ],
    actions.ActionRun: [
        ACTION_RUN,
        {
            **ACTION_RUN,
            "plannedConnectorVersion": 1,
            "connectorVersion": 2,
            "implementation": "script",
        },
    ],
    access.AccessSession: [ACCESS_SESSION],
    access.AccessSessionCreate: [{"targetEntityId": "device:fs-zh01"}],
    access.AccessSessionExtend: [{"minutes": 30}],
    context.ContextSection: [
        CONTEXT_SECTION,
        {"kind": "vulnerabilities", "status": "degraded", "message": "Tenable unreachable"},
    ],
    platform.Queue: [
        {
            "id": "soc-l2",
            "name": "SOC L2",
            "kind": "group",
            "capability": "detection",
            "groupId": "soc-l2",
            "topic": "detection_response",
            "count": 7,
            "slaCounts": {"atRisk": 2, "breached": 1},
        },
        {"id": "mine", "name": "Assigned to me", "kind": "assigned_to_me", "count": 3},
        {"id": "involved", "name": "Involved", "kind": "involved", "count": 12},
        {"id": "requested-by-me", "name": "Requested by me", "kind": "requested_by_me", "count": 2},
        {"id": "watching", "name": "Watching", "kind": "watching", "count": 4},
    ],
    platform.SearchQuery: [{"q": "laptop-zh"}],
    platform.SearchResult: [
        {"kind": "entity", "id": "device:laptop-zh-0412", "title": "LAPTOP-ZH-0412"},
    ],
    platform.ConnectorStatus: [
        {
            "id": "tenable",
            "product": "Tenable",
            "capabilities": ["detection"],
            "state": "circuit_open",
            "checkedAt": T0,
            "message": "3 timeouts in 60 s",
        }
    ],
    compliance.Control: [CONTROL],
    compliance.ControlFramework: [
        {"id": "nis2-art21", "name": "NIS2 Article 21", "version": "2022", "controls": [CONTROL]}
    ],
    compliance.Criterion: [{"id": "material", "description": "Successful attack."}],
    compliance.DeadlineOffset: [{"anchor": "discovered", "amount": 24, "unit": "hours"}],
    compliance.DeadlineRule: [*typing.cast("list[Json]", DORA["deadlines"])],
    compliance.ReportingRegime: [FINMA, DORA],
    compliance.EvidenceLink: [{"label": "C2 connection", "ref": "ip:203.0.113.47"}],
    compliance.AssessmentSuggestion: [{"applies": False, "criteriaMet": []}],
    compliance.Assessment: [{"status": "pending"}],
    compliance.ComputedDeadline: [{"ruleId": "intermediate", "dueAt": None}],
    compliance.Submission: [SUBMISSION],
    compliance.ReportingObligation: [OBLIGATION],
    compliance.AssessmentDecision: [
        {"applies": True, "criteriaMet": ["material"], "rationale": "C2 reached."}
    ],
    compliance.ReportDraft: [
        {
            "ruleId": "initial",
            "textMd": "## Initial report\n\nIOC: 203.0.113.47",
            "cidRemoved": True,
        }
    ],
    compliance.ReportDraftRequest: [{"ruleId": "initial"}],
    compliance.SubmissionCreate: [
        {"ruleId": "initial", "submittedAt": T2, "authorityReference": "FINMA-2026-10-0042"}
    ],
    compliance.DeadlineOverviewItem: [
        {
            "ticketId": "SEC-INC-48213",
            "regimeId": "finma",
            "ruleId": "full",
            "dueAt": "2026-10-30T07:42:00Z",
        }
    ],
}


RULE_88 = "firewall_rule:fw-zh-01-88"
OFFICE_NET: Json = {"name": "Office-Clients-Net", "network": "192.0.2.0/24"}
FINANCE_CLIENTS: Json = {"name": "Finance-Clients", "network": "192.0.2.64/27"}
SRV_FINANCE: Json = {"name": "Srv-Finance-Net", "network": "198.51.100.0/26"}
RULE_SNAPSHOT: Json = {
    "policyId": 88,
    "name": "Office-Clients to Srv-Finance SMB",
    "sourceZoneId": "zone:office-clients",
    "destinationZoneId": "zone:srv-finance",
    "sourceAddresses": [OFFICE_NET],
    "destinationAddresses": [SRV_FINANCE],
    "services": ["SMB"],
    "ports": [445],
    "action": "accept",
    "enabled": True,
}
RULE_PROVENANCE: Json = {
    "requestTicketId": "FW-REQ-31402",
    "businessOwnerId": "rhuber",
    "technicalOwnerGroupId": "network-security",
    "reason": "Finance staff need SMB to Srv-Finance. Opened to all clients until FSSO.",
    "nextReviewAt": "2026-12-31T00:00:00Z",
}
FIREWALL_RULE: Json = {
    "id": RULE_88,
    "firewall": "fw-zh-01",
    "displayName": "Rule #88 Office-Clients to Srv-Finance SMB",
    "rule": RULE_SNAPSHOT,
    "hitCount": 18234,
    "hits90d": 4120,
    "lastHitAt": T0,
    "orphaned": False,
    "provenance": RULE_PROVENANCE,
    "openTicketIds": ["FW-CHG-48231"],
}
USAGE: Json = {
    "windowDays": 90,
    "complete": True,
    "hits": 4120,
    "lastHitAt": T0,
    "affectedFlows": 12,
    "affectedSources": ["192.0.2.17"],
}
RISK_FINDING: Json = {
    "kind": "blocks_traffic",
    "severity": "warning",
    "ruleId": RULE_88,
    "message": "12 flows from non-Finance clients would no longer be allowed.",
}
RISK: Json = {"riskClass": "high", "checkedAt": T1, "findings": [RISK_FINDING], "usage": USAGE}
PUSH_STEP: Json = {"actionId": "firewall.update_policy", "message": "Policy 88 updated."}
PUSH_RECORD: Json = {
    "actionRunId": UUID_C,
    "status": "succeeded",
    "pushedBy": "msteiner",
    "pushedAt": T2,
    "steps": [PUSH_STEP],
}
VERIFICATION_CHECK: Json = {"name": "sources", "passed": True, "message": "Finance-Clients only."}
VERIFICATION: Json = {
    "status": "passed",
    "verifiedBy": "msteiner",
    "verifiedAt": T2,
    "checks": [VERIFICATION_CHECK],
}
NARROWED: Json = {**RULE_SNAPSHOT, "sourceAddresses": [FINANCE_CLIENTS]}
FIREWALL_CHANGE: Json = {
    "ticketId": "FW-CHG-48231",
    "state": "waiting_for_approval",
    "ruleId": RULE_88,
    "kind": "narrow",
    "reasonMd": "Credential stealer on LAPTOP-ZH-0412 could reach Srv-Finance over SMB.",
    "sourceTicketId": "SEC-INC-48213",
    "requestTicketId": "FW-REQ-31402",
    "linkedTicketIds": ["SEC-INC-48213", "FW-REQ-31402"],
    "requestedBy": "rkeller",
    "businessOwnerId": "rhuber",
    "current": RULE_SNAPSHOT,
    "proposed": NARROWED,
    "risk": RISK,
    "push": None,
    "verification": None,
    "createdAt": T1,
}
FIREWALL_CHANGE_CREATE: Json = {
    "sourceTicketId": "SEC-INC-48213",
    "ruleId": RULE_88,
    "kind": "narrow",
    "reasonMd": "Limit rule #88 to Finance clients.",
    "sourceAddresses": [FINANCE_CLIENTS],
}
PATH_BEFORE: Json = {
    "reachable": True,
    "ruleId": RULE_88,
    "action": "accept",
    "matchingRuleIds": [RULE_88],
}
PREVIEW_PATH: Json = {
    "sourceIp": "192.0.2.1",
    "destinationIp": "198.51.100.1",
    "port": 445,
    "kept": False,
    "before": PATH_BEFORE,
    "after": {"reachable": False, "ruleId": None, "action": None, "matchingRuleIds": []},
}
TOUCHED_RULE: Json = {
    "ruleId": RULE_88,
    "displayName": "Rule #88 Office-Clients to Srv-Finance SMB",
    "policyId": 88,
    "action": "accept",
    "enabled": True,
    "orphaned": False,
    "provenance": RULE_PROVENANCE,
}
FIREWALL_CHANGE_PREVIEW: Json = {
    "ruleId": RULE_88,
    "kind": "narrow",
    "current": RULE_SNAPSHOT,
    "proposed": NARROWED,
    "risk": RISK,
    "paths": [
        PREVIEW_PATH,
        {**PREVIEW_PATH, "sourceIp": "192.0.2.129", "kept": True, "after": PATH_BEFORE},
    ],
    "touchedRules": [TOUCHED_RULE],
}
RECERT_TICKET: Json = {
    "ticketId": "FW-RCT-50112",
    "businessOwnerId": "rhuber",
    "ruleIds": [RULE_88],
}


MEMBERSHIP_PROVENANCE: Json = {
    "objectId": "group:finance-staff",
    "requestTicketId": "ACC-REQ-20871",
    "businessOwnerId": "rhuber",
    "technicalOwnerGroupId": "identity-ops",
    "reason": "Finance accountant role.",
    "approvals": [],
    "nextReviewAt": "2027-03-31T00:00:00Z",
}
MEMBERSHIP: Json = {
    "id": "group:membership-jmeier-finance-staff",
    "userId": "jmeier",
    "groupId": "finance-staff",
    "groupName": "Finance staff",
    "directory": "active-directory",
    "state": "active",
    "provenance": MEMBERSHIP_PROVENANCE,
    "updatedAt": T0,
}
IDENTITY_GROUP: Json = {
    "id": "finance-staff",
    "entityId": "group:finance-staff",
    "displayName": "Finance staff",
    "directory": "active-directory",
    "ownerId": "rhuber",
    "technicalOwnerGroupId": "identity-ops",
}
TEMPORARY_REMOVAL: Json = {
    "incidentTicketId": "SEC-INC-48213",
    "requestedBy": "rkeller",
    "requestedAt": T1,
    "reason": "Credential stealer on the user's laptop.",
}
LEAVER_SCHEDULE: Json = {
    "ticketId": "ACC-LVR-20903",
    "effectiveAt": "2026-11-30T17:00:00Z",
    "status": "scheduled",
}
LIFECYCLE_PLAN: Json = {
    "ticketId": "ACC-JNR-20871",
    "userId": "lmuster",
    "ticketState": "waiting_for_approval",
    "addGroupIds": ["finance-staff"],
}
ACCESS_REVIEW: Json = {
    "ticketId": "ACC-REV-20950",
    "groupId": "finance-staff",
    "ownerId": "rhuber",
    "items": [MEMBERSHIP],
    "openItems": 1,
}
IDENTITY_ACTION_RUN: Json = {
    "run": {**ACTION_RUN, "actionId": "entra.revoke_sessions", "status": "waiting_for_approval"},
    "title": "Revoke sign-in sessions of jmeier",
    "approvals": [APPROVAL_PENDING],
}


HASH_A = "a" * 64
HASH_B = "b" * 64
AUDIT_RECORD: Json = {
    "seq": 1200,
    "at": T1,
    "actorId": "rkeller",
    "action": "ticket.transitioned",
    "resource": "ticket:SEC-INC-48213",
    "outcome": "success",
    "sourceIp": "198.51.100.9",
    "details": {"toState": "contained"},
    "prevHash": HASH_A,
    "hash": HASH_B,
}
VERIFY_REPORT: Json = {"ok": True, "checked": 1200, "headSeq": 1200, "headHash": HASH_B}

VALID |= {
    firewall.AddressObject: [OFFICE_NET, {"name": "v6-Net", "network": "2001:db8::/32"}],
    firewall.RuleSnapshot: [RULE_SNAPSHOT, {**RULE_SNAPSHOT, "sourceZoneId": None, "ports": None}],
    firewall.RuleProvenance: [RULE_PROVENANCE],
    firewall.FirewallRule: [FIREWALL_RULE],
    firewall.RulebaseImport: [
        {
            "firewall": "fw-zh-01",
            "importedAt": T0,
            "rules": [RULE_88],
            "zones": ["zone:office-clients", "zone:srv-finance"],
            "orphaned": [],
            "recertificationTicketIds": [],
        }
    ],
    firewall.PathQuery: [
        {
            "sourceZoneId": "zone:office-clients",
            "destinationZoneId": "zone:srv-finance",
            "port": 445,
        }
    ],
    firewall.PathResult: [
        {"reachable": True, "ruleId": RULE_88, "action": "accept", "matchingRuleIds": [RULE_88]},
        {"reachable": False, "ruleId": None, "action": None, "matchingRuleIds": []},
    ],
    firewall.FirewallChangeCreate: [
        FIREWALL_CHANGE_CREATE,
        {"sourceTicketId": "SEC-INC-48213", "ruleId": RULE_88, "kind": "disable", "reasonMd": "x"},
        {**FIREWALL_CHANGE_CREATE, "kind": "modify", "services": ["SMB", "HTTPS"]},
    ],
    firewall.PreviewPath: [PREVIEW_PATH],
    firewall.TouchedRule: [TOUCHED_RULE, {**TOUCHED_RULE, "orphaned": True, "provenance": None}],
    firewall.FirewallChangePreview: [FIREWALL_CHANGE_PREVIEW],
    firewall.UsageSummary: [USAGE],
    firewall.RiskFinding: [RISK_FINDING],
    firewall.RiskAssessment: [RISK],
    firewall.PushStep: [PUSH_STEP],
    firewall.PushRecord: [PUSH_RECORD],
    firewall.VerificationCheck: [VERIFICATION_CHECK],
    firewall.Verification: [VERIFICATION],
    firewall.FirewallChange: [
        FIREWALL_CHANGE,
        {**FIREWALL_CHANGE, "state": "closed", "push": PUSH_RECORD, "verification": VERIFICATION},
    ],
    firewall.PushRequest: [{}, {"dryRun": False, "confirm": True}],
    firewall.PushResult: [{"dryRun": True, "steps": [PUSH_STEP], "change": FIREWALL_CHANGE}],
    firewall.RecertificationCampaignCreate: [{"dueBefore": "2027-01-01T00:00:00Z"}],
    firewall.RecertificationTicket: [RECERT_TICKET],
    firewall.RecertificationCampaign: [
        {"dueBefore": "2027-01-01T00:00:00Z", "tickets": [RECERT_TICKET], "skippedRuleIds": []}
    ],
    firewall.RecertificationResult: [
        {
            "ticketId": "FW-RCT-50112",
            "state": "closed",
            "ruleIds": [RULE_88],
            "nextReviewAt": "2027-12-31T00:00:00Z",
        }
    ],
    identity.RoleTemplate: [
        {
            "id": "finance-accountant",
            "name": "Finance Accountant",
            "groupIds": ["finance-staff", "erp-users"],
        }
    ],
    identity.IdentityGroup: [IDENTITY_GROUP],
    identity.TemporaryRemoval: [TEMPORARY_REMOVAL],
    identity.MembershipReview: [{"ticketId": "ACC-REV-20950"}],
    identity.Membership: [
        MEMBERSHIP,
        {**MEMBERSHIP, "state": "suspended", "temporaryRemoval": TEMPORARY_REMOVAL},
    ],
    identity.LeaverSchedule: [LEAVER_SCHEDULE],
    identity.UserIdentity: [
        {
            "userId": "jmeier",
            "entityId": "user:jmeier",
            "displayName": "J. Meier",
            "templateId": "finance-accountant",
            "memberships": [MEMBERSHIP],
        }
    ],
    identity.AccessRequestCreate: [
        {
            "ticketId": "ACC-REQ-20871",
            "userId": "jmeier",
            "groupId": "finance-staff",
            "reason": "Finance accountant role.",
        }
    ],
    identity.JoinerCreate: [
        {
            "ticketId": "ACC-JNR-20871",
            "userId": "lmuster",
            "displayName": "L. Muster",
            "templateId": "finance-accountant",
        }
    ],
    identity.MoverCreate: [
        {"ticketId": "ACC-MVR-20880", "userId": "jmeier", "templateId": "client-advisor"}
    ],
    identity.LeaverCreate: [
        {"ticketId": "ACC-LVR-20903", "userId": "jmeier", "effectiveAt": "2026-11-30T17:00:00Z"}
    ],
    identity.LifecyclePlan: [LIFECYCLE_PLAN],
    identity.AccessReviewCreate: [{"ticketId": "ACC-REV-20950", "groupId": "finance-staff"}],
    identity.AccessReview: [ACCESS_REVIEW],
    identity.ReviewDecisionRequest: [{"userId": "jmeier", "decision": "confirm"}],
    identity.ResponseActionCreate: [
        {"ticketId": "SEC-INC-48213", "userId": "jmeier", "action": "revoke_sessions"}
    ],
    identity.TemporaryRemovalCreate: [
        {
            "ticketId": "SEC-INC-48213",
            "userId": "jmeier",
            "groupIds": ["finance-staff"],
            "reason": "Credential stealer on the user's laptop.",
        }
    ],
    identity.IdentityActionRun: [IDENTITY_ACTION_RUN],
    identity.ResponseOutcome: [
        {"ticketId": "SEC-INC-48213", "userId": "jmeier", "runs": [IDENTITY_ACTION_RUN]}
    ],
    identity.GroupMembers: [{"group": IDENTITY_GROUP, "memberships": [MEMBERSHIP]}],
    audit.AuditRecord: [AUDIT_RECORD],
    audit.AuditQuery: [{}, {"resourcePrefix": "ticket:", "outcome": "denied", "limit": 10}],
    audit.AuditExportQuery: [
        {},
        {"format": "syslog", "fromSeq": 1000, "toSeq": 1200},
        {
            "kind": "read",
            "resourcePrefix": "insider_case:",
            "since": "2026-11-01T00:00:00Z",
            "until": "2026-12-01T00:00:00Z",
        },
    ],
    audit.BrokenLink: [
        {"seq": 1201, "reason": "prev_hash_mismatch", "expected": HASH_B, "found": HASH_A}
    ],
    audit.VerifyReport: [VERIFY_REPORT],
}


def _with(base: Json, **changes: JsonValue) -> Json:
    return {**base, **changes}


def _without(base: Json, key: str) -> Json:
    return {k: v for k, v in base.items() if k != key}


INVALID: dict[type[ContractModel], list[Json]] = {
    common.ErrorResponse: [{"code": "teapot", "message": "x"}, {"code": "not_found"}],
    common.PageQuery: [{"limit": 0}, {"limit": 201}],
    workflows.Transition: [{"fromState": "New", "toState": "x"}],
    workflows.WorkflowDefinition: [
        _with(workflows.TASK.model_dump(mode="json"), initialState="missing"),
        _with(
            workflows.TASK.model_dump(mode="json"),
            transitions=[{"fromState": "open", "toState": "nowhere"}],
        ),
        _with(workflows.TASK.model_dump(mode="json"), closedStates=["archived"]),
        _with(workflows.TASK.model_dump(mode="json"), closedStates=["open"]),
    ],
    tickets.SlaTarget: [{"name": "containment", "minutes": 0}],
    tickets.SlaPolicy: [_with(VALID[tickets.SlaPolicy][0], targets=[])],
    tickets.SlaClock: [_without(SLA_CLOCK, "dueAt"), _with(SLA_CLOCK, dueAt="2026-10-27T08:05:00")],
    tickets.Ticket: [
        _with(INCIDENT, id="FW-REQ-48213"),
        _with(INCIDENT, id="INC-48213"),
        _with(INCIDENT, state="waiting_for_approval"),
        _with(INCIDENT, cidFields=["descriptionMd"]),
        _with(INCIDENT, parentId="SEC-INC-48213"),
        _with(INCIDENT, title=""),
        _with(INCIDENT, unknownField=1),
        _with(INCIDENT, closedAt=T2),
        _with(SECURITY_REPORT, closedAt="2026-10-27T07:00:00Z"),
        _with(FINDING, serviceIds=["AA-1107", "AA-1107"]),
        _with(FINDING, serviceIds=["1107"]),
        _with(FINDING, id="SEC-EXC-50210"),
    ],
    tickets.TicketCreate: [
        _without(VALID[tickets.TicketCreate][0], "assignmentGroupId"),
        _with(VALID[tickets.TicketCreate][1], serviceIds=["AT-1108"]),
    ],
    tickets.TicketUpdate: [{"title": ""}, {"state": "resolved"}],
    tickets.TicketQuery: [
        {"type": ["outage"]},
        {"limit": 500},
        {"sort": "descriptionMd"},
        {"status": "deleted"},
        {"involved": "rkeller"},
        {"q": "x"},
        {"createdFrom": T2, "createdTo": T0},
        {"state": ["new"] * 21},
    ],
    tickets.TransitionRequest: [{}],
    tickets.AssignRequest: [{}],
    tickets.TicketDecisionRequest: [{"decision": "maybe"}],
    tickets.InvalidTransitionDetails: [{"fromState": "contained", "toState": "new"}],
    org.User: [_with(USER, roles=["superuser"]), _with(USER, id="R Keller")],
    org.Session: [{"user": USER, "expiresAt": T2}, {"user": USER, "accessToken": "x"}],
    org.UserSummary: [{"id": "R Keller", "displayName": "R. Keller"}, {"id": "rkeller"}],
    org.UserQuery: [{"q": "k"}, {"limit": 500}, {"roles": ["approver"]}],
    org.AssignmentGroup: [
        {
            "id": "soc-l2",
            "name": "SOC L2",
            "capability": "soc",
            "topic": "detection_response",
            "members": [],
        },
        {"id": "soc-l2", "name": "SOC L2", "capability": "detection", "members": []},
        {
            "id": "soc-l2",
            "name": "SOC L2",
            "capability": "detection",
            "topic": "ueba",
            "members": [],
        },
    ],
    org.StepProvider: [{"capability": "detection", "step": "track", "provider": "builtin"}],
    entities.Entity: [_with(DEVICE, kind="user"), _with(DEVICE, id="laptop-zh-0412")],
    entities.Edge: [_with(EDGE, kind="likes"), _with(EDGE, to="zone:a/b")],
    entities.Neighbourhood: [{"root": RULE["id"], "depth": 4, "entities": [], "edges": []}],
    entities.NeighbourhoodQuery: [{"depth": 0}, {"kinds": ["planet"]}],
    entities.Provenance: [_without(VALID[entities.Provenance][0], "requestTicketId")],
    approvals.Approval: [
        _with(APPROVAL_DONE, approverId="rhuber"),
        _with(APPROVAL_DONE, decidedAt=None),
        _with(APPROVAL_PENDING, step=0),
    ],
    approvals.ApprovalQuery: [{"subjectType": "invoice"}],
    approvals.ApprovalDecisionRequest: [{"decision": "approved"}],
    activity.ActivityEntry: [
        _with(ACTIVITY_COMMENT, kind="note"),
        _with(ACTIVITY_COMMENT, textMd="x" * 20_001),
        _without(ACTIVITY_COMMENT, "actorId"),
        _with(ACTIVITY_REPLY, visibility="public"),
        {**ACTIVITY_SYSTEM, "attachments": [{**ATTACHMENT_IMAGE, "entryId": UUID_A}]},
        {**ACTIVITY_COMMENT, "attachments": [{**ATTACHMENT_IMAGE, "entryId": UUID_A}]},
        {
            **ACTIVITY_COMMENT,
            "attachments": [{**ATTACHMENT_IMAGE, "ticketId": "SEC-INC-48214"}],
        },
        {**ACTIVITY_COMMENT, "attachments": [ATTACHMENT_IMAGE] * 6},
    ],
    activity.ActivityQuery: [{"filter": "everything"}],
    activity.CommentCreate: [
        {"textMd": ""},
        {"textMd": "x" * 20_001},
        {"textMd": "x", "visibility": "everyone"},
        {
            "textMd": "x",
            "attachments": [
                {**UPLOAD_LOG, "fileName": f"proxy-{n}.log"}
                for n in range(activity.MAX_ATTACHMENTS + 1)
            ],
        },
        {"textMd": "x", "attachments": [UPLOAD_LOG, UPLOAD_LOG]},
        {"textMd": "x", "attachments": [{**UPLOAD_LOG, "contentBase64": ""}]},
    ],
    activity.AttachmentUpload: [
        {**UPLOAD_LOG, "fileName": "../proxy.log"},
        {**UPLOAD_LOG, "fileName": "logs/proxy.log"},
        {**UPLOAD_LOG, "fileName": "logs\\proxy.log"},
        {**UPLOAD_LOG, "fileName": "proxy..log"},
        {**UPLOAD_LOG, "fileName": "proxy\u0007.log"},
        {**UPLOAD_LOG, "fileName": "proxy\u0085.log"},
        {**UPLOAD_LOG, "fileName": "invoice\u202egol.exe"},
        {**UPLOAD_LOG, "fileName": "x" * 117 + ".log"},
        {**UPLOAD_LOG, "fileName": ""},
        {**UPLOAD_LOG, "mediaType": "text/plain; charset=utf-8"},
        {**UPLOAD_LOG, "mediaType": "Text/Plain"},
        {**UPLOAD_LOG, "contentBase64": "data:text/plain;base64," + ATTACHMENT_LOG_B64},
        {**UPLOAD_LOG, "contentBase64": ATTACHMENT_LOG_B64[:-1]},
        {**UPLOAD_LOG, "contentBase64": "QQ=A"},
        {**UPLOAD_LOG, "contentBase64": "QR=="},
        {**UPLOAD_LOG, "contentBase64": "QUJD\nREVG"},
        _without(UPLOAD_LOG, "contentBase64"),
        {**UPLOAD_LOG, "path": "evidence/proxy.log"},
    ],
    activity.CommentAttachment: [
        {**ATTACHMENT_IMAGE, "scanStatus": "scanning"},
        {**ATTACHMENT_IMAGE, "mediaType": "image/gif"},
        {**ATTACHMENT_IMAGE, "mediaType": "application/pdf"},
        _without(ATTACHMENT_IMAGE, "width"),
        {**ATTACHMENT_PDF, "width": 800, "height": 600},
        {**ATTACHMENT_PDF, "mediaType": "image/png"},
        {**ATTACHMENT_PDF, "scanStatus": "not_needed"},
        {**ATTACHMENT_PDF, "scannerSignature": "Win.Test.EICAR_HDB-1"},
        _without(ATTACHMENT_INFECTED, "scannerSignature"),
        {**ATTACHMENT_INFECTED, "scannerSignature": "Eicar <script>"},
        {**ATTACHMENT_PDF, "sizeBytes": 0},
        {**ATTACHMENT_PDF, "sizeBytes": 20 * 1024 * 1024 + 1},
        {**ATTACHMENT_PDF, "sha256": SHA_PDF.upper()},
        {**ATTACHMENT_PDF, "fileName": "../report.pdf"},
        {**ATTACHMENT_PDF, "scanStatus": "quarantined"},
        {**ATTACHMENT_PDF, "kind": "archive"},
    ],
    activity.CommentUpdate: [{}],
    activity.MarkdownPreviewRequest: [{"textMd": "x", "ticketId": "48213"}],
    activity.MarkdownPreviewResponse: [{}],
    actions.ActionDefinition: [
        _with(ACTION_DEFINITION, id="isolate"),
        _with(ACTION_DEFINITION, riskClass="extreme"),
        _with(ACTION_DEFINITION, blastRadiusLimit=0),
    ],
    actions.ActionRunCreate: [{"actionId": "endpoint.isolate", "idempotencyKey": "short"}],
    actions.ActionRun: [
        _with(ACTION_RUN, status="done"),
        _without(ACTION_RUN, "idempotencyKey"),
        _with(ACTION_RUN, connectorVersion=2),
        _with(ACTION_RUN, plannedConnectorVersion=0, implementation="declarative"),
    ],
    access.AccessSession: [_with(ACCESS_SESSION, method="teamviewer")],
    access.AccessSessionCreate: [{"targetEntityId": "device:fs-zh01", "minutes": 241}],
    access.AccessSessionExtend: [{"minutes": 5}],
    context.ContextSection: [_with(CONTEXT_SECTION, kind="weather"), {"kind": "endpoint"}],
    platform.Queue: [
        {"id": "mine", "name": "Mine", "kind": "assigned_to_me", "count": -1},
        {"id": "soc-l2", "name": "SOC L2", "kind": "group", "groupId": "soc-l2", "count": 1},
        {
            "id": "mine",
            "name": "Mine",
            "kind": "assigned_to_me",
            "topic": "detection_response",
            "count": 1,
        },
    ],
    platform.SearchQuery: [{"q": "x"}, {}],
    platform.SearchResult: [{"kind": "user", "id": "x", "title": "x"}],
    platform.ConnectorStatus: [_with(VALID[platform.ConnectorStatus][0], state="sleeping")],
    compliance.Control: [_with(CONTROL, capabilities=["coffee"])],
    compliance.ControlFramework: [{"id": "nis2-art21", "name": "NIS2", "version": "2022"}],
    compliance.Criterion: [{"id": "material", "description": ""}],
    compliance.DeadlineOffset: [
        {"anchor": "discovered", "amount": 24, "unit": "weeks"},
        {"anchor": "previous_submission", "amount": 72, "unit": "hours"},
        {"anchor": "discovered", "amount": 24, "unit": "hours", "submissionRef": "initial"},
    ],
    compliance.DeadlineRule: [{"id": "initial", "name": "Initial", "offsets": []}],
    compliance.ReportingRegime: [
        _with(DORA, deadlines=[typing.cast("list[Json]", DORA["deadlines"])[1]]),
        _with(FINMA, criteria=[]),
    ],
    compliance.EvidenceLink: [{"label": "", "ref": "x"}],
    compliance.AssessmentSuggestion: [{"criteriaMet": []}],
    compliance.Assessment: [{"status": "maybe"}],
    compliance.ComputedDeadline: [{"ruleId": "initial"}],
    compliance.Submission: [_with(SUBMISSION, authorityReference="")],
    compliance.ReportingObligation: [_without(OBLIGATION, "assessment")],
    compliance.AssessmentDecision: [{"applies": True, "rationale": ""}],
    compliance.ReportDraft: [{"ruleId": "initial", "textMd": "x"}],
    compliance.ReportDraftRequest: [{}],
    compliance.SubmissionCreate: [{"ruleId": "initial", "submittedAt": T2}],
    compliance.DeadlineOverviewItem: [
        _without(VALID[compliance.DeadlineOverviewItem][0], "dueAt"),
    ],
}

INVALID |= {
    firewall.AddressObject: [
        {"name": "Office-Net", "network": "192.0.2.1/24"},
        {"name": "x y", "network": "192.0.2.0/24"},
    ],
    firewall.RuleSnapshot: [{**RULE_SNAPSHOT, "ports": [70000]}, {**RULE_SNAPSHOT, "action": "x"}],
    firewall.RuleProvenance: [_without(RULE_PROVENANCE, "reason")],
    firewall.FirewallRule: [{**FIREWALL_RULE, "id": "rule:88"}, {**FIREWALL_RULE, "hitCount": -1}],
    firewall.RulebaseImport: [{"firewall": "", "importedAt": T0, "rules": [], "zones": []}],
    firewall.PathQuery: [
        {"sourceZoneId": "zone:a", "destinationZoneId": "zone:b", "port": 0},
        {"sourceZoneId": "zone:a", "destinationZoneId": "zone:b", "port": 1, "sourceIp": "x"},
    ],
    firewall.PathResult: [{"reachable": True}],
    firewall.FirewallChangeCreate: [
        _without(FIREWALL_CHANGE_CREATE, "sourceAddresses"),
        {**FIREWALL_CHANGE_CREATE, "kind": "disable"},
        {**FIREWALL_CHANGE_CREATE, "sourceAddresses": [FINANCE_CLIENTS, FINANCE_CLIENTS]},
        {**_without(FIREWALL_CHANGE_CREATE, "sourceAddresses"), "kind": "modify"},
    ],
    firewall.PreviewPath: [{**PREVIEW_PATH, "port": 0}],
    firewall.TouchedRule: [{**TOUCHED_RULE, "ruleId": "rule:88"}],
    firewall.FirewallChangePreview: [_without(FIREWALL_CHANGE_PREVIEW, "risk")],
    firewall.UsageSummary: [{**USAGE, "windowDays": 0}],
    firewall.RiskFinding: [{**RISK_FINDING, "kind": "spooky"}],
    firewall.RiskAssessment: [{**RISK, "riskClass": "extreme"}],
    firewall.PushStep: [{"actionId": "update", "message": ""}],
    firewall.PushRecord: [{**PUSH_RECORD, "status": "pending"}],
    firewall.VerificationCheck: [{"name": "", "passed": True, "message": ""}],
    firewall.Verification: [{**VERIFICATION, "status": "maybe"}],
    firewall.FirewallChange: [_without(FIREWALL_CHANGE, "risk")],
    firewall.PushRequest: [{"dryRun": "sometimes"}],
    firewall.PushResult: [{"dryRun": True, "steps": []}],
    firewall.RecertificationCampaignCreate: [{"dueBefore": "2027-01-01T00:00:00"}],
    firewall.RecertificationTicket: [{**RECERT_TICKET, "ticketId": "RCT-1"}],
    firewall.RecertificationCampaign: [{"dueBefore": "2027-01-01T00:00:00Z", "tickets": []}],
    firewall.RecertificationResult: [{"ticketId": "FW-RCT-50112", "state": "", "ruleIds": []}],
    identity.RoleTemplate: [{"id": "finance-accountant", "name": "F", "groupIds": []}],
    identity.IdentityGroup: [{**IDENTITY_GROUP, "directory": "ldap"}],
    identity.TemporaryRemoval: [_without(TEMPORARY_REMOVAL, "incidentTicketId")],
    identity.MembershipReview: [{"ticketId": "ACC-REV-20950", "decision": "maybe"}],
    identity.Membership: [{**MEMBERSHIP, "state": "paused"}, _without(MEMBERSHIP, "provenance")],
    identity.LeaverSchedule: [{**LEAVER_SCHEDULE, "status": "later"}],
    identity.UserIdentity: [{"userId": "jmeier", "entityId": "user:jmeier", "displayName": ""}],
    identity.AccessRequestCreate: [
        {"ticketId": "ACC-REQ-20871", "userId": "jmeier", "groupId": "finance-staff", "reason": ""}
    ],
    identity.JoinerCreate: [{"ticketId": "ACC-JNR-20871", "userId": "lmuster", "templateId": "x"}],
    identity.MoverCreate: [{"ticketId": "ACC-MVR-20880", "userId": "jmeier"}],
    identity.LeaverCreate: [{"ticketId": "ACC-LVR-20903", "userId": "jmeier"}],
    identity.LifecyclePlan: [_without(LIFECYCLE_PLAN, "ticketState")],
    identity.AccessReviewCreate: [{"ticketId": "ACC-REV-20950"}],
    identity.AccessReview: [{**ACCESS_REVIEW, "openItems": -1}],
    identity.ReviewDecisionRequest: [{"userId": "jmeier", "decision": "keep"}],
    identity.ResponseActionCreate: [
        {"ticketId": "SEC-INC-48213", "userId": "jmeier", "action": "wipe_device"}
    ],
    identity.TemporaryRemovalCreate: [
        {
            "ticketId": "SEC-INC-48213",
            "userId": "jmeier",
            "groupIds": ["finance-staff", "finance-staff"],
            "reason": "x",
        },
        {"ticketId": "SEC-INC-48213", "userId": "jmeier", "groupIds": [], "reason": "x"},
    ],
    identity.IdentityActionRun: [{**IDENTITY_ACTION_RUN, "title": ""}],
    identity.ResponseOutcome: [{"ticketId": "SEC-INC-48213", "userId": "jmeier"}],
    identity.GroupMembers: [{"group": IDENTITY_GROUP}],
    audit.AuditRecord: [{**AUDIT_RECORD, "hash": "abc"}, {**AUDIT_RECORD, "outcome": "ok"}],
    audit.AuditQuery: [{"limit": 0}, {"cursor": "0"}, {"outcome": "maybe"}],
    audit.AuditExportQuery: [
        {"fromSeq": 10, "toSeq": 5},
        {"format": "csv"},
        {"kind": "write"},
        {"since": "2026-11-02T00:00:00Z", "until": "2026-11-01T00:00:00Z"},
        {"since": "2026-11-01T00:00:00"},
    ],
    audit.BrokenLink: [{"seq": 1, "reason": "lost", "expected": "", "found": ""}],
    audit.VerifyReport: [{"ok": True, "checked": 1}],
}


UUID_D = "2d4f6a8c-0e1b-4d3f-a5c7-e9f1b3d5a7c9"
UUID_E = "7e9a1c3e-5f7b-4a9d-b1e3-f5a7c9e1b3d5"
UUID_F = "c1e3a5f7-9b1d-4f3a-8c5e-7a9b1d3f5e7a"
SHA_V1 = "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
SHA_V2 = "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d"
SHA_T1 = "e7f6c011776e8db7cd330b54174fd76f7d0216b612387a5ffcfb81e6f0919683"
SHA_T2 = "7902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b2451"
_PNG_HEAD = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9aw"
PNG_1PX = _PNG_HEAD + "AAAABJRU5ErkJggg=="

SIGNAL: Json = {
    "id": UUID_D,
    "sourceId": "defender-xdr",
    "externalId": "da638312845123456789_1234567890",
    "kind": "alert",
    "severity": "high",
    "title": "Credential stealer detected on LAPTOP-ZH-0412",
    "observedAt": "2026-10-27T07:38:12Z",
    "receivedAt": "2026-10-27T07:38:40Z",
    "entityRefs": ["device:laptop-zh-0412", "user:jmeier", "ip:203.0.113.47"],
    "ticketId": "SEC-INC-48213",
    "disposition": "correlated",
    "classification": "confidential",
}
REPORTED_MAIL_SIGNAL: Json = {
    "id": UUID_E,
    "sourceId": "report-phishing",
    "externalId": "msg-20261027-0731-0001",
    "kind": "reported_mail",
    "severity": "medium",
    "title": "Reported mail: Offene Rechnung 2026-10 / Outstanding invoice",
    "observedAt": "2026-10-27T07:31:00Z",
    "receivedAt": "2026-10-27T07:31:05Z",
    "entityRefs": ["user:jmeier", "domain:invoices-portal.example"],
    "disposition": "new",
}
BUCKET: Json = {
    "start": "2026-10-27T07:00:00Z",
    "received": 412,
    "correlated": 9,
    "suppressed": 37,
    "falsePositive": 2,
    "errors": 1,
    "duplicates": 4,
}
SOURCE_STATS: Json = {
    "sourceId": "defender-xdr",
    "product": "Microsoft Defender XDR",
    "state": "ok",
    "lastReceivedAt": "2026-10-27T09:29:51Z",
    "received": 6120,
    "correlated": 41,
    "suppressed": 512,
    "falsePositive": 17,
    "errors": 3,
    "duplicates": 11,
    "errorRate": 0.0005,
    "lagSeconds": 28,
    "buckets": [BUCKET, {**BUCKET, "start": "2026-10-27T08:00:00Z", "received": 655}],
}
SOURCE_STATS_DOWN: Json = {
    "sourceId": "fortianalyzer",
    "product": "FortiAnalyzer",
    "state": "degraded",
    "lastReceivedAt": "2026-10-27T06:12:00Z",
    "received": 980,
    "correlated": 2,
    "suppressed": 40,
    "falsePositive": 0,
    "errors": 120,
    "duplicates": 0,
    "errorRate": 0.1091,
    "lagSeconds": 4680,
}
SOURCE_STATS_REPORT: Json = {
    "bucket": "hour",
    "from": "2026-10-26T10:00:00Z",
    "to": "2026-10-27T10:00:00Z",
    "generatedAt": T2,
    "sources": [SOURCE_STATS, SOURCE_STATS_DOWN],
}

NAMMANN: Json = {"id": "nammann", "displayName": "Nadia Ammann"}
"""An owner of the services and instances of the servicenow-cmdb mock (KN-012)."""
RHUBER: Json = {"id": "rhuber", "displayName": "R. Huber"}
WORKPLACE: Json = {
    "id": "AA-1042",
    "entityId": "service:aa-1042",
    "name": "Client Workplace",
    "description": "Managed Windows clients and virtual desktops of every site.",
    "criticality": "tier2",
    "dataClassification": "confidential",
    "ownerId": "nammann",
    "businessUnit": "IT Workplace Services",
}
FINANCE_FILES: Json = {
    "id": "AA-1107",
    "entityId": "service:aa-1107",
    "name": "Finance File Services",
    "criticality": "tier1",
    "dataClassification": "confidential",
    "ownerId": "rhuber",
    "businessUnit": "Finance",
}
WORKPLACE_PROD: Json = {
    "id": "AT-1043",
    "entityId": "service_instance:at-1043",
    "serviceId": "AA-1042",
    "environment": "PROD",
    "name": "Client Workplace PROD",
}
FINANCE_FILES_PROD: Json = {
    "id": "AT-1108",
    "entityId": "service_instance:at-1108",
    "serviceId": "AA-1107",
    "environment": "PROD",
    "name": "Finance File Services PROD",
}
HOST_CONTEXT: Json = {
    "hostEntityId": "device:laptop-zh-0412",
    "hostName": "LAPTOP-ZH-0412",
    "status": "ok",
    "source": "servicenow-cmdb",
    "fetchedAt": T0,
    "serviceInstance": WORKPLACE_PROD,
    "service": WORKPLACE,
    "owner": NAMMANN,
}
FS_CONTEXT: Json = {
    "hostEntityId": "device:fs-zh01",
    "hostName": "FS-ZH01",
    "status": "ok",
    "source": "servicenow-cmdb",
    "fetchedAt": T0,
    "serviceInstance": FINANCE_FILES_PROD,
    "service": FINANCE_FILES,
    "owner": RHUBER,
}
HOST_DEGRADED: Json = {
    "hostEntityId": "device:fs-zh01",
    "hostName": "FS-ZH01",
    "status": "unavailable",
    "source": "servicenow-cmdb",
    "message": "Inventory unreachable",
}

ENTITLEMENT: Json = {
    "id": "payments-release",
    "name": "Payments Hub: release payments",
    "description": "Second signature on outgoing payments.",
    "kind": "application_role",
    "serviceId": "AA-1301",
    "riskClass": "high",
    "sodConflictsWith": ["payments-entry"],
}
ENTITLEMENT_GROUP: Json = {
    "id": "finance-staff",
    "name": "Finance staff (file share)",
    "kind": "directory_group",
    "groupId": "finance-staff",
    "serviceId": "AA-1107",
    "riskClass": "medium",
}
SOD_CONFLICT: Json = {
    "entitlementId": "payments-release",
    "conflictsWith": "payments-entry",
    "heldSince": "2025-02-01T08:00:00Z",
}
SECURITY_REPORT_CREATE: Json = {
    "category": "phishing_mail",
    "occurredAt": "2026-10-27T07:25:00Z",
    "affected": ["my_mail", "my_laptop"],
    "description": "I opened the attachment of an invoice mail and nothing happened.",
}
ACCESS_REQUEST_CREATE: Json = {
    "forUserId": "tmeyer",
    "entitlementId": "finance-staff",
    "startsAt": "2026-11-02T07:00:00Z",
    "endsAt": "2027-04-30T17:00:00Z",
    "justification": "New joiner in Finance accounting, needs the team share.",
}
FIREWALL_REQUEST_CREATE: Json = {
    "sourceId": "service_instance:at-1302",
    "destinationId": "zone:vendor-maintenance",
    "service": "ssh",
    "environment": "TEST",
    "temporaryUntil": "2026-11-06T18:00:00Z",
    "justification": "Vendor maintenance window for the Payments Hub TEST upgrade.",
}
MY_REQUEST: Json = {
    "ticketId": "SEC-RPT-50120",
    "type": "security_report",
    "title": "Phishing mail reported by J. Meier",
    "state": "converted",
    "createdAt": "2026-10-27T07:31:00Z",
    "updatedAt": T0,
    "closedAt": T0,
    "outcome": "Confirmed as phishing. A case was opened and your laptop was isolated.",
    "reportOutcome": "converted_to_case",
}
MY_ACCESS_REQUEST: Json = {
    "ticketId": "ACC-REQ-50131",
    "type": "access_request",
    "title": "Payments Hub: release payments for jmeier",
    "state": "waiting_for_approval",
    "createdAt": T1,
    "sodConflicts": [SOD_CONFLICT],
    "approvalSteps": [
        {"step": 1, "label": "line_manager", "status": "approved", "decidedAt": T2},
        {"step": 2, "label": "service_owner", "status": "pending"},
    ],
}

REPORT_OK: Json = {
    "passed": True,
    "testsRun": 6,
    "testsFailed": 0,
    "coveragePercent": 100.0,
    "summary": "6 passed in 3.41s on synthetic fixtures",
    "ranAt": "2026-10-20T09:02:10Z",
}
REPORT_LOW: Json = {
    "passed": True,
    "testsRun": 4,
    "coveragePercent": 87.5,
    "uncoveredLines": ["cell 4: line 7", "cell 4: line 8"],
    "ranAt": T1,
}
COMMIT_1 = "9fceb02d0ae598e95dc970b74767f19372d61af8"
COMMIT_2 = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
COMMIT_3 = "de9f2c7fd25e1b3afad3e85a0bd17d9b100db4b3"
FLOW_V1: Json = {
    "version": 1,
    "commitSha": COMMIT_1,
    "branch": "main",
    "notebookSha256": SHA_V1,
    "testSha256": SHA_T1,
    "testReport": REPORT_OK,
    "author": "sbrunner",
    "committedAt": "2026-10-20T08:55:00Z",
    "environment": "PROD",
    "deployedBy": "sbrunner",
    "deployedAt": "2026-10-20T09:10:00Z",
    "promotedBy": "admin2",
    "promotedAt": "2026-10-20T11:30:00Z",
    "status": "in_prod",
}
FLOW_V2: Json = {
    "version": 2,
    "commitSha": COMMIT_2,
    "branch": "flow/defender-xdr-evidence",
    "notebookSha256": SHA_V2,
    "testSha256": SHA_T2,
    "testReport": {**REPORT_OK, "testsRun": 8, "ranAt": T0},
    "author": "sbrunner",
    "committedAt": "2026-10-27T07:20:00Z",
    "environment": "TEST",
    "deployedBy": "sbrunner",
    "deployedAt": T1,
    "status": "in_test",
}
FLOW_V3: Json = {
    "version": 3,
    "commitSha": COMMIT_3,
    "branch": "flow/defender-xdr-evidence",
    "notebookSha256": SHA_V2,
    "testSha256": SHA_T1,
    "testReport": REPORT_LOW,
    "author": "sbrunner",
    "committedAt": T1,
    "status": "draft",
}
FLOW: Json = {
    "id": "defender-xdr-normalise",
    "name": "Defender XDR: normalise alerts",
    "stage": "normalise",
    "sourceId": "defender-xdr",
    "description": "Turns raw Defender XDR alerts into signals with entity references.",
    "repositoryPath": "flows/defender-xdr-normalise/",
    "enabled": True,
    "testVersion": 2,
    "prodVersion": 1,
    "versions": [FLOW_V1, FLOW_V2, FLOW_V3],
}
FLOW_ENRICH: Json = {
    "id": "cmdb-enrich",
    "name": "CMDB: host and service context",
    "stage": "enrich",
    "repositoryPath": "flows/cmdb-enrich/",
    "enabled": False,
}
FLOW_RUN: Json = {
    "id": UUID_F,
    "flowId": "defender-xdr-normalise",
    "version": 1,
    "environment": "PROD",
    "startedAt": "2026-10-27T07:38:30Z",
    "endedAt": "2026-10-27T07:38:31Z",
    "status": "succeeded",
    "inputCount": 18,
    "outputCount": 17,
    "rejectedCount": 1,
    "errorSummary": "1 x schema: entityRefs[2] is not an entity id",
}
NOTEBOOK_CELLS: list[JsonValue] = [
    {
        "index": 0,
        "cellType": "markdown",
        "source": "# Defender XDR: normalise alerts",
        "html": "<h1>Defender XDR: normalise alerts</h1>",
    },
    {
        "index": 1,
        "cellType": "code",
        "source": "for item in knots.batch():\n    knots.emit_signal(to_signal(item))",
        "outputs": [{"kind": "text", "text": "17 signals emitted, 1 rejected"}],
    },
    {
        "index": 2,
        "cellType": "code",
        "source": "knots.plot_counts()",
        "outputs": [{"kind": "image", "imagePngBase64": PNG_1PX}],
    },
]
RENDERED_NOTEBOOK: Json = {"notebookSha256": SHA_V1, "cells": NOTEBOOK_CELLS}

AUTOMATION_RULE: Json = {
    "id": "phishing-triage-on-report",
    "name": "Phishing triage for reported mails",
    "description": "Purges a reported mail from every mailbox once SOC L1 confirms it.",
    "trigger": {"kind": "signal_received", "signalKind": "reported_mail"},
    "conditions": [{"field": "sourceId", "op": "equals", "value": "report-phishing"}],
    "playbookId": "phishing-purge",
    "enabled": True,
    "requiresApproval": True,
    "maxRiskClass": "medium",
    "enableRequestedBy": "pfrei",
    "enableRequestedAt": "2026-10-21T07:40:00Z",
    "enabledBy": "msteiner",
    "enabledAt": "2026-10-21T08:00:00Z",
    "updatedAt": "2026-10-21T08:00:00Z",
}
AUTOMATION_ISOLATE: Json = {
    "id": "isolate-critical-edr",
    "name": "Isolate devices on critical EDR alerts",
    "trigger": {"kind": "signal_received", "signalKind": "alert"},
    "conditions": [
        {"field": "sourceId", "op": "in", "value": ["defender-xdr", "defender-endpoint"]},
        {"field": "severity", "op": "equals", "value": "critical"},
    ],
    "playbookId": "credential-stealer-response",
    "enabled": False,
    "requiresApproval": True,
    "maxRiskClass": "high",
    "enableRequestedBy": "pfrei",
    "enableRequestedAt": T0,
    "updatedAt": T1,
}
AUTOMATION_RUN: Json = {
    "id": UUID_E,
    "ruleId": "phishing-triage-on-report",
    "triggeredAt": "2026-10-27T07:31:06Z",
    "triggerRef": f"signal:{UUID_E}",
    "ticketId": "SEC-RPT-50120",
    "playbookRunId": "3c9e1f2a-7b4d-4e6a-9c1b-2d3e4f5a6b7c",
    "status": "started",
}
HANDOVER_ITEM: Json = {
    "ticketId": "SEC-INC-48213",
    "kind": "open_case",
    "note": "Contained. FINMA assessment due.",
}
SHIFT_HANDOVER: Json = {
    "id": UUID_F,
    "team": "soc-l1",
    "shiftStart": "2026-10-26T22:00:00Z",
    "shiftEnd": "2026-10-27T06:00:00Z",
    "author": "avogel",
    "notesMd": "Quiet night. **Watch** the VPN password spray from 198.51.100.10.",
    "openItems": [HANDOVER_ITEM, {"ticketId": "SEC-INC-48240", "kind": "watch_item"}],
    "acknowledgedBy": "rkeller",
    "acknowledgedAt": "2026-10-27T06:10:00Z",
    "createdAt": "2026-10-27T05:55:00Z",
}

SUPPRESSED_SIGNAL: Json = {
    **SIGNAL,
    "id": UUID_F,
    "sourceId": "fortianalyzer",
    "externalId": "20261120-004711",
    "severity": "medium",
    "title": "tcp_port_scan from 198.51.100.110 (anomaly)",
    "entityRefs": ["ip:198.51.100.110", "ip:192.0.2.40"],
    "ticketId": None,
    "disposition": "suppressed",
    "suppressionId": "SUP-1",
}

VALID |= {
    signals.Signal: [SIGNAL, REPORTED_MAIL_SIGNAL, SUPPRESSED_SIGNAL],
    signals.SignalQuery: [
        {},
        {"suppressionId": "SUP-1", "disposition": ["suppressed"]},
        {
            "sourceId": ["defender-xdr", "report-phishing"],
            "kind": ["alert"],
            "severity": ["high", "critical"],
            "disposition": ["new"],
            "receivedFrom": T0,
            "receivedTo": T2,
        },
    ],
    signals.SourceStatsQuery: [{}, {"bucket": "day", "sourceId": "defender-xdr"}],
    signals.SignalCountBucket: [BUCKET],
    signals.SourceStats: [SOURCE_STATS, SOURCE_STATS_DOWN],
    signals.SourceStatsReport: [SOURCE_STATS_REPORT],
    inventory.ServiceOwner: [NAMMANN, RHUBER],
    inventory.Service: [WORKPLACE, FINANCE_FILES],
    inventory.ServiceInstance: [WORKPLACE_PROD, FINANCE_FILES_PROD],
    inventory.ServiceDetail: [
        {"service": FINANCE_FILES, "owner": RHUBER, "instances": [FINANCE_FILES_PROD]}
    ],
    inventory.ServiceQuery: [{}, {"q": "finance", "criticality": ["tier0", "tier1"]}],
    inventory.HostContext: [HOST_CONTEXT, FS_CONTEXT, HOST_DEGRADED],
    inventory.TicketServices: [
        {
            "ticketId": "SEC-INC-48213",
            "status": "ok",
            "hosts": [HOST_CONTEXT, FS_CONTEXT],
            "services": [WORKPLACE, FINANCE_FILES],
        },
        {"ticketId": "SEC-INC-48213", "status": "unavailable", "hosts": [HOST_DEGRADED]},
    ],
    portal.Entitlement: [ENTITLEMENT, ENTITLEMENT_GROUP],
    portal.EntitlementQuery: [{}, {"q": "payments", "kind": "application_role"}],
    portal.FirewallObject: [
        {
            "id": "service_instance:at-1108",
            "kind": "service_instance",
            "name": "Finance File Services PROD",
            "environment": "PROD",
            "serviceId": "AA-1107",
        },
        {"id": "zone:office-clients", "kind": "zone", "name": "Office-Clients"},
    ],
    portal.FirewallObjectQuery: [
        {"environment": "PROD"},
        {"environment": "TEST", "q": "finance", "kind": "zone", "cursor": "zone:dmz"},
    ],
    portal.SodConflict: [SOD_CONFLICT, {"entitlementId": "payments-release"}],
    portal.SecurityReportCreate: [SECURITY_REPORT_CREATE],
    portal.PortalAccessRequestCreate: [ACCESS_REQUEST_CREATE],
    portal.PortalFirewallRequestCreate: [FIREWALL_REQUEST_CREATE],
    portal.MyRequestQuery: [{}, {"status": "closed", "limit": 10}],
    portal.MyRequest: [MY_REQUEST, MY_ACCESS_REQUEST],
    flows.FlowTestReport: [REPORT_OK, REPORT_LOW],
    flows.FlowVersion: [
        FLOW_V1,
        FLOW_V2,
        FLOW_V3,
        _with(FLOW_V3, testReport=None),
        _with(FLOW_V3, status="tested", testReport=REPORT_OK),
        _with(FLOW_V1, status="retired", environment="none"),
    ],
    flows.Flow: [FLOW, FLOW_ENRICH],
    flows.FlowVersionRef: [
        {"flowId": "defender-xdr-normalise", "version": 3, "commitSha": COMMIT_3}
    ],
    flows.FlowSyncResult: [
        {
            "syncedAt": T2,
            "headCommitSha": COMMIT_3,
            "registered": [
                {"flowId": "defender-xdr-normalise", "version": 3, "commitSha": COMMIT_3}
            ],
        }
    ],
    flows.FlowDeploy: [{"commitSha": COMMIT_2, "note": "Evidence fields for the TEST pipeline."}],
    flows.FlowPromote: [
        {
            "commitSha": COMMIT_2,
            "notebookSha256": SHA_V2,
            "testSha256": SHA_T2,
            "note": "Reviewed the diff and the TEST runs.",
        }
    ],
    flows.FlowToggle: [{"reason": "Version 1 promoted to PROD by a second admin."}],
    flows.FlowRunQuery: [{}, {"environment": "TEST", "limit": 20}],
    flows.FlowRun: [
        FLOW_RUN,
        {
            "id": UUID_E,
            "flowId": "defender-xdr-normalise",
            "version": 2,
            "environment": "TEST",
            "startedAt": T2,
            "status": "running",
            "inputCount": 40,
            "outputCount": 12,
            "rejectedCount": 0,
        },
    ],
    flows.NotebookOutput: [
        {"kind": "text", "text": "17 signals emitted, 1 rejected"},
        {"kind": "image", "imagePngBase64": PNG_1PX},
    ],
    flows.NotebookCell: typing.cast("list[Json]", NOTEBOOK_CELLS),
    flows.RenderedNotebook: [RENDERED_NOTEBOOK],
    flows.FlowVersionContent: [
        {
            "flowId": "defender-xdr-normalise",
            "version": 1,
            "notebook": RENDERED_NOTEBOOK,
            "commitSha": COMMIT_1,
            "testSha256": SHA_T1,
            "testSource": "def test_flow(run_flow):\n    assert run_flow('alerts.json').ok\n",
        }
    ],
    automations.AutomationTrigger: [
        {"kind": "signal_received", "signalKind": "reported_mail"},
        {"kind": "ticket_created", "ticketTypes": ["security_report"]},
        {"kind": "state_changed", "ticketTypes": ["incident"], "toState": "contained"},
    ],
    automations.AutomationCondition: [
        {"field": "severity", "op": "equals", "value": "critical"},
        {"field": "ticketType", "op": "in", "value": ["incident", "security_report"]},
    ],
    automations.AutomationRule: [
        AUTOMATION_RULE,
        AUTOMATION_ISOLATE,
    ],
    automations.AutomationToggle: [{"reason": "Four-eyes review of the playbook done."}],
    automations.AutomationRun: [
        AUTOMATION_RUN,
        {
            "id": UUID_F,
            "ruleId": "isolate-critical-edr",
            "triggeredAt": T1,
            "triggerRef": f"signal:{UUID_D}",
            "status": "skipped",
            "message": "Rule is off: enabling waits for a second approver.",
        },
    ],
    shifts.HandoverItem: [HANDOVER_ITEM],
    shifts.ShiftHandover: [
        SHIFT_HANDOVER,
        _without(_without(SHIFT_HANDOVER, "acknowledgedBy"), "acknowledgedAt"),
    ],
    shifts.ShiftHandoverCreate: [
        {
            "team": "soc-l1",
            "shiftStart": "2026-10-27T06:00:00Z",
            "shiftEnd": "2026-10-27T14:00:00Z",
            "notesMd": "SEC-INC-48213 contained; FINMA assessment due today.",
            "openItems": [
                {"ticketId": "SEC-INC-48240", "kind": "decision", "note": "Keep VPN geo-block."}
            ],
        }
    ],
    shifts.ShiftHandoverQuery: [{}, {"team": "soc-l1", "limit": 5}],
}

INVALID |= {
    signals.Signal: [
        _with(SIGNAL, ticketId=None),
        _with(REPORTED_MAIL_SIGNAL, ticketId="SEC-RPT-50120"),
        _with(SIGNAL, severity="severe"),
        _with(SIGNAL, observedAt="2026-10-27T07:38:12"),
        _with(SIGNAL, entityRefs=["laptop"]),
        _without(SIGNAL, "externalId"),
        _with(SIGNAL, suppressionId="SUP-0"),
        _with(SUPPRESSED_SIGNAL, disposition="new"),
    ],
    signals.SignalQuery: [
        {"kind": ["weather"]},
        {"suppressionId": "SEC-INC-48213"},
        {"receivedFrom": T2, "receivedTo": T0},
        {"limit": 0},
    ],
    signals.SourceStatsQuery: [{"bucket": "week"}],
    signals.SignalCountBucket: [{**BUCKET, "received": -1}, {**BUCKET, "duplicates": -1}],
    signals.SourceStats: [{**SOURCE_STATS, "errorRate": 1.5}, {**SOURCE_STATS, "lagSeconds": -1}],
    signals.SourceStatsReport: [{**SOURCE_STATS_REPORT, "from": T2, "to": T0}],
    inventory.ServiceOwner: [{"id": "lhofer", "displayName": ""}],
    inventory.Service: [
        _with(WORKPLACE, id="1042"),
        _with(WORKPLACE, id="AT-1042"),
        _with(WORKPLACE, entityId="device:aa-1042"),
        _with(WORKPLACE, criticality="tier4"),
    ],
    inventory.ServiceInstance: [
        _with(WORKPLACE_PROD, environment="prod"),
        _with(WORKPLACE_PROD, id="AA-1043"),
        _with(WORKPLACE_PROD, entityId="service:at-1043"),
    ],
    inventory.ServiceDetail: [
        {"service": FINANCE_FILES, "owner": NAMMANN, "instances": []},
        {"service": FINANCE_FILES, "owner": RHUBER, "instances": [WORKPLACE_PROD]},
    ],
    inventory.ServiceQuery: [{"criticality": ["critical"]}],
    inventory.HostContext: [
        _with(HOST_CONTEXT, serviceInstance=FINANCE_FILES_PROD),
        _with(HOST_CONTEXT, owner=RHUBER),
        _with(HOST_CONTEXT, hostEntityId="user:jmeier"),
    ],
    inventory.TicketServices: [{"ticketId": "SEC-INC-48213"}],
    portal.Entitlement: [
        _without(ENTITLEMENT, "serviceId"),
        _with(ENTITLEMENT_GROUP, groupId=None),
        _with(ENTITLEMENT, sodConflictsWith=["payments-release"]),
    ],
    portal.EntitlementQuery: [{"kind": "superuser"}],
    portal.FirewallObject: [
        {"id": "device:fs-zh01", "kind": "device", "name": "FS-ZH01"},
        {"id": "zone:dmz", "kind": "zone", "name": "DMZ", "environment": "PROD"},
        {"id": "service_instance:at-1108", "kind": "service_instance", "name": "Finance"},
    ],
    portal.FirewallObjectQuery: [{}, {"environment": "STAGING"}],
    portal.SodConflict: [
        {"conflictsWith": "payments-entry"},
        {"entitlementId": "payments-release", "conflictsWith": "Payments Entry"},
    ],
    portal.SecurityReportCreate: [
        _with(SECURITY_REPORT_CREATE, description=""),
        _with(SECURITY_REPORT_CREATE, description="x" * 2001),
        _with(SECURITY_REPORT_CREATE, category="I clicked a link"),
        _with(SECURITY_REPORT_CREATE, affected=["the finance laptop of my colleague"]),
        _with(SECURITY_REPORT_CREATE, affected=[]),
        _with(SECURITY_REPORT_CREATE, affected=["my_mail", "my_mail"]),
        _with(SECURITY_REPORT_CREATE, priority="critical"),
        _with(SECURITY_REPORT_CREATE, mailSubject="Outstanding invoice"),
    ],
    portal.PortalAccessRequestCreate: [
        _with(ACCESS_REQUEST_CREATE, entitlementId="Admin rights on everything please"),
        _with(ACCESS_REQUEST_CREATE, forUserId="Tom Meyer"),
        _with(ACCESS_REQUEST_CREATE, endsAt="2026-11-01T07:00:00Z"),
        _with(ACCESS_REQUEST_CREATE, justification=""),
        _with(ACCESS_REQUEST_CREATE, justification="x" * 2001),
        _with(ACCESS_REQUEST_CREATE, assignmentGroupId="soc-l1"),
        _with(ACCESS_REQUEST_CREATE, classification="internal"),
        _with(ACCESS_REQUEST_CREATE, comment="urgent"),
    ],
    portal.PortalFirewallRequestCreate: [
        _with(FIREWALL_REQUEST_CREATE, sourceId="ip:192.0.2.17"),
        _with(FIREWALL_REQUEST_CREATE, destinationId="any server"),
        _with(FIREWALL_REQUEST_CREATE, destinationId="service_instance:at-1302"),
        _with(FIREWALL_REQUEST_CREATE, service="tcp/8080"),
        _with(FIREWALL_REQUEST_CREATE, environment="STAGING"),
        _with(FIREWALL_REQUEST_CREATE, ports=[8080]),
        _with(FIREWALL_REQUEST_CREATE, assigneeId="msteiner"),
        _without(FIREWALL_REQUEST_CREATE, "justification"),
    ],
    portal.MyRequestQuery: [{"status": "mine"}],
    portal.MyRequest: [
        _with(MY_REQUEST, state="in_progress"),
        _with(MY_REQUEST, type="incident"),
        _with(MY_REQUEST, assignmentGroupId="soc-l1"),
        _with(MY_ACCESS_REQUEST, reportOutcome="no_threat"),
    ],
    flows.FlowTestReport: [
        {**REPORT_OK, "coveragePercent": 100.5},
        {**REPORT_OK, "testsRun": 0},
        {**REPORT_OK, "testsFailed": 1},
        {**REPORT_OK, "testsFailed": 7, "passed": False},
        _without(REPORT_OK, "ranAt"),
    ],
    flows.FlowVersion: [
        _with(FLOW_V1, promotedBy="sbrunner"),
        _with(FLOW_V1, promotedAt=None),
        _with(FLOW_V1, promotedBy=None, promotedAt=None),
        _with(FLOW_V1, testReport=REPORT_LOW),
        _with(FLOW_V1, testReport={**REPORT_OK, "passed": False, "testsFailed": 1}),
        _with(FLOW_V1, testReport=None),
        _with(FLOW_V1, environment="TEST"),
        _with(FLOW_V2, environment="none"),
        _with(FLOW_V2, promotedBy="admin2", promotedAt=T2),
        _with(FLOW_V2, deployedBy=None, deployedAt=None),
        _with(FLOW_V3, status="tested"),
        _with(FLOW_V3, testReport=REPORT_OK),
        _with(FLOW_V3, deployedBy="sbrunner", deployedAt=T2),
        _with(FLOW_V1, commitSha="9fceb02"),
        _with(FLOW_V1, branch="main..evil"),
        _with(FLOW_V1, branch="-x"),
        _without(FLOW_V1, "testSha256"),
        _with(FLOW_V1, notebookSha256="ABC"),
        _with(FLOW_V1, status="approved"),
        _with(FLOW_V1, environment="DEV"),
    ],
    flows.Flow: [
        _with(FLOW, prodVersion=2),
        _with(FLOW, testVersion=None),
        _with(FLOW, versions=[FLOW_V2, FLOW_V1, FLOW_V3]),
        _with(FLOW, versions=[FLOW_V1, _with(FLOW_V2, version=3), _with(FLOW_V1, version=4)]),
        _with(FLOW_ENRICH, enabled=True),
        _with(FLOW, stage="respond"),
        _with(FLOW, sourceId="Defender XDR"),
        _with(FLOW, repositoryPath="../etc/"),
    ],
    flows.FlowVersionRef: [
        {"flowId": "defender-xdr-normalise", "version": 0, "commitSha": COMMIT_3}
    ],
    flows.FlowSyncResult: [{"syncedAt": T2, "headCommitSha": "HEAD"}],
    flows.FlowDeploy: [{}, {"commitSha": "main"}],
    flows.FlowPromote: [
        {"commitSha": COMMIT_2, "notebookSha256": SHA_V2, "testSha256": SHA_T2},
        {"commitSha": COMMIT_2, "notebookSha256": SHA_V2, "note": "x"},
    ],
    flows.FlowToggle: [{}, {"reason": ""}],
    flows.FlowRunQuery: [{"environment": "none"}, {"environment": "DEV"}],
    flows.FlowRun: [
        _with(FLOW_RUN, endedAt=None),
        _with(FLOW_RUN, endedAt="2026-10-27T07:00:00Z"),
        _with(FLOW_RUN, rejectedCount=-1),
        _with(FLOW_RUN, status="done"),
        _with(FLOW_RUN, environment="none"),
        _without(FLOW_RUN, "environment"),
        _with(FLOW_RUN, records=[{"title": "x"}]),
    ],
    flows.NotebookOutput: [
        {"kind": "image"},
        {"kind": "text", "imagePngBase64": PNG_1PX},
        {"kind": "image", "imagePngBase64": "<svg onload=alert(1)>"},
        {"kind": "html", "text": "<script>alert(1)</script>"},
    ],
    flows.NotebookCell: [
        {"index": 0, "cellType": "code", "source": "x", "html": "<b>x</b>"},
        {"index": 0, "cellType": "markdown", "source": "x", "outputs": [{"kind": "text"}]},
        {"index": -1, "cellType": "code", "source": "x"},
    ],
    flows.RenderedNotebook: [{"notebookSha256": SHA_V1}],
    flows.FlowVersionContent: [
        {"flowId": "defender-xdr-normalise", "version": 1, "notebook": RENDERED_NOTEBOOK}
    ],
    automations.AutomationTrigger: [
        {"kind": "signal_received"},
        {"kind": "ticket_created", "signalKind": "alert"},
        {"kind": "state_changed", "ticketTypes": ["incident"]},
        {"kind": "signal_received", "signalKind": "alert", "ticketTypes": ["incident"]},
        {"kind": "cron"},
    ],
    automations.AutomationCondition: [
        {"field": "title", "op": "equals", "value": "x"},
        {"field": "severity", "op": "in", "value": "critical"},
        {"field": "severity", "op": "equals", "value": ["critical"]},
        {"field": "severity", "op": "in", "value": []},
    ],
    automations.AutomationRule: [
        _with(AUTOMATION_RULE, requiresApproval=False),
        _with(AUTOMATION_RULE, enabledBy=None),
        _with(AUTOMATION_RULE, enabledBy="pfrei"),
        _with(AUTOMATION_RULE, enableRequestedBy=None, enableRequestedAt=None),
        _with(AUTOMATION_RULE, enableRequestedAt=None),
        _with(AUTOMATION_ISOLATE, enabled=True),
        _with(AUTOMATION_ISOLATE, requiresApproval=False, maxRiskClass="low", enabled=False),
    ],
    automations.AutomationToggle: [{}, {"reason": ""}],
    automations.AutomationRun: [
        _with(AUTOMATION_RUN, playbookRunId=None),
        _with(AUTOMATION_RUN, ticketId=None),
        _with(AUTOMATION_RUN, status="maybe"),
    ],
    shifts.HandoverItem: [{"ticketId": "SEC-INC-48213", "kind": "gossip"}],
    shifts.ShiftHandover: [
        _with(SHIFT_HANDOVER, acknowledgedBy="avogel"),
        _with(SHIFT_HANDOVER, acknowledgedAt=None),
        _with(SHIFT_HANDOVER, shiftEnd="2026-10-26T21:00:00Z"),
        _with(SHIFT_HANDOVER, openItems=[HANDOVER_ITEM, HANDOVER_ITEM]),
    ],
    shifts.ShiftHandoverCreate: [
        {
            "team": "soc-l1",
            "shiftStart": "2026-10-27T06:00:00Z",
            "shiftEnd": "2026-10-27T06:00:00Z",
            "notesMd": "x",
        },
        {"team": "soc-l1", "shiftStart": T0, "shiftEnd": T1, "notesMd": ""},
    ],
    shifts.ShiftHandoverQuery: [{"limit": 101}],
}


REPORT_CONVERT: Json = {
    "title": "Phishing mail with invoice ZIP opened by J. Meier",
    "priority": "high",
    "classification": "confidential",
    "assignmentGroupId": "soc-l2",
    "noteMd": "Same campaign as the Defender alert on LAPTOP-ZH-0412.",
    "outcome": "Confirmed as phishing. A case was opened and your laptop was isolated.",
}
REPORT_JOIN: Json = {
    "incidentId": "SEC-INC-48213",
    "outcome": "Thank you. This mail belongs to a case we are already working on.",
}
FINDING_DETAILS: Json = {
    "ticketId": "SEC-FND-50140",
    "source": "regulator",
    "authority": "FINMA",
    "reference": "FINMA-2026-AUD-07",
    "remediationOwnerId": "avogel",
    "dueAt": "2027-03-31T17:00:00Z",
    "evidenceRefs": [{"label": "CMDB coverage report", "ref": "SEC-VUL-50160"}],
}
EXCEPTION_DETAILS: Json = {
    "ticketId": "SEC-EXC-50210",
    "riskOwnerId": "rhuber",
    "riskStatement": "Legacy Windows server on Payments Hub TEST cannot be patched.",
    "compensatingControls": [
        {"description": "Host isolated in its own zone, SMB blocked from clients."},
        {"description": "Daily EDR scan and alert on any logon.", "controlId": "edr-coverage"},
    ],
    "requestedAt": "2026-03-20T09:00:00Z",
    "approvedAt": "2026-03-31T10:00:00Z",
    "expiresAt": "2027-03-31T10:00:00Z",
    "reminderAt": "2027-03-01T10:00:00Z",
    "coveredTicketIds": ["SEC-VUL-50170"],
}
APPLICABILITY: Json = {
    "ticketId": "SEC-ADV-50190",
    "status": "applicable",
    "checkedAt": T2,
    "criteria": ["CVE-2026-2171", "vpn-appliance < 7.4.2"],
    "matchedServiceIds": ["AA-1520"],
    "matchedHostIds": ["device:vpn-zh-01", "device:vpn-ge-01"],
}
ADVISORY_CHILD: Json = {
    "type": "vulnerability",
    "title": "Patch the VPN appliances (CVE-2026-2171)",
    "priority": "critical",
    "assignmentGroupId": "vulnerability-management",
    "serviceIds": ["AA-1520"],
    "dueAt": "2026-11-03T17:00:00Z",
}

VALID |= {
    ticket_details.SecurityReportConvert: [REPORT_CONVERT, REPORT_JOIN],
    ticket_details.SecurityReportConversion: [
        {
            "reportId": "SEC-RPT-50120",
            "incident": INCIDENT,
            "created": False,
            "signalIds": [UUID_E],
        }
    ],
    ticket_details.SecurityReportClose: [
        {"reason": "marketing_or_spam"},
        {
            "reason": "no_threat",
            "noteMd": "Caller was the real IT service desk.",
            "outcome": "We checked the call: it really was our IT service desk.",
        },
    ],
    ticket_details.FindingDetails: [
        FINDING_DETAILS,
        {
            "ticketId": "SEC-FND-50141",
            "source": "internal_audit",
            "reference": "IA-2026-14",
            "remediationOwnerId": "pfrei",
            "dueAt": "2027-01-31T17:00:00Z",
        },
    ],
    ticket_details.FindingDetailsCreate: [
        _without(FINDING_DETAILS, "ticketId"),
        {
            "source": "pentest",
            "reference": "PT-2026-03",
            "remediationOwnerId": "pfrei",
            "dueAt": "2027-01-31T17:00:00Z",
        },
    ],
    ticket_details.FindingDetailsUpdate: [{"dueAt": "2027-04-30T17:00:00Z"}],
    ticket_details.CompensatingControl: [{"description": "Host isolated in its own zone."}],
    ticket_details.ExceptionDetails: [
        EXCEPTION_DETAILS,
        {
            **EXCEPTION_DETAILS,
            "approvedAt": None,
            "expiresAt": "2026-11-19T17:00:00Z",
            "reminderAt": "2026-10-20T17:00:00Z",
        },
    ],
    ticket_details.ExceptionDetailsUpdate: [{"riskOwnerId": "msteiner"}],
    ticket_details.AdvisoryApplicability: [
        APPLICABILITY,
        {"ticketId": "SEC-ADV-50191", "status": "not_applicable", "checkedAt": T2},
        {
            "ticketId": "SEC-ADV-50191",
            "status": "unknown",
            "checkedAt": T2,
            "message": "Inventory unreachable",
        },
    ],
    ticket_details.AdvisoryChild: [
        ADVISORY_CHILD,
        {
            "type": "threat_hunt",
            "title": "Hunt for VPN appliance exploitation",
            "priority": "high",
            "assignmentGroupId": "soc-l2",
        },
    ],
    ticket_details.AdvisoryChildrenCreate: [{"items": [ADVISORY_CHILD]}],
}

INVALID |= {
    ticket_details.SecurityReportConvert: [
        _without(REPORT_CONVERT, "title"),
        _without(REPORT_CONVERT, "outcome"),
        {**REPORT_JOIN, "incidentId": "SEC-RPT-50120"},
        {**REPORT_JOIN, "title": "x"},
    ],
    ticket_details.SecurityReportConversion: [
        {"reportId": "SEC-INC-48213", "incident": INCIDENT, "created": True},
        {"reportId": "SEC-RPT-50120", "incident": FINDING, "created": True},
    ],
    ticket_details.SecurityReportClose: [
        {"reason": "converted_to_case"},
        {"reason": "boring"},
        {"reason": "no_threat", "outcome": "x" * 501},
    ],
    ticket_details.FindingDetails: [
        _without(FINDING_DETAILS, "authority"),
        {**FINDING_DETAILS, "source": "pentest"},
        {**FINDING_DETAILS, "ticketId": "SEC-VUL-50140"},
        {**FINDING_DETAILS, "source": "rumour"},
        _without(FINDING_DETAILS, "remediationOwnerId"),
    ],
    ticket_details.FindingDetailsCreate: [
        _without(_without(FINDING_DETAILS, "ticketId"), "authority"),
        {**_without(FINDING_DETAILS, "ticketId"), "source": "pentest"},
        _without(_without(FINDING_DETAILS, "ticketId"), "dueAt"),
    ],
    ticket_details.FindingDetailsUpdate: [{}, {"source": "pentest"}],
    ticket_details.CompensatingControl: [{"description": ""}],
    ticket_details.ExceptionDetails: [
        {
            **EXCEPTION_DETAILS,
            "expiresAt": "2027-04-01T10:00:00Z",
            "reminderAt": "2027-03-02T10:00:00Z",
        },
        {**EXCEPTION_DETAILS, "reminderAt": "2027-03-24T10:00:00Z"},
        {**EXCEPTION_DETAILS, "expiresAt": "2026-03-01T10:00:00Z"},
        {**EXCEPTION_DETAILS, "approvedAt": "2026-03-01T10:00:00Z"},
        {**EXCEPTION_DETAILS, "compensatingControls": []},
        {**EXCEPTION_DETAILS, "coveredTicketIds": ["SEC-EXC-50210"]},
        {**EXCEPTION_DETAILS, "ticketId": "SEC-FND-50210"},
    ],
    ticket_details.ExceptionDetailsUpdate: [{}, {"reminderAt": T2}],
    ticket_details.AdvisoryApplicability: [
        {**APPLICABILITY, "matchedServiceIds": [], "matchedHostIds": []},
        {**APPLICABILITY, "status": "not_applicable"},
        {**APPLICABILITY, "matchedHostIds": ["user:jmeier"]},
        {**APPLICABILITY, "ticketId": "SEC-HUN-50190"},
        {**APPLICABILITY, "status": "maybe"},
    ],
    ticket_details.AdvisoryChild: [
        {**ADVISORY_CHILD, "type": "incident"},
        {**ADVISORY_CHILD, "serviceIds": ["AT-1520"]},
    ],
    ticket_details.AdvisoryChildrenCreate: [{"items": []}],
}


INBOX_STEP_DONE: Json = {
    "step": 1,
    "label": "line_manager",
    "status": "approved",
    "decidedAt": T2,
    "approverId": "msteiner",
    "approverName": "M. Steiner",
}
INBOX_ENTITLEMENT: Json = {
    "id": "payments-release",
    "name": "Release payments",
    "kind": "application_role",
}
INBOX_RULE: Json = {
    "sourceId": "service_instance:at-1302",
    "sourceName": "Payments Hub TEST",
    "destinationId": "zone:vendor-maintenance",
    "destinationName": "Vendor maintenance",
    "service": "ssh",
    "environment": "TEST",
    "temporaryUntil": "2026-11-06T18:00:00Z",
}
INBOX_ACTION: Json = {"actionId": "endpoint.isolate", "title": "Isolate device", "targetCount": 1}
INBOX_SESSION: Json = {"targetEntityId": "device:fs-zh01", "role": "server-admin"}
INBOX_ACCESS: Json = {
    "subjectType": "ticket",
    "subjectId": "ACC-REQ-50131",
    "ticketId": "ACC-REQ-50131",
    "ticketType": "access_request",
    "title": "Payments Hub: release payments for jmeier",
    "requestedBy": "jmeier",
    "requesterName": "J. Meier",
    "requestedForId": "jmeier",
    "requestedForName": "J. Meier",
    "requestedAt": T1,
    "riskClass": "high",
    "entitlement": INBOX_ENTITLEMENT,
    "step": 2,
    "stepsTotal": 2,
    "steps": [INBOX_STEP_DONE, {"step": 2, "label": "service_owner", "status": "pending"}],
    "rule": "routed_access_request",
    "sodConflicts": [SOD_CONFLICT],
}
INBOX_RUN: Json = {
    "subjectType": "action_run",
    "subjectId": UUID_C,
    "approvalId": UUID_B,
    "ticketId": "SEC-INC-48213",
    "ticketType": "incident",
    "title": None,
    "requestedBy": "rkeller",
    "requesterName": "R. Keller",
    "requestedAt": T0,
    "riskClass": "critical",
    "action": INBOX_ACTION,
    "step": 1,
    "stepsTotal": 2,
    "steps": [
        {"step": 1, "label": "responder_or_approver", "status": "pending"},
        {"step": 2, "label": "approver", "status": "pending"},
    ],
    "rule": "action_two_approvals",
}
INBOX_FIREWALL: Json = {
    "subjectType": "ticket",
    "subjectId": "FW-REQ-50150",
    "ticketId": "FW-REQ-50150",
    "ticketType": "firewall_request",
    "title": "SSH from Payments Hub TEST to Vendor maintenance (TEST)",
    "requestedBy": "jmeier",
    "requestedAt": T1,
    "firewallRule": INBOX_RULE,
    "step": 1,
    "stepsTotal": 2,
    "steps": [
        {"step": 1, "label": "data_owner", "status": "pending"},
        {"step": 2, "label": "team_approver", "status": "pending"},
    ],
    "rule": "owner_then_team",
}
ACCESS_INBOX: Json = {
    "subjectType": "access_session",
    "subjectId": UUID_A,
    "approvalId": UUID_B,
    "ticketId": "SEC-INC-48213",
    "ticketType": "incident",
    "title": "Malware contained on LAPTOP-ZH-0412",
    "requestedBy": "rkeller",
    "requestedAt": T0,
    "access": INBOX_SESSION,
    "step": 1,
    "stepsTotal": 1,
    "steps": [{"step": 1, "label": "approver", "status": "pending"}],
    "rule": "access_session",
}
PROGRESS_STEP: Json = {"step": 1, "label": "line_manager", "status": "pending"}
TARGET: Json = {"entityId": "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13", "kind": "mail"}

VALID |= {
    approvals.ApprovalProgressStep: [
        PROGRESS_STEP,
        {"step": 2, "label": "service_owner", "status": "rejected", "decidedAt": T2},
        {"step": 2, "label": "service_owner", "status": "skipped"},
    ],
    inbox.ApprovalInboxStep: [INBOX_STEP_DONE, PROGRESS_STEP],
    inbox.ApprovalInboxEntitlement: [INBOX_ENTITLEMENT],
    inbox.ApprovalInboxFirewallRule: [INBOX_RULE],
    inbox.ApprovalInboxAction: [INBOX_ACTION],
    inbox.ApprovalInboxAccess: [INBOX_SESSION],
    inbox.ApprovalInboxItem: [INBOX_ACCESS, INBOX_RUN, INBOX_FIREWALL, ACCESS_INBOX],
    inbox.ApprovalInboxQuery: [{}, {"subjectType": "ticket", "limit": 20}],
    actions.ActionTarget: [
        TARGET,
        {
            "entityId": "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13",
            "kind": "mail",
            "label": "Offene Rechnung 2026-10 / Outstanding invoice",
            "ownerName": "J. Meier",
        },
    ],
    platform.QueueSlaCounts: [{}, {"atRisk": 1, "breached": 0}],
}
VALID[tickets.TicketQuery].append(
    {"slaStatus": ["at_risk", "breached"], "sort": "slaDueAt", "order": "asc"}
)
VALID[portal.MyRequest].append(
    {
        **MY_ACCESS_REQUEST,
        "state": "rejected",
        "approvalSteps": [
            {"step": 1, "label": "line_manager", "status": "rejected", "decidedAt": T2},
            {"step": 2, "label": "service_owner", "status": "skipped"},
        ],
    }
)

INVALID |= {
    approvals.ApprovalProgressStep: [
        {**PROGRESS_STEP, "decidedAt": T2},
        {"step": 2, "label": "service_owner", "status": "skipped", "decidedAt": T2},
        {**PROGRESS_STEP, "label": "jmeier"},
        {**PROGRESS_STEP, "approverId": "msteiner"},
    ],
    inbox.ApprovalInboxStep: [
        {**PROGRESS_STEP, "approverId": "msteiner"},
        {"step": 1, "label": "line_manager", "status": "approved", "decidedAt": T2},
    ],
    inbox.ApprovalInboxEntitlement: [{"id": "payments-release", "name": "", "kind": "role"}],
    inbox.ApprovalInboxFirewallRule: [{**INBOX_RULE, "service": "telnet"}],
    inbox.ApprovalInboxAction: [{**INBOX_ACTION, "targetCount": -1}],
    inbox.ApprovalInboxAccess: [{"targetEntityId": "device:fs-zh01", "role": ""}],
    inbox.ApprovalInboxItem: [
        {**INBOX_ACCESS, "approvalId": UUID_B},
        {**INBOX_RUN, "approvalId": None},
        {**INBOX_ACCESS, "ticketType": "incident"},
        {**INBOX_ACCESS, "stepsTotal": 3},
        {**INBOX_ACCESS, "step": 3},
        {**INBOX_ACCESS, "subjectId": "ACC-REQ-50132"},
        _without(INBOX_ACCESS, "rule"),
    ],
    inbox.ApprovalInboxQuery: [{"limit": 0}, {"subjectType": "mail"}],
    actions.ActionTarget: [{**TARGET, "kind": "device"}, _without(TARGET, "kind")],
    platform.QueueSlaCounts: [{"atRisk": -1}],
}
INVALID[tickets.TicketQuery] += [{"slaStatus": ["late"]}, {"sort": "sla"}]
INVALID[platform.Queue].append(
    {
        "id": "mine",
        "name": "Mine",
        "kind": "assigned_to_me",
        "count": 1,
        "slaCounts": {"atRisk": 1, "breached": 1},
    }
)
INVALID[actions.ActionRun].append({**ACTION_RUN, "targetDetails": [TARGET]})
INVALID[portal.MyRequest].append(
    {**MY_ACCESS_REQUEST, "approvalSteps": [{**PROGRESS_STEP, "step": 2}]}
)
INVALID[tickets.Ticket].append({**INCIDENT, "descriptionHtml": "x" * 200_001})


UUID_G = "5a7c9e1b-3d5f-4a7c-9e1b-3d5f7a9c1e3b"
UUID_H = "8c1e3a5f-7b9d-4c1e-8a5f-7b9d1c3e5a7f"
COMMIT_4 = "c3499c2729730a7f807efb8676a92dcb6f8a3f8f"
TAG_TESTING: Json = {
    "id": "testing",
    "label": "Test item",
    "description": "Canaries, scenario runs and operator rehearsals. Set by KNOTS only.",
    "kind": "system",
    "color": "warning",
}
TAG_MIGRATED: Json = {
    "id": "migrated-history",
    "label": "Migrated history",
    "description": "Imported from the previous ticket system. Set by KNOTS only.",
    "kind": "system",
}
TAG_THIRD_PARTY: Json = {
    "id": "third-party",
    "label": "Third party",
    "description": "A supplier or service provider is involved.",
    "kind": "team",
    "color": "accent",
    "active": True,
    "createdBy": "pfrei",
    "createdAt": T0,
    "updatedBy": "pfrei",
    "updatedAt": T1,
}
CANARY_TICKET: Json = {
    "id": "SEC-INC-50300",
    "type": "incident",
    "title": "Canary: Defender XDR end-to-end check",
    "state": "resolved",
    "priority": "low",
    "classification": "internal",
    "assignmentGroupId": "knots-canary",
    "createdAt": T1,
    "closedAt": T2,
    "source": "defender-xdr",
    "tags": ["testing"],
}
TAGGED_INCIDENT: Json = {**INCIDENT, "tags": ["phishing-campaign-2026-10", "third-party"]}
FLOW_V2_DEGRADED: Json = {
    **FLOW_V2,
    "environment": "PROD",
    "status": "degraded",
    "promotedBy": "admin2",
    "promotedAt": T2,
    "degradedAt": "2026-10-27T09:45:00Z",
    "degradedCanaryRunId": UUID_G,
}
FLOW_V1_RETIRED: Json = {**FLOW_V1, "status": "retired", "environment": "none"}
FLOW_DEGRADED: Json = {
    **FLOW,
    "testVersion": None,
    "prodVersion": 2,
    "rollbackVersion": 1,
    "versions": [FLOW_V1_RETIRED, FLOW_V2_DEGRADED, FLOW_V3],
}
SCENARIO_INPUT: Json = {
    "product": "defender-xdr",
    "kind": "alert",
    "payloadRef": "payloads/credential-stealer.json",
}
EXPECTED_SIGNAL: Json = {
    "id": "stealer-alert",
    "kind": "alert",
    "severity": "high",
    "entityRefs": ["device:canary-ws-01", "ip:198.51.100.250"],
    "titlePattern": "^Credential stealer",
}
EXPECTED_WORK_ITEM: Json = {
    "id": "work-item",
    "type": "incident",
    "priority": "high",
    "assignmentGroupId": "soc-l2",
}
EXPECTED_SECTION: Json = {"id": "endpoint-section", "kind": "endpoint"}
EXPECTED_AUTOMATION: Json = {
    "id": "isolate-dry-run",
    "ruleId": "isolate-critical-edr",
    "outcome": "succeeded",
}
SCENARIO_EXPECT: Json = {
    "signals": [EXPECTED_SIGNAL],
    "workItem": EXPECTED_WORK_ITEM,
    "contextSections": [EXPECTED_SECTION, {"id": "network-section", "kind": "network"}],
    "automationRuns": [EXPECTED_AUTOMATION],
}
FLOW_SCENARIO: Json = {
    "id": "credential-stealer",
    "flowId": "defender-xdr-normalise",
    "name": "Credential stealer on a client",
    "description": "A high Defender alert with device and C2 evidence becomes an incident.",
    "path": "flows/defender-xdr-normalise/scenarios/credential-stealer.yaml",
    "sha256": SHA_T2,
    "inputs": [SCENARIO_INPUT],
    "expect": SCENARIO_EXPECT,
}
SCENARIO_NEGATIVE: Json = {
    "id": "informational-only",
    "flowId": "defender-xdr-normalise",
    "name": "Informational alert stays a signal",
    "path": "flows/defender-xdr-normalise/scenarios/informational-only.yaml",
    "sha256": SHA_V2,
    "inputs": [{**SCENARIO_INPUT, "payloadRef": "payloads/informational.json"}],
    "expect": {
        "signals": [{"id": "info-signal", "kind": "alert", "severity": "informational"}],
        "workItem": {"id": "no-work-item", "none": True},
    },
}
SCENARIO_FAILURE: Json = {
    "expectationId": "stealer-alert",
    "reason": "mismatch",
    "fields": ["entityRefs"],
}
SCENARIO_RUN: Json = {
    "id": UUID_G,
    "flowId": "defender-xdr-normalise",
    "version": 2,
    "commitSha": COMMIT_2,
    "scenarioId": "credential-stealer",
    "scenarioSha256": SHA_T2,
    "environment": "TEST",
    "status": "passed",
    "startedAt": T1,
    "endedAt": "2026-10-27T08:05:40Z",
    "startedBy": "sbrunner",
}
SCENARIO_RUN_FAILED: Json = {
    **SCENARIO_RUN,
    "id": UUID_H,
    "version": 3,
    "commitSha": COMMIT_3,
    "status": "failed",
    "failures": [SCENARIO_FAILURE],
}
AUTOMATION_SCENARIO_RUN: Json = {
    **_without(SCENARIO_RUN, "flowId"),
    "automationId": "isolate-critical-edr",
    "version": None,
    "scenarioId": "critical-alert-isolates",
    "environment": "CI",
    "startedBy": None,
}
SHADOW_RUN: Json = {
    "id": UUID_H,
    "flowId": "defender-xdr-normalise",
    "candidateVersion": 2,
    "candidateCommitSha": COMMIT_2,
    "prodVersion": 1,
    "status": "completed",
    "startedAt": T1,
    "endedAt": T2,
    "startedBy": "sbrunner",
    "batchesPlanned": 3,
    "batches": 3,
    "same": 52,
    "changed": 2,
    "new": 0,
    "missing": 0,
    "changedFields": [{"field": "severity", "count": 2}],
}
SEVERITY_CHANGED_1: Json = {"field": "severity", "count": 1}
SEVERITY_CHANGED_3: Json = {"field": "severity", "count": 3}
CANARY_STEPS: list[JsonValue] = [
    {"name": "event_injected", "status": "passed", "durationMs": 40},
    {"name": "signal_stored", "status": "passed", "durationMs": 2100},
    {"name": "work_item_correlated", "status": "passed", "durationMs": 1800},
    {"name": "context_sections", "status": "passed", "durationMs": 3200},
    {"name": "automation_dry_run", "status": "skipped"},
    {"name": "closed", "status": "passed", "durationMs": 300},
]
CANARY_RUN: Json = {
    "id": UUID_G,
    "flowId": "defender-xdr-normalise",
    "version": 2,
    "trigger": "promotion",
    "status": "failed",
    "startedAt": "2026-10-27T09:31:00Z",
    "endedAt": "2026-10-27T09:45:00Z",
    "steps": [
        {"name": "event_injected", "status": "passed", "durationMs": 40},
        {
            "name": "signal_stored",
            "status": "failed",
            "durationMs": 840_000,
            "message": "No signal in 14 min; 1 record rejected (entityRefs).",
        },
    ],
}
CANARY_PASSED: Json = {
    "id": UUID_H,
    "flowId": "defender-xdr-normalise",
    "version": 1,
    "trigger": "rollback",
    "status": "passed",
    "startedAt": "2026-10-27T10:00:00Z",
    "endedAt": "2026-10-27T10:00:08Z",
    "steps": CANARY_STEPS,
    "ticketId": "SEC-INC-50300",
}
CANARY_HEALTH: Json = {
    "subject": "flow",
    "flowId": "defender-xdr-normalise",
    "name": "Defender XDR: normalise alerts",
    "version": 2,
    "status": "failing",
    "lastRunId": UUID_G,
    "lastRunAt": "2026-10-27T09:31:00Z",
    "lastFailureAt": "2026-10-27T09:45:00Z",
    "lastFailedStep": "signal_stored",
    "consecutiveFailures": 1,
    "degraded": True,
    "rollbackVersion": 1,
}
CANARY_HEALTH_AUTOMATION: Json = {
    "subject": "automation",
    "automationId": "phishing-triage-on-report",
    "name": "Phishing triage for reported mails",
    "status": "passing",
    "lastRunId": UUID_H,
    "lastRunAt": "2026-10-27T09:30:00Z",
}


def _check(name: str, **extra: JsonValue) -> Json:
    return {"name": name, "passed": True, **extra}


LINT_CLEAN: Json = {"blocking": 0, "warnings": 0, "waived": 0, "waiverIds": []}
GATE_CHECKS: list[JsonValue] = [
    _check("unit_test"),
    _check("test_run"),
    _check("scenarios", scenarioIdsPassed=["credential-stealer", "informational-only"]),
    _check("shadow", shadowBatches=3, shadowBatchesRequired=3, shadowRunIds=[UUID_H]),
    _check("lint", lint=LINT_CLEAN),
    _check("four_eyes"),
]
PROMOTION_GATE: Json = {
    "flowId": "defender-xdr-normalise",
    "version": 2,
    "commitSha": COMMIT_2,
    "allowed": True,
    "checks": GATE_CHECKS,
    "shadowBatchesRequired": 3,
    "evaluatedAt": T2,
}
GATE_REFUSED: Json = {
    **PROMOTION_GATE,
    "version": 3,
    "commitSha": COMMIT_3,
    "allowed": False,
    "checks": [
        {"name": "unit_test", "passed": False, "refusal": "test_insufficient"},
        _check("test_run"),
        {
            "name": "scenarios",
            "passed": False,
            "refusal": "scenarios_failed",
            "scenarioIdsFailed": ["credential-stealer"],
            "scenarioIdsMissing": ["informational-only"],
        },
        {
            "name": "shadow",
            "passed": False,
            "refusal": "shadow_insufficient",
            "shadowBatches": 1,
            "shadowBatchesRequired": 3,
        },
        {
            "name": "lint",
            "passed": False,
            "refusal": "lint_blocking",
            "lint": {"blocking": 1, "warnings": 2, "waived": 0, "waiverIds": []},
        },
        {"name": "four_eyes", "passed": False, "refusal": "own_commit"},
    ],
}

VALID |= {
    tags.Tag: [TAG_TESTING, TAG_MIGRATED, TAG_THIRD_PARTY],
    tags.TagQuery: [{}, {"kind": "team", "includeInactive": True}],
    tags.TagCreate: [
        {"id": "regulator-visible", "label": "Regulator visible", "color": "danger"},
        {"id": "lessons-learned", "label": "Lessons learned"},
    ],
    tags.TagUpdate: [{"active": False}, {"label": "Third party (supplier)", "color": "warning"}],
    tags.TicketTagAdd: [{"tagId": "third-party"}],
    flows.FlowRollback: [
        {"fromVersion": 2, "toVersion": 1, "reason": "Canary failed after the promotion."}
    ],
    content_tests.ScenarioInput: [SCENARIO_INPUT, {**SCENARIO_INPUT, "offsetSeconds": 90}],
    content_tests.ExpectedSignal: [EXPECTED_SIGNAL, {"id": "any-event", "kind": "event"}],
    content_tests.ExpectedWorkItem: [
        EXPECTED_WORK_ITEM,
        {"id": "no-work-item", "none": True},
        {"id": "canary-item", "type": "incident", "tags": ["testing"]},
    ],
    content_tests.ExpectedContextSection: [
        EXPECTED_SECTION,
        {"id": "sandbox-down", "kind": "sandbox", "status": "unavailable", "nonEmpty": False},
    ],
    content_tests.ExpectedAutomationRun: [EXPECTED_AUTOMATION],
    content_tests.ScenarioExpectation: [SCENARIO_EXPECT, {"workItem": EXPECTED_WORK_ITEM}],
    content_tests.FlowScenario: [
        FLOW_SCENARIO,
        SCENARIO_NEGATIVE,
        {
            **_without(FLOW_SCENARIO, "flowId"),
            "id": "critical-alert-isolates",
            "automationId": "isolate-critical-edr",
            "path": "flows/automations/isolate-critical-edr/scenarios/critical-alert-isolates.yaml",
        },
    ],
    content_tests.ScenarioFailure: [
        SCENARIO_FAILURE,
        {"expectationId": "work-item", "reason": "missing"},
    ],
    content_tests.ScenarioRun: [
        SCENARIO_RUN,
        SCENARIO_RUN_FAILED,
        AUTOMATION_SCENARIO_RUN,
        {
            **SCENARIO_RUN,
            "status": "running",
            "endedAt": None,
        },
        {**SCENARIO_RUN, "status": "error", "errorSummary": "TimeoutError: tenant not ready"},
    ],
    content_tests.ScenarioRunCreate: [
        {"commitSha": COMMIT_2},
        {"commitSha": COMMIT_2, "scenarioIds": ["credential-stealer"]},
    ],
    content_tests.ScenarioRunQuery: [{}, {"environment": "TEST", "commitSha": COMMIT_2}],
    content_tests.ShadowFieldChange: [{"field": "severity", "count": 2}],
    content_tests.ShadowRun: [
        SHADOW_RUN,
        {
            **SHADOW_RUN,
            "status": "running",
            "endedAt": None,
            "batches": 1,
            "same": 18,
            "changed": 0,
            "changedFields": [],
        },
        {
            **SHADOW_RUN,
            "status": "failed",
            "batches": 0,
            "same": 0,
            "changed": 0,
            "changedFields": [],
            "errorSummary": "SandboxTimeout: 1",
        },
    ],
    content_tests.ShadowRunCreate: [{"commitSha": COMMIT_2}, {"commitSha": COMMIT_2, "batches": 5}],
    content_tests.ShadowRunQuery: [{}, {"status": "completed", "limit": 10}],
    content_tests.CanaryStep: typing.cast("list[Json]", CANARY_STEPS),
    content_tests.CanaryRun: [
        CANARY_RUN,
        CANARY_PASSED,
        {
            "id": UUID_A,
            "automationId": "phishing-triage-on-report",
            "trigger": "schedule",
            "status": "error",
            "startedAt": T2,
            "endedAt": T2,
            "steps": [{"name": "event_injected", "status": "pending"}],
            "errorSummary": "ConnectError: mock-world",
        },
    ],
    content_tests.CanaryRunQuery: [{}, {"flowId": "defender-xdr-normalise", "status": "failed"}],
    content_tests.CanaryHealth: [
        CANARY_HEALTH,
        CANARY_HEALTH_AUTOMATION,
        {
            "subject": "flow",
            "flowId": "cmdb-enrich",
            "name": "CMDB: host and service context",
            "status": "unknown",
        },
    ],
    content_tests.CanaryOverview: [
        {"generatedAt": T2, "items": [CANARY_HEALTH, CANARY_HEALTH_AUTOMATION]}
    ],
    content_tests.PromotionCheck: [
        *typing.cast("list[Json]", GATE_CHECKS),
        {"name": "shadow", "passed": True, "waived": True},
    ],
    content_tests.PromotionGate: [PROMOTION_GATE, GATE_REFUSED],
}
VALID[tickets.Ticket] += [TAGGED_INCIDENT, CANARY_TICKET]
VALID[tickets.TicketQuery] += [
    {"tag": ["third-party"], "excludeTag": ["lessons-learned"]},
    {"tag": ["testing"], "includeTesting": True},
]
VALID[signals.Signal].append(
    {
        **SIGNAL,
        "id": UUID_H,
        "externalId": "canary-da637f2c",
        "entityRefs": ["device:canary-ws-01", "ip:198.51.100.250"],
        "testing": True,
    }
)
VALID[platform.SearchQuery].append({"q": "canary", "includeTesting": True})
VALID[flows.FlowVersion] += [
    FLOW_V2_DEGRADED,
    {**FLOW_V2_DEGRADED, "status": "retired", "environment": "none"},
    {**FLOW_V1, "restoredBy": "admin1", "restoredAt": "2026-10-27T09:50:00Z"},
]
VALID[flows.Flow].append(FLOW_DEGRADED)
VALID[flows.FlowPromote].append({**VALID[flows.FlowPromote][0], "reviewedShadowRunIds": [UUID_H]})

INVALID |= {
    tags.Tag: [
        {**TAG_TESTING, "kind": "team"},
        {**TAG_THIRD_PARTY, "kind": "system"},
        {**TAG_TESTING, "active": False},
        {**TAG_TESTING, "createdBy": "pfrei"},
        {**TAG_THIRD_PARTY, "color": "#ff0000"},
        {**TAG_THIRD_PARTY, "id": "Third Party"},
        {**TAG_THIRD_PARTY, "label": ""},
    ],
    tags.TagQuery: [{"kind": "personal"}],
    tags.TagCreate: [
        {"id": "testing", "label": "Not a real incident"},
        {"id": "migrated-history", "label": "History"},
        {"id": "x", "label": "Too short"},
        {"label": "No id"},
        {"id": "client-acme", "label": "x", "kind": "system"},
    ],
    tags.TagUpdate: [{}, {"id": "renamed"}, {"kind": "system"}],
    tags.TicketTagAdd: [{}, {"tagId": "Free text with spaces"}],
    flows.FlowRollback: [
        {"fromVersion": 2, "toVersion": 2, "reason": "x"},
        {"fromVersion": 2, "toVersion": 1},
        {"fromVersion": 0, "toVersion": 1, "reason": "x"},
    ],
    content_tests.ScenarioInput: [
        {**SCENARIO_INPUT, "payloadRef": "../../etc/passwd"},
        {**SCENARIO_INPUT, "payloadRef": "payloads/../secret.json"},
        {**SCENARIO_INPUT, "offsetSeconds": -1},
        _without(SCENARIO_INPUT, "product"),
    ],
    content_tests.ExpectedSignal: [
        {**EXPECTED_SIGNAL, "count": 101},
        {**EXPECTED_SIGNAL, "kind": "rumour"},
        {**EXPECTED_SIGNAL, "id": "Stealer Alert"},
    ],
    content_tests.ExpectedWorkItem: [
        {"id": "no-work-item", "none": True, "type": "incident"},
        {"id": "work-item"},
        {"id": "work-item", "type": "incident", "priority": "urgent"},
    ],
    content_tests.ExpectedContextSection: [{"id": "x1", "kind": "weather"}],
    content_tests.ExpectedAutomationRun: [{**EXPECTED_AUTOMATION, "outcome": "maybe"}],
    content_tests.ScenarioExpectation: [
        {},
        {"signals": [EXPECTED_SIGNAL, EXPECTED_SIGNAL]},
        {"contextSections": [EXPECTED_SECTION, {**EXPECTED_SECTION, "id": "again"}]},
    ],
    content_tests.FlowScenario: [
        {**FLOW_SCENARIO, "automationId": "isolate-critical-edr"},
        _without(FLOW_SCENARIO, "flowId"),
        {**FLOW_SCENARIO, "inputs": []},
        {**FLOW_SCENARIO, "path": "flows/../../secrets/scenarios/x.yaml"},
        {**FLOW_SCENARIO, "path": "/etc/scenarios/x.yaml"},
    ],
    content_tests.ScenarioFailure: [
        {**SCENARIO_FAILURE, "fields": []},
        {"expectationId": "work-item", "reason": "missing", "fields": ["priority"]},
        {**SCENARIO_FAILURE, "fields": ["entityRefs: device:laptop-zh-0412"]},
        {**SCENARIO_FAILURE, "value": "203.0.113.47"},
    ],
    content_tests.ScenarioRun: [
        {**SCENARIO_RUN, "failures": [SCENARIO_FAILURE]},
        {**SCENARIO_RUN_FAILED, "failures": []},
        {**SCENARIO_RUN, "endedAt": None},
        {**SCENARIO_RUN, "status": "running"},
        {**SCENARIO_RUN, "version": None},
        {**AUTOMATION_SCENARIO_RUN, "version": 2},
        {**SCENARIO_RUN, "automationId": "isolate-critical-edr"},
        {**SCENARIO_RUN, "status": "error"},
        {**SCENARIO_RUN, "environment": "PROD"},
        {**SCENARIO_RUN, "endedAt": "2026-10-27T08:00:00Z"},
    ],
    content_tests.ScenarioRunCreate: [
        {},
        {"commitSha": "HEAD"},
        {"commitSha": COMMIT_2, "scenarioIds": ["a1", "a1"]},
    ],
    content_tests.ScenarioRunQuery: [{"environment": "PROD"}, {"limit": 0}],
    content_tests.ShadowFieldChange: [{"field": "severity", "count": 0}, {"field": "a b"}],
    content_tests.ShadowRun: [
        {**SHADOW_RUN, "candidateVersion": 1},
        {**SHADOW_RUN, "batches": 4},
        {**SHADOW_RUN, "changedFields": []},
        {**SHADOW_RUN, "changed": 0},
        {**SHADOW_RUN, "changedFields": [SEVERITY_CHANGED_3]},
        {**SHADOW_RUN, "changedFields": [SEVERITY_CHANGED_1, SEVERITY_CHANGED_1]},
        {**SHADOW_RUN, "batches": 0},
        {**SHADOW_RUN, "endedAt": None},
        {**SHADOW_RUN, "status": "failed"},
        {**SHADOW_RUN, "samples": [{"severity": "high"}]},
    ],
    content_tests.ShadowRunCreate: [{}, {"commitSha": COMMIT_2, "batches": 0}],
    content_tests.ShadowRunQuery: [{"status": "done"}],
    content_tests.CanaryStep: [
        {"name": "phone_home", "status": "passed"},
        {"name": "closed", "status": "passed", "durationMs": -1},
    ],
    content_tests.CanaryRun: [
        {**CANARY_RUN, "status": "passed"},
        {**CANARY_PASSED, "status": "failed"},
        {
            **CANARY_RUN,
            "steps": list(reversed(typing.cast("list[JsonValue]", CANARY_RUN["steps"]))),
        },
        {**CANARY_RUN, "steps": []},
        {**CANARY_RUN, "version": None},
        {**CANARY_RUN, "automationId": "phishing-triage-on-report"},
        {**CANARY_RUN, "trigger": "manual"},
        {**CANARY_RUN, "endedAt": None},
    ],
    content_tests.CanaryRunQuery: [{"status": "unknown"}],
    content_tests.CanaryHealth: [
        {**CANARY_HEALTH, "consecutiveFailures": 0},
        {**CANARY_HEALTH, "degraded": False},
        {**CANARY_HEALTH, "subject": "automation"},
        {**CANARY_HEALTH_AUTOMATION, "version": 3},
        {**CANARY_HEALTH, "lastRunId": None},
    ],
    content_tests.CanaryOverview: [{"items": []}],
    content_tests.PromotionCheck: [
        {"name": "unit_test", "passed": False},
        {"name": "unit_test", "passed": True, "refusal": "test_insufficient"},
        {"name": "unit_test", "passed": True, "waived": True},
        {"name": "four_eyes", "passed": True, "scenarioIdsFailed": ["credential-stealer"]},
        {"name": "scenarios", "passed": True, "shadowBatches": 3},
        {"name": "scenarios", "passed": False, "refusal": "looks_bad"},
    ],
    content_tests.PromotionGate: [
        {**PROMOTION_GATE, "allowed": False},
        {**GATE_REFUSED, "allowed": True},
        {**PROMOTION_GATE, "checks": GATE_CHECKS[:4]},
        {**PROMOTION_GATE, "checks": list(reversed(GATE_CHECKS))},
    ],
}
INVALID[tickets.Ticket] += [
    {**INCIDENT, "tags": ["third-party", "third-party"]},
    {**INCIDENT, "tags": ["Client ACME"]},
]
INVALID[tickets.TicketQuery] += [
    {"tag": ["testing"]},
    {"excludeTag": ["testing"], "includeTesting": True},
    {"tag": ["third-party"], "excludeTag": ["third-party"]},
]
INVALID[signals.Signal].append({**SIGNAL, "testing": "maybe"})
INVALID[flows.FlowVersion] += [
    {**FLOW_V2_DEGRADED, "degradedAt": None, "degradedCanaryRunId": None},
    {**FLOW_V2_DEGRADED, "degradedCanaryRunId": None},
    {**FLOW_V2_DEGRADED, "environment": "none"},
    {**FLOW_V2_DEGRADED, "promotedBy": None, "promotedAt": None},
    {**FLOW_V1, "degradedAt": T2, "degradedCanaryRunId": UUID_G},
    {**FLOW_V1, "restoredBy": "admin1"},
    {**FLOW_V2, "restoredBy": "admin1", "restoredAt": T2},
]
INVALID[flows.Flow] += [
    {**FLOW_DEGRADED, "prodVersion": None},
    {**FLOW, "rollbackVersion": 1},
    {**FLOW_DEGRADED, "rollbackVersion": 3},
]
INVALID[flows.FlowPromote].append(
    {**VALID[flows.FlowPromote][0], "reviewedShadowRunIds": [UUID_H, UUID_H]}
)

UUID_ROLE_1 = "3d6f0a2b-7c1e-4f5a-9b8d-2c4e6a8b0d1f"
UUID_ROLE_2 = "8e2a4c6b-1d3f-4a5b-8c7d-9e0f1a2b3c4d"
UUID_SESSION = "5b9d1f3a-2c4e-4d6f-8a0b-1c3e5a7b9d2f"
ACTIVE_EMPLOYEE: Json = {
    "role": "employee",
    "source": "always",
    "since": T0,
    "expiresAt": "2026-10-27T15:42:00Z",
}
ACTIVE_DEFAULT: Json = {
    "role": "analyst_l2",
    "source": "default",
    "since": T0,
    "expiresAt": "2026-10-27T15:42:00Z",
    "activationId": UUID_ROLE_1,
}
ACTIVE_REQUESTED: Json = {
    "role": "incident_responder",
    "source": "requested",
    "since": T1,
    "expiresAt": "2026-10-27T10:05:00Z",
    "activationId": UUID_ROLE_2,
    "ticketId": "SEC-INC-48213",
}
ROLE_RULES: list[JsonValue] = [
    {
        "role": "employee",
        "alwaysActive": True,
        "stepUpRequired": False,
        "defaultDurationMinutes": 480,
        "maxDurationMinutes": 480,
    },
    {
        "role": "analyst_l1",
        "stepUpRequired": False,
        "defaultDurationMinutes": 480,
        "maxDurationMinutes": 480,
    },
    {
        "role": "analyst_l2",
        "stepUpRequired": False,
        "defaultDurationMinutes": 480,
        "maxDurationMinutes": 480,
    },
    {
        "role": "incident_responder",
        "stepUpRequired": True,
        "stepUpMaxAgeSeconds": 300,
        "defaultDurationMinutes": 480,
        "maxDurationMinutes": 480,
    },
]
ROLE_SESSION: Json = {
    "user": {
        "id": "rkeller",
        "displayName": "R. Keller",
        "roles": ["analyst_l2", "employee", "incident_responder"],
        "groupIds": ["soc-l2"],
    },
    "expiresAt": "2026-10-27T15:42:00Z",
    "idleExpiresAt": T2,
    "stepUpAt": T1,
    "eligibleRoles": ["analyst_l1", "analyst_l2", "employee", "incident_responder"],
    "activeRoles": [ACTIVE_EMPLOYEE, ACTIVE_DEFAULT, ACTIVE_REQUESTED],
    "defaultRole": "analyst_l2",
    "conflicts": [],
    "roleRules": ROLE_RULES,
}
AUDITOR_SESSION: Json = {
    "user": {
        "id": "msteiner",
        "displayName": "M. Steiner",
        "roles": ["approver"],
        "groupIds": ["network-security"],
    },
    "expiresAt": "2026-10-27T15:42:00Z",
    "idleExpiresAt": T2,
    "eligibleRoles": ["approver", "auditor"],
    "demoPasswordOnly": True,
    "activeRoles": [
        {**ACTIVE_DEFAULT, "role": "approver"},
    ],
    "defaultRole": "approver",
    "conflicts": [
        {"role": "auditor", "rule": "auditor_alone", "conflictsWith": ["approver"]},
    ],
    "roleRules": [
        {
            "role": "approver",
            "stepUpRequired": True,
            "stepUpMaxAgeSeconds": 300,
            "defaultDurationMinutes": 480,
            "maxDurationMinutes": 480,
        },
        {
            "role": "auditor",
            "stepUpRequired": True,
            "stepUpMaxAgeSeconds": 300,
            "defaultDurationMinutes": 480,
            "maxDurationMinutes": 480,
        },
    ],
}
ROLE_ACTIVATION: Json = {
    "id": UUID_ROLE_2,
    "userId": "rkeller",
    "role": "incident_responder",
    "reason": "requested",
    "sessionId": UUID_SESSION,
    "startedAt": T1,
    "expiresAt": "2026-10-27T10:05:00Z",
    "justification": "Covering the incident response shift for P. Frei",
    "ticketId": "SEC-INC-48213",
}
ROLE_ACTIVATION_ENDED: Json = {
    "id": UUID_ROLE_1,
    "userId": "rkeller",
    "role": "analyst_l2",
    "reason": "default",
    "sessionId": UUID_SESSION,
    "startedAt": T0,
    "expiresAt": "2026-10-27T15:42:00Z",
    "endedAt": T2,
    "endReason": "session_ended",
}

VALID[org.Session] += [ROLE_SESSION, AUDITOR_SESSION]
VALID |= {
    roles.ActiveRole: [ACTIVE_DEFAULT, ACTIVE_EMPLOYEE, ACTIVE_REQUESTED],
    roles.RoleConflict: [
        {"role": "platform_admin", "rule": "platform_admin_separate", "conflictsWith": ["approver"]}
    ],
    roles.RoleActivationPolicy: typing.cast("list[Json]", ROLE_RULES),
    roles.RoleActivation: [ROLE_ACTIVATION, ROLE_ACTIVATION_ENDED],
    roles.RoleActivationCreate: [
        {
            "role": "incident_responder",
            "durationMinutes": 120,
            "justification": "Covering the incident response shift for P. Frei",
            "ticketId": "SEC-INC-48213",
        },
        {"role": "auditor", "justification": "Quarterly access review"},
    ],
    roles.RoleActivationQuery: [
        {},
        {"userId": "rkeller", "activeOnly": True, "cursor": "abc", "limit": 20},
    ],
}
INVALID[org.Session] += [
    {**ROLE_SESSION, "eligibleRoles": ["superuser"]},
    {**ROLE_SESSION, "activeRoles": [{**ACTIVE_DEFAULT, "expiresAt": T0}]},
]
INVALID |= {
    roles.ActiveRole: [
        {**ACTIVE_DEFAULT, "expiresAt": T0},
        {**ACTIVE_EMPLOYEE, "activationId": UUID_ROLE_1},
        {k: v for k, v in ACTIVE_DEFAULT.items() if k != "activationId"},
    ],
    roles.RoleConflict: [
        {"role": "auditor", "rule": "auditor_alone", "conflictsWith": []},
        {"role": "auditor", "rule": "never", "conflictsWith": ["approver"]},
    ],
    roles.RoleActivationPolicy: [
        {
            "role": "approver",
            "stepUpRequired": True,
            "defaultDurationMinutes": 480,
            "maxDurationMinutes": 480,
        },
        {
            "role": "platform_admin",
            "stepUpRequired": False,
            "defaultDurationMinutes": 480,
            "maxDurationMinutes": 240,
        },
    ],
    roles.RoleActivation: [
        {**ROLE_ACTIVATION, "expiresAt": T0},
        {**ROLE_ACTIVATION, "endedAt": T2},
        {k: v for k, v in ROLE_ACTIVATION.items() if k != "justification"},
        {**ROLE_ACTIVATION_ENDED, "justification": "x" * 201},
    ],
    roles.RoleActivationCreate: [
        {"role": "auditor"},
        {"role": "auditor", "justification": "Review", "durationMinutes": 600},
        {"role": "auditor", "justification": "Review", "durationMinutes": 5},
        {"role": "root", "justification": "Review"},
        {"role": "auditor", "justification": "x" * 201},
    ],
    roles.RoleActivationQuery: [{"limit": 0}, {"userId": "R Keller"}],
}


DECISION_ID = "3c2b1a09-8f7e-4d6c-9b5a-4e3d2c1b0a99"
SAMPLE_FACTOR: Json = {
    "name": "failed_sign_ins",
    "weight": 40,
    "value": 6,
    "points": 24,
    "messageKey": "sample.factor.failed_sign_ins",
}
SCORE_RECORD: Json = {
    "subject": "user:jmeier",
    "score": 14,
    "verdict": "likely_victim",
    "factors": [
        {
            "name": "malware_on_own_device",
            "weight": 14,
            "value": 1,
            "points": 14,
            "messageKey": "ueba.factor.malware_on_own_device",
            "fields": {"device": "device:laptop-zh-0412"},
        },
        {"name": "hr_signals", "weight": 24, "value": 0, "points": 0, "needToKnow": "hr"},
    ],
}
FIREWALL_FINDING: Json = {
    "kind": "wider_than_request",
    "severity": "high",
    "messageKey": "firewall.finding.wider_than_request",
    "fields": {"rule": "firewall_rule:fw-zh-01-88", "request": "FW-REQ-31402", "clients": 412},
}
ASSESSMENT_RECORD: Json = {
    "subject": "ticket:FW-CHG-48250",
    "verdict": "review",
    "riskClass": "high",
    "findings": [FIREWALL_FINDING],
}
VERDICT_RECORD: Json = {
    "subject": "signal:6f1c2b0e-1d2a-4c3b-9e8f-0a1b2c3d4e5f",
    "verdict": "malicious",
    "findings": [
        {
            "kind": "campaign_match",
            "severity": "high",
            "messageKey": "phishing.finding.campaign_match",
            "fields": {"reports": 4},
        }
    ],
}
DETECTION_RECORD: Json = {
    "ruleId": "c2-beacon-through-proxy",
    "subject": "signal:6f1c2b0e-1d2a-4c3b-9e8f-0a1b2c3d4e5f",
    "severity": "high",
    "title": "Beacon to a known C2 address through the proxy",
    "entityRefs": ["device:laptop-zh-0412", "ip:203.0.113.47"],
    "techniques": ["T1071.001"],
}
DECISION_REF: Json = {"flowId": "simple-ueba", "version": 3, "commitSha": COMMIT_2}
DECISION: Json = {
    "id": DECISION_ID,
    "point": "ueba_user_risk",
    "capability": "ueba",
    "stage": "score",
    "subject": "user:jmeier",
    "status": "decided",
    "requestedAt": T0,
    "decidedAt": T1,
    "decidedBy": DECISION_REF,
    "score": SCORE_RECORD,
}
DECISION_PENDING: Json = {
    "id": DECISION_ID,
    "point": "firewall_change_risk",
    "capability": "firewall_policy",
    "stage": "assess",
    "subject": "ticket:FW-CHG-48250",
    "status": "pending",
    "requestedAt": T0,
}
DECISION_FALLBACK: Json = {
    **DECISION_PENDING,
    "status": "fallback",
    "decidedAt": T1,
    "fallbackReason": "no_flow",
    "assessment": {
        "subject": "ticket:FW-CHG-48250",
        "verdict": "unknown",
        "riskClass": "high",
        "findings": [
            {
                "kind": "no_decision",
                "severity": "high",
                "messageKey": "decision.fallback.no_flow",
            }
        ],
    },
}
DECISION_POINT_STATUS: Json = {
    "point": "sample_score",
    "capability": "ueba",
    "stage": "score",
    "record": "score",
    "simpleName": "KNOTS Simple sample score",
    "fallback": "knots_default",
    "flowId": "simple-sample-score",
    "flowName": "KNOTS Simple sample score",
    "enabled": True,
    "prod": {"flowId": "simple-sample-score", "version": 2, "commitSha": COMMIT_2},
}
EXPECTED_DECISION: Json = {
    "id": "privileged-abroad",
    "subject": "user:sample-admin",
    "verdict": "review",
    "scoreMin": 60,
    "factors": ["failed_sign_ins", "privileged"],
}
DECISION_SCENARIO: Json = {
    "id": "privileged-user-abroad-is-reviewed",
    "flowId": "simple-sample-score",
    "name": "A privileged user signing in from new countries is reviewed",
    "path": "flows/simple-sample-score/scenarios/privileged-user-abroad-is-reviewed.yaml",
    "sha256": "b" * 64,
    "decisionInputs": [
        {"subject": "user:sample-admin", "contextRef": "payloads/privileged-abroad.json"}
    ],
    "lookupsRef": "payloads/lookups.json",
    "expect": {"decisions": [EXPECTED_DECISION]},
}
FLOW_DECISION: Json = {
    **FLOW,
    "id": "simple-sample-score",
    "name": "KNOTS Simple sample score",
    "stage": "score",
    "sourceId": None,
    "decisionPoint": "sample_score",
    "repositoryPath": "flows/simple-sample-score/",
}

VALID |= {
    decisions.Finding: [FIREWALL_FINDING],
    decisions.ScoreFactor: [SAMPLE_FACTOR, {**SAMPLE_FACTOR, "points": 0, "value": -1}],
    decisions.ScoreRecord: [SCORE_RECORD],
    decisions.AssessmentRecord: [ASSESSMENT_RECORD, {**ASSESSMENT_RECORD, "findings": []}],
    decisions.VerdictRecord: [VERDICT_RECORD],
    decisions.DetectionRecord: [DETECTION_RECORD],
    decisions.DecisionInput: [
        {
            "id": DECISION_ID,
            "kind": "decision",
            "point": "sample_score",
            "subject": "user:sample-admin",
            "context": {"failedSignIns": 6, "newCountries": 2, "privileged": True},
            "requestedAt": T0,
        }
    ],
    decisions.DecisionRef: [DECISION_REF],
    decisions.Decision: [
        DECISION,
        DECISION_PENDING,
        DECISION_FALLBACK,
        {**DECISION_PENDING, "status": "failed", "decidedAt": T1, "fallbackReason": "run_failed"},
        {
            **DECISION_PENDING,
            "point": "detection_rules",
            "capability": "detection",
            "stage": "detect",
            "subject": DETECTION_RECORD["subject"],
            "status": "decided",
            "decidedAt": T1,
            "decidedBy": DECISION_REF,
            "detections": [DETECTION_RECORD],
        },
    ],
    decisions.DecisionPointStatus: [
        DECISION_POINT_STATUS,
        {
            "point": "identity_sod",
            "capability": "identity",
            "stage": "assess",
            "record": "assessment",
            "simpleName": "KNOTS Simple Identity Governance",
            "fallback": "fail_closed",
        },
    ],
    content_tests.DecisionScenarioInput: [
        {"subject": "user:sample-admin", "contextRef": "payloads/privileged-abroad.json"}
    ],
    content_tests.ExpectedDecision: [
        EXPECTED_DECISION,
        {"id": "quiet-signal", "subject": "signal:x-1", "noDetections": True},
        {"id": "fail-closed", "subject": "ticket:FW-CHG-48250", "status": "fallback"},
    ],
}
VALID[content_tests.FlowScenario].append(DECISION_SCENARIO)
VALID[flows.Flow].append(FLOW_DECISION)
VALID[firewall.FirewallChange].append({**FIREWALL_CHANGE, "assessment": DECISION_PENDING})
VALID[firewall.FirewallRule].append({**FIREWALL_RULE, "recertification": DECISION_FALLBACK})

INVALID |= {
    decisions.Finding: [
        {**FIREWALL_FINDING, "messageKey": "Free text from a flow"},
        {**FIREWALL_FINDING, "fields": {"note": "<script>"}},
        {**FIREWALL_FINDING, "kind": "Overlap!"},
    ],
    decisions.ScoreFactor: [{**SAMPLE_FACTOR, "points": 41}, {**SAMPLE_FACTOR, "weight": 101}],
    decisions.ScoreRecord: [
        {**SCORE_RECORD, "score": 16},
        {**SCORE_RECORD, "score": 101},
        {**SCORE_RECORD, "factors": []},
        {**SCORE_RECORD, "subject": "zone:office-clients"},
    ],
    decisions.AssessmentRecord: [
        {**ASSESSMENT_RECORD, "riskClass": "extreme"},
        _without(ASSESSMENT_RECORD, "verdict"),
    ],
    decisions.VerdictRecord: [{**VERDICT_RECORD, "verdict": "probably_fine"}],
    decisions.DetectionRecord: [
        {**DETECTION_RECORD, "techniques": ["lateral movement"]},
        {**DETECTION_RECORD, "title": ""},
    ],
    decisions.DecisionInput: [
        {
            "id": DECISION_ID,
            "point": "sample_score",
            "subject": "user:x",
            "kind": "event",
            "requestedAt": T0,
        },
    ],
    decisions.DecisionRef: [{**DECISION_REF, "version": 0}],
    decisions.Decision: [
        {**DECISION, "decidedBy": None},
        {**DECISION, "status": "fallback"},
        {**DECISION_PENDING, "decidedAt": T1},
        {**DECISION, "capability": "identity"},
        {**DECISION, "subject": "ticket:FW-CHG-48250"},
        {**DECISION, "assessment": ASSESSMENT_RECORD},
        {**DECISION_FALLBACK, "assessment": None},
        {**DECISION, "score": {**SCORE_RECORD, "subject": "user:pfrei"}},
        {**DECISION, "score": {**SCORE_RECORD, "verdict": "malicious"}},
    ],
    decisions.DecisionPointStatus: [
        {**DECISION_POINT_STATUS, "stage": "assess"},
        {**DECISION_POINT_STATUS, "flowName": None},
        {**DECISION_POINT_STATUS, "prod": {**DECISION_REF}},
    ],
    content_tests.DecisionScenarioInput: [
        {"subject": "user:sample-admin", "contextRef": "../secrets.json"}
    ],
    content_tests.ExpectedDecision: [
        {**EXPECTED_DECISION, "scoreMin": 70, "scoreMax": 60},
        {"id": "x-y", "subject": "signal:x-1", "noDetections": True, "ruleIds": ["c2"]},
        {**EXPECTED_DECISION, "findingKinds": ["overlap"], "absentFindingKinds": ["overlap"]},
    ],
}
INVALID[content_tests.FlowScenario] += [
    {**DECISION_SCENARIO, "inputs": FLOW_SCENARIO["inputs"]},
    {**DECISION_SCENARIO, "expect": {"decisions": [{**EXPECTED_DECISION, "subject": "user:x"}]}},
    {**FLOW_SCENARIO, "lookupsRef": "payloads/lookups.json"},
    {**DECISION_SCENARIO, "flowId": None, "automationId": "isolate-critical-edr"},
]
INVALID[flows.Flow] += [
    {**FLOW_DECISION, "decisionPoint": None},
    {**FLOW_DECISION, "decisionPoint": "identity_sod"},
    {**FLOW_DECISION, "sourceId": "defender-xdr"},
    {**FLOW, "decisionPoint": "sample_score"},
]


TOPO_T = "2026-10-31T08:59:55Z"
TOPOLOGY_ACTION: Json = {"id": "endpoint.isolate", "title": "Isolate device", "riskClass": "high"}
TOPOLOGY_FLOW_USE: Json = {
    "flowId": "defender-xdr",
    "stage": "normalise",
    "enabled": True,
    "prodVersion": 3,
    "prodStatus": "in_prod",
    "runs24h": 288,
    "failedRuns24h": 0,
    "canary": "passing",
}
TOPOLOGY_HEALTH: Json = {
    "state": "ok",
    "checkedAt": TOPO_T,
    "message": "Microsoft Defender for Endpoint (simulated) ok",
}
TOPOLOGY_INTAKE: Json = {
    "state": "ok",
    "pollState": "ok",
    "signalsState": "ok",
    "lastPollAt": TOPO_T,
    "staleAfterSeconds": 30,
    "lagSeconds": 42,
    "errorRate": 0.0079,
}
TOPOLOGY_STATS: Json = {
    "calls24h": 14,
    "actionRuns24h": 2,
    "actionRunsTotal": 5,
    "actionFailures24h": 0,
    "contextFetches24h": 12,
    "contextErrors24h": 1,
    "signals24h": 0,
    "signals7d": 0,
    "signalErrors24h": 0,
    "errors24h": 1,
    "entities": 41,
    "lastContactAt": TOPO_T,
}
TOPOLOGY_NODE_EDR: Json = {
    "id": "defender-endpoint",
    "product": "Microsoft Defender for Endpoint",
    "capability": "detection",
    "capabilities": ["detection", "orchestration"],
    "direction": "both",
    "state": "ok",
    "simulated": True,
    "connector": True,
    "source": True,
    "health": TOPOLOGY_HEALTH,
    "intake": None,
    "reads": ["device", "device_timeline", "alerts", "events"],
    "actions": [
        TOPOLOGY_ACTION,
        {"id": "endpoint.release_isolation", "title": "Release isolation", "riskClass": "medium"},
    ],
    "flows": [],
    "stats": TOPOLOGY_STATS,
}
TOPOLOGY_NODE_XDR: Json = {
    "id": "defender-xdr",
    "product": "Microsoft Defender XDR",
    "capability": "detection",
    "capabilities": ["detection"],
    "direction": "reads",
    "state": "ok",
    "simulated": True,
    "connector": False,
    "source": True,
    "health": None,
    "intake": TOPOLOGY_INTAKE,
    "reads": ["events"],
    "actions": [],
    "flows": [TOPOLOGY_FLOW_USE],
    "stats": {
        **TOPOLOGY_STATS,
        "calls24h": 0,
        "actionRuns24h": 0,
        "actionRunsTotal": 0,
        "contextFetches24h": 0,
        "contextErrors24h": 0,
        "signals24h": 380,
        "signals7d": 2140,
        "signalErrors24h": 3,
        "errors24h": 3,
        "entities": 0,
    },
}
TOPOLOGY_NODE_FW: Json = {
    "id": "fortigate",
    "product": "Fortinet FortiGate",
    "capability": "firewall_policy",
    "capabilities": ["firewall_policy"],
    "direction": "both",
    "state": "degraded",
    "simulated": True,
    "connector": True,
    "source": False,
    "health": {**TOPOLOGY_HEALTH, "state": "degraded", "message": "fortigate: HTTP 503"},
    "intake": None,
    "reads": ["policy", "traffic_log"],
    "actions": [
        {"id": "firewall.update_policy", "title": "Update firewall policy", "riskClass": "high"}
    ],
    "flows": [],
    "stats": {**TOPOLOGY_STATS, "entities": 120},
}
TOPOLOGY_NODE_CMDB: Json = {
    "id": "servicenow-cmdb",
    "product": "ServiceNow CMDB",
    "capability": "ticketing",
    "capabilities": ["ticketing"],
    "direction": "reads",
    "state": "down",
    "simulated": True,
    "connector": True,
    "source": False,
    "health": {**TOPOLOGY_HEALTH, "state": "down", "message": "cmdb: unreachable"},
    "intake": None,
    "reads": ["services", "hosts"],
    "actions": [],
    "flows": [{**TOPOLOGY_FLOW_USE, "flowId": "cmdb-service-context", "stage": "enrich"}],
    "stats": {**TOPOLOGY_STATS, "actionRuns24h": 0, "actionRunsTotal": 0, "calls24h": 12},
}
AUDIT_CHAIN_HEAD: Json = {
    "records": 913,
    "headSeq": 913,
    "headHash": "3f" * 32,
    "headAt": TOPO_T,
}
TOPOLOGY_TOTALS: Json = {
    "entities": 412,
    "entitiesByKind": [{"kind": "device", "count": 121}, {"kind": "user", "count": 29}],
    "edges": 655,
    "edgesByKind": [{"kind": "member_of", "count": 80}],
    "signals24h": 1765,
    "signals7d": 9870,
    "workItems": 41,
    "workItemsByType": [{"type": "incident", "count": 9}, {"type": "firewall_request", "count": 4}],
    "flowRuns24h": 2304,
    "flowRunsTotal": 5120,
    "actionRuns24h": 6,
    "actionRunsTotal": 18,
    "automationRuns24h": 3,
    "automationRunsTotal": 7,
    "canaryRuns24h": 96,
    "audit": AUDIT_CHAIN_HEAD,
    "products": 4,
    "connectors": 4,
    "pointToPoint": 6,
}
TOPOLOGY_EVENT_FLOW: Json = {
    "kind": "flow_run",
    "runId": UUID_A,
    "connectorId": "defender-xdr",
    "flowId": "defender-xdr",
    "version": 3,
    "operation": None,
    "flowStatus": "succeeded",
    "at": TOPO_T,
    "durationMs": 412,
    "outcome": "ok",
}
TOPOLOGY_EVENT_ACTION: Json = {
    "kind": "action_run",
    "runId": UUID_B,
    "connectorId": "defender-endpoint",
    "flowId": None,
    "version": None,
    "operation": "endpoint.isolate",
    "flowStatus": None,
    "at": "2026-10-31T08:58:10Z",
    "durationMs": 1830,
    "outcome": "ok",
}
TOPOLOGY_EVENT_POLL: Json = {
    "kind": "source_poll",
    "connectorId": "defender-xdr",
    "at": "2026-10-31T08:59:50Z",
    "outcome": "ok",
}
TOPOLOGY: Json = {
    "generatedAt": "2026-10-31T09:00:00Z",
    "connectorMode": "simulated_world",
    "nodes": [TOPOLOGY_NODE_EDR, TOPOLOGY_NODE_XDR, TOPOLOGY_NODE_FW, TOPOLOGY_NODE_CMDB],
    "totals": TOPOLOGY_TOTALS,
    "live": [TOPOLOGY_EVENT_POLL, TOPOLOGY_EVENT_FLOW, TOPOLOGY_EVENT_ACTION],
}

VALID |= {
    topology.TopologyAction: [TOPOLOGY_ACTION],
    topology.TopologyFlowUse: [
        TOPOLOGY_FLOW_USE,
        {**TOPOLOGY_FLOW_USE, "prodVersion": None, "prodStatus": None, "canary": None},
    ],
    topology.TopologyHealth: [TOPOLOGY_HEALTH, {**TOPOLOGY_HEALTH, "message": None}],
    topology.TopologyIntake: [
        TOPOLOGY_INTAKE,
        {**TOPOLOGY_INTAKE, "lastPollAt": None, "pollState": None, "lagSeconds": None},
    ],
    topology.TopologyNodeStats: [TOPOLOGY_STATS, {}],
    topology.TopologyNode: [TOPOLOGY_NODE_EDR, TOPOLOGY_NODE_XDR],
    topology.EntityKindCount: [{"kind": "device", "count": 121}],
    topology.EdgeKindCount: [{"kind": "member_of", "count": 80}],
    topology.WorkItemTypeCount: [{"type": "incident", "count": 9}],
    topology.AuditChainHead: [AUDIT_CHAIN_HEAD, {"records": 0}],
    topology.TopologyTotals: [TOPOLOGY_TOTALS],
    topology.TopologyEvent: [TOPOLOGY_EVENT_FLOW, TOPOLOGY_EVENT_ACTION, TOPOLOGY_EVENT_POLL],
    topology.Topology: [TOPOLOGY, {**TOPOLOGY, "nodes": [], "live": []}],
}
INVALID |= {
    topology.TopologyAction: [{**TOPOLOGY_ACTION, "id": "Isolate device"}],
    topology.TopologyFlowUse: [{**TOPOLOGY_FLOW_USE, "runs24h": -1}],
    topology.TopologyHealth: [{**TOPOLOGY_HEALTH, "checkedAt": "2026-10-31T08:59:55"}],
    topology.TopologyIntake: [
        {**TOPOLOGY_INTAKE, "staleAfterSeconds": 0},
        {**TOPOLOGY_INTAKE, "errorRate": 1.5},
        _without(TOPOLOGY_INTAKE, "signalsState"),
    ],
    topology.TopologyNodeStats: [{**TOPOLOGY_STATS, "signals24h": -3}],
    topology.TopologyNode: [
        {**TOPOLOGY_NODE_EDR, "capabilities": []},
        {**TOPOLOGY_NODE_EDR, "id": "Defender Endpoint"},
        {**TOPOLOGY_NODE_EDR, "ticketId": "SEC-INC-48213"},
    ],
    topology.EntityKindCount: [{"kind": "laptop", "count": 1}],
    topology.EdgeKindCount: [{"kind": "member_of", "count": -1}],
    topology.WorkItemTypeCount: [{"type": "incident"}],
    topology.AuditChainHead: [{**AUDIT_CHAIN_HEAD, "headHash": "not-a-hash"}],
    topology.TopologyTotals: [_without(TOPOLOGY_TOTALS, "audit")],
    topology.TopologyEvent: [
        {**TOPOLOGY_EVENT_ACTION, "operation": "Isolate LAPTOP-ZH-0412"},
        {**TOPOLOGY_EVENT_ACTION, "ticketId": "SEC-INC-48213"},
        {**TOPOLOGY_EVENT_FLOW, "durationMs": -5},
    ],
    topology.Topology: [
        {**TOPOLOGY, "connectorMode": "real"},
        {**TOPOLOGY, "live": [TOPOLOGY_EVENT_POLL] * 61},
    ],
}


CFG_T0 = "2026-11-02T08:00:00Z"
CFG_T1 = "2026-11-02T09:00:00Z"
CFG_T2 = "2026-11-03T10:00:00Z"
CFG_T3 = "2026-11-03T10:05:00Z"
CFG_COMMIT_2 = "c3499c2729730a7f807efb8676a92dcb6f8a3f8f"
CFG_COMMIT_3 = "0ade7c2cf97f75d009975f4d720d1fa6c19f4897"
CFG_CONTENT_1 = "1" * 64
CFG_CONTENT_2 = "2" * 64
CFG_COMPILED_1 = "3" * 64
CFG_COMPILED_2 = "4" * 64
CFG_IMPACT_2 = "5" * 64
CFG_SUITE = "6" * 64
CFG_JUSTIFICATION = "Insider Risk needs HR need-to-know for its cases (C14), bank change CHG-48290."
"""Of RBAC version 2, the demo's first change (C14) after the shipped baseline, version 1:
``needToKnow.hr.grantedToTeams: [insider-risk]``. admin1 authors and deploys it with this
justification, sbrunner (ciso-office) approves as owner, admin2 promotes. The configuration
fixtures carry ids, hashes, counts, schema paths and case ids only."""
CFG_PROMOTION = "Shadow and impact reviewed with the CISO office; bank change CHG-48290."
CFG_UUID_V1 = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e41"
CFG_UUID_V2 = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e42"
CFG_UUID_SHADOW = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e43"
CFG_UUID_IMPACT = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e44"
CFG_UUID_RUN = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e45"
CFG_UUID_ACT = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e46"
CFG_UUID_APPROVAL = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e47"

CONFIG_V1: Json = {
    "id": CFG_UUID_V1,
    "domain": "rbac",
    "version": 1,
    "origin": "baseline",
    "commitSha": None,
    "contentSha256": CFG_CONTENT_1,
    "compiledSha256": CFG_COMPILED_1,
    "schemaVersion": 1,
    "status": "in_prod",
    "authorId": "vibesoar",
    "contributorIds": [],
    "committedAt": CFG_T0,
    "syncedAt": CFG_T0,
}
CONFIG_V2_TEST: Json = {
    "id": CFG_UUID_V2,
    "domain": "rbac",
    "version": 2,
    "origin": "commit",
    "commitSha": CFG_COMMIT_2,
    "contentSha256": CFG_CONTENT_2,
    "compiledSha256": CFG_COMPILED_2,
    "schemaVersion": 1,
    "status": "in_test",
    "authorId": "admin1",
    "contributorIds": ["admin1"],
    "committedAt": CFG_T0,
    "syncedAt": CFG_T0,
    "deployedBy": "admin1",
    "deployedAt": CFG_T1,
    "justification": CFG_JUSTIFICATION,
    "wider": True,
    "narrower": False,
}
CONFIG_V2_PROD: Json = {
    **CONFIG_V2_TEST,
    "status": "in_prod",
    "promotedBy": "admin2",
    "promotedAt": CFG_T3,
    "restorePrevious": "allowed",
}
CONFIG_V3_DRAFT: Json = {
    "id": UUID_C,
    "domain": "rbac",
    "version": 3,
    "commitSha": CFG_COMMIT_3,
    "contentSha256": "8" * 64,
    "status": "draft",
    "authorId": "admin2",
    "contributorIds": ["admin2"],
    "committedAt": CFG_T2,
    "syncedAt": CFG_T2,
}
CONFIG_REF_V1: Json = {"domain": "rbac", "version": 1, "status": "in_prod"}
CONFIG_REF_V2: Json = {
    "domain": "rbac",
    "version": 2,
    "commitSha": CFG_COMMIT_2,
    "status": "in_test",
}
CONFIG_LOAD: Json = {
    "processInstance": "api:knots-api-1:7",
    "processKind": "api",
    "domain": "rbac",
    "version": 1,
    "status": "loaded",
    "loadedAt": CFG_T0,
    "lastSeenAt": CFG_T1,
}
CONFIG_LOAD_REFUSED: Json = {
    **CONFIG_LOAD,
    "processInstance": "worker:knots-worker-1:3",
    "processKind": "worker",
    "status": "refused",
    "refusal": "hash_mismatch",
}
CONFIG_DOMAIN: Json = {
    "domain": "rbac",
    "prod": CONFIG_REF_V1,
    "test": CONFIG_REF_V2,
    "loads": [CONFIG_LOAD, {**CONFIG_LOAD, "processInstance": "worker:knots-worker-1:3"}],
    "processes": 2,
    "loadedBy": 2,
}
CONFIG_FAILURE_PATH: Json = {
    "path": "roles.platform_admin.actions.ticket.read",
    "reason": "business_action_for_admin",
    "guardrail": "G6",
}
CONFIG_FAILURE_CASE: Json = {"caseId": "admin-no-business-data", "reason": "unexpected_allow"}
CONFIG_CHECK_PASSED: Json = {
    "kind": "guardrails",
    "passed": True,
    "compiledSha256": CFG_COMPILED_2,
    "checkedAt": CFG_T0,
}
CONFIG_CHECK_FAILED: Json = {
    "kind": "schema",
    "passed": False,
    "failures": [CONFIG_FAILURE_PATH],
    "failureCount": 3,
    "checkedAt": CFG_T2,
}
ACCESS_CASE: Json = {
    "id": "l1-reads-any-fw-request",
    "who": "l1",
    "do": "ticket.read",
    "on": "fw-request",
    "expect": "allow",
    "pinned": True,
}
ACCESS_TEST_RUN: Json = {
    "id": CFG_UUID_RUN,
    "domain": "rbac",
    "version": 2,
    "environment": "TEST",
    "status": "passed",
    "compiledSha256": CFG_COMPILED_2,
    "suiteSha256": CFG_SUITE,
    "requestedBy": "admin1",
    "guardrailDecisions": 487296,
    "casesTotal": 61,
    "casesPassed": 61,
    "startedAt": CFG_T1,
    "finishedAt": "2026-11-02T09:00:07Z",
}
ACCESS_TEST_RUN_FAILED: Json = {
    **ACCESS_TEST_RUN,
    "status": "failed",
    "casesPassed": 60,
    "casesFailed": 1,
    "failedCaseIds": ["identity-requests-keep-the-trail"],
}
SHADOW_COUNTS: Json = {"same": 1814, "newlyAllowed": 12, "newlyDenied": 0}
SHADOW_BREAKDOWN: Json = {
    "role": "analyst_l2",
    "action": "ticket.read",
    "ticketType": "incident",
    "prodReason": "allowed_masked",
    "candidateReason": "allowed",
    "counts": {"newlyAllowed": 12},
}
SHADOW_EVALUATION: Json = {
    "id": CFG_UUID_SHADOW,
    "domain": "rbac",
    "version": 2,
    "prodVersion": 1,
    "status": "completed",
    "startedAt": CFG_T1,
    "endedAt": CFG_T2,
    "counts": SHADOW_COUNTS,
    "breakdown": [SHADOW_BREAKDOWN],
}
IMPACT_LINE: Json = {
    "area": "attribute",
    "path": "attributes.needToKnow.hr.grantedToTeams",
    "before": "[]",
    "after": "[insider-risk]",
    "direction": "wider",
}
PERMISSION_HR: Json = {"needToKnow": "hr"}
PERSON_IMPACT: Json = {
    "userId": "pfrei",
    "roleSet": ["analyst_l2"],
    "gained": [PERMISSION_HR],
    "readChanges": [],
}
ACCESS_IMPACT: Json = {
    "id": CFG_UUID_IMPACT,
    "domain": "rbac",
    "version": 2,
    "againstVersion": 1,
    "directorySyncedAt": CFG_T0,
    "computedAt": CFG_T1,
    "reportSha256": CFG_IMPACT_2,
    "diff": [IMPACT_LINE],
    "people": [PERSON_IMPACT],
    "totals": {"peopleGaining": 1, "peopleLosing": 0, "largestReadChange": 0},
    "wider": True,
    "narrower": False,
}
READABLE: Json = {"internal": 4, "confidential": 9, "cidMasked": 1, "cidRevealed": 0}
SIMULATED_ACCESS: Json = {
    "readable": READABLE,
    "actions": [{"action": "ticket.read", "scope": "work"}],
    "approvalSteps": [{"kind": "action_run", "riskClass": "medium", "step": 1}],
}
SIMULATED_TYPE: Json = {
    "ticketType": "incident",
    "prod": SIMULATED_ACCESS,
    "other": SIMULATED_ACCESS,
    "differs": False,
}
PROBE: Json = {
    "ticketId": "SEC-INC-48213",
    "decisions": [
        {
            "action": "ticket.read",
            "prodAllowed": True,
            "prodReason": "allowed_masked",
            "otherAllowed": True,
            "otherReason": "allowed",
        }
    ],
}
ACCESS_SIMULATION: Json = {
    "userId": "pfrei",
    "prodVersion": 1,
    "otherVersion": 2,
    "eligibleRoles": ["analyst_l2", "incident_responder", "soc_lead"],
    "roleSets": [["analyst_l2"], ["analyst_l2", "incident_responder"]],
    "conflicts": [],
    "stepUpRoles": ["incident_responder", "soc_lead"],
    "types": [SIMULATED_TYPE],
    "ticketProbe": PROBE,
}
CONFIG_DEPLOY: Json = {
    "commitSha": CFG_COMMIT_2,
    "justification": CFG_JUSTIFICATION,
    "note": "HR need-to-know for Insider Risk (C14).",
}
CONFIG_OWNER_APPROVE: Json = {
    "compiledSha256": CFG_COMPILED_2,
    "impactSha256": CFG_IMPACT_2,
    "note": "CISO office: Insider Risk needs uebaHr for its cases.",
}
CONFIG_PROMOTE: Json = {
    "commitSha": CFG_COMMIT_2,
    "compiledSha256": CFG_COMPILED_2,
    "impactSha256": CFG_IMPACT_2,
    "reviewedShadowEvaluationIds": [CFG_UUID_SHADOW],
    "justification": CFG_PROMOTION,
    "restorePrevious": "allowed",
    "note": "Shadow and impact reviewed: 1 person gains, 0 lose.",
}
CONFIG_ROLLBACK: Json = {"fromVersion": 2, "toVersion": 1, "reason": "SOC L1 lost their queue."}
CFG_GATE_CHECKS: list[JsonValue] = [
    {"name": "schema", "passed": True},
    {"name": "guardrails", "passed": True},
    {"name": "access_suite", "passed": True},
    {
        "name": "shadow",
        "passed": True,
        "shadowEvaluationIds": [CFG_UUID_SHADOW],
        "shadowHours": 25.0,
        "shadowDecisions": 1826,
    },
    {"name": "impact_reviewed", "passed": True, "impactSha256": CFG_IMPACT_2},
    {"name": "owner_approval", "passed": True, "approvalId": CFG_UUID_APPROVAL},
    {"name": "four_eyes", "passed": True},
    {"name": "no_self_escalation", "passed": True},
    {"name": "justification", "passed": True, "justification": CFG_JUSTIFICATION},
]
CONFIG_GATE: Json = {
    "domain": "rbac",
    "version": 2,
    "commitSha": CFG_COMMIT_2,
    "compiledSha256": CFG_COMPILED_2,
    "allowed": True,
    "checks": CFG_GATE_CHECKS,
    "evaluatedAt": CFG_T2,
}
CONFIG_GATE_REFUSED: Json = {
    **CONFIG_GATE,
    "allowed": False,
    "checks": [
        *CFG_GATE_CHECKS[:6],
        {"name": "four_eyes", "passed": False, "refusal": "own_commit"},
        *CFG_GATE_CHECKS[7:],
    ],
}
CONFIG_ACTIVATION: Json = {
    "id": CFG_UUID_ACT,
    "domain": "rbac",
    "version": 2,
    "fromVersion": 1,
    "kind": "promote",
    "activatedBy": "admin2",
    "activatedAt": CFG_T3,
}
CONFIG_DOCUMENT: Json = {
    "path": "config/rbac/attributes.yaml",
    "sha256": "9" * 64,
    "text": "schemaVersion: 1\nneedToKnow:\n  hr:\n    grantedToTeams: [insider-risk]\n",
}
CONFIG_VERSION_DETAIL: Json = {
    "version": CONFIG_V2_TEST,
    "documents": [CONFIG_DOCUMENT],
    "compiled": {"schemaVersion": 1, "needToKnow": {"hr": {"grantedToTeams": ["insider-risk"]}}},
    "checks": [CONFIG_CHECK_PASSED],
}
CONFIG_TEXT_DIFF: Json = {
    "path": "config/rbac/attributes.yaml",
    "unifiedDiff": "@@ -3 +3 @@\n-    grantedToTeams: []\n+    grantedToTeams: [insider-risk]\n",
}
CONFIG_DIFF: Json = {
    "domain": "rbac",
    "version": 2,
    "againstVersion": 1,
    "lines": [IMPACT_LINE],
    "text": [CONFIG_TEXT_DIFF],
}
CONFIG_APPROVAL: Json = {
    "id": CFG_UUID_APPROVAL,
    "subjectType": "config_version",
    "subjectId": CFG_UUID_V2,
    "step": 1,
    "requestedBy": "admin1",
    "approverId": "sbrunner",
    "decision": "approve",
    "note": "CISO office: Insider Risk needs uebaHr for its cases.",
    "decidedAt": CFG_T2,
}
CONFIG_EVIDENCE: Json = {
    "version": CONFIG_V2_PROD,
    "diff": CONFIG_DIFF,
    "checks": [CONFIG_CHECK_PASSED],
    "accessTestRuns": [ACCESS_TEST_RUN],
    "impact": ACCESS_IMPACT,
    "shadowEvaluations": [SHADOW_EVALUATION],
    "approvals": [CONFIG_APPROVAL],
    "gate": CONFIG_GATE,
    "activations": [CONFIG_ACTIVATION],
    "loads": [{**CONFIG_LOAD, "version": 2, "loadedAt": CFG_T3, "lastSeenAt": CFG_T3}],
    "justification": CFG_JUSTIFICATION,
    "generatedAt": "2026-11-04T08:00:00Z",
}
CONFIG_AS_OF: Json = {
    "domain": "rbac",
    "at": "2026-11-15T10:00:00Z",
    "version": 2,
    "compiledSha256": CFG_COMPILED_2,
    "activation": CONFIG_ACTIVATION,
}
ASOF_FACTS: Json = {
    "userId": "pfrei",
    "eligibleRoles": ["employee", "soc_lead"],
    "rolesSource": "recorded",
    "rolesRecordedAt": CFG_T0,
    "groupIds": ["insider-risk", "soc-l1"],
    "clearance": "confidential",
    "groupsSource": "directory_cache",
}
ACCESS_AS_OF: Json = {
    "userId": "pfrei",
    "ticketId": "SEC-INC-48213",
    "facts": ASOF_FACTS,
    "decisions": [
        {"action": "ticket.read", "allowed": True, "reason": "allowed", "roleSet": ["soc_lead"]},
        {"action": "cid.reveal", "allowed": False, "reason": "out_of_scope"},
    ],
    "itemFactsAt": "2026-11-16T08:00:00Z",
}
GROUPS_SYNCED: Json = {
    "userId": "sbrunner",
    "groupIds": ["ciso-office"],
    "groupsAdded": ["ciso-office"],
    "clearance": "confidential",
    "clearanceBefore": "confidential",
    "source": "sign_in",
    "sessionId": "s-1",
    "at": CFG_T0,
}

VALID |= {
    config.ConfigVersion: [CONFIG_V1, CONFIG_V2_TEST, CONFIG_V2_PROD, CONFIG_V3_DRAFT],
    config.ConfigVersionRef: [CONFIG_REF_V1, CONFIG_REF_V2],
    config.ConfigLoad: [CONFIG_LOAD, CONFIG_LOAD_REFUSED],
    config.ConfigDomain: [CONFIG_DOMAIN, {"domain": "rbac", "processes": 0, "loadedBy": 0}],
    config.ConfigVersionQuery: [{}, {"status": "in_test", "limit": 20}],
    config.ConfigSyncResult: [
        {
            "domain": "rbac",
            "syncedAt": CFG_T2,
            "headCommitSha": CFG_COMMIT_3,
            "registered": [
                {"domain": "rbac", "version": 3, "commitSha": CFG_COMMIT_3, "status": "draft"}
            ],
        }
    ],
    config.ConfigFailure: [CONFIG_FAILURE_PATH, CONFIG_FAILURE_CASE],
    config.ConfigCheck: [CONFIG_CHECK_PASSED, CONFIG_CHECK_FAILED],
    config.AccessCase: [
        ACCESS_CASE,
        {
            **ACCESS_CASE,
            "id": "l1-never-comments",
            "do": "ticket.comment",
            "expect": "deny",
            "reason": "out_of_scope",
            "pinned": False,
        },
    ],
    config.AccessTestRunCreate: [{"compiledSha256": CFG_COMPILED_2}],
    config.AccessTestRun: [ACCESS_TEST_RUN, ACCESS_TEST_RUN_FAILED],
    config.ShadowCounts: [SHADOW_COUNTS, {}],
    config.ShadowBreakdown: [SHADOW_BREAKDOWN],
    config.ShadowEvaluation: [
        SHADOW_EVALUATION,
        {**SHADOW_EVALUATION, "status": "running", "endedAt": None, "breakdown": []},
    ],
    config.ImpactDiffLine: [
        IMPACT_LINE,
        {
            "area": "action_scope",
            "path": "roles.analyst_l1.actions.ticket.comment",
            "role": "analyst_l1",
            "action": "ticket.comment",
            "before": "involved",
            "direction": "narrower",
        },
    ],
    config.PermissionRef: [
        PERMISSION_HR,
        {"action": "ticket.read", "ticketType": "firewall_request", "scope": "global"},
    ],
    config.ReadCountChange: [
        {"ticketType": "incident", "classification": "cid", "before": 0, "after": 1}
    ],
    config.PersonImpact: [PERSON_IMPACT],
    config.ImpactTotals: [{"peopleGaining": 1, "peopleLosing": 0}],
    config.ShadowCoverageKind: [
        {"kind": "action_script", "read": 12},
        {"kind": "notebook", "read": 40, "notCovered": 1, "reason": "notebook_chain_unknown"},
    ],
    config.ShadowCoverage: [
        {
            "contentDigest": "a" * 64,
            "kinds": [
                {"kind": "notebook", "read": 40},
                {"kind": "legacy_flow", "read": 18},
                {"kind": "action_script", "read": 12},
            ],
        }
    ],
    config.AccessImpact: [ACCESS_IMPACT],
    config.AccessSimulationRequest: [
        {"userId": "pfrei"},
        {"userId": "pfrei", "roles": ["analyst_l2"], "version": "prod"},
        {"userId": "pfrei", "version": 2, "ticketId": "SEC-INC-48213"},
    ],
    config.ReadableCounts: [READABLE],
    config.ActionGrant: [{"action": "ticket.read", "scope": "work"}],
    config.ApprovalStepRef: [
        {"kind": "action_run", "riskClass": "critical", "step": 2},
        {"kind": "request", "ticketType": "firewall_request", "step": 1},
        {"kind": "access_session", "step": 1},
    ],
    config.SimulatedAccess: [SIMULATED_ACCESS, {"readable": READABLE}],
    config.SimulatedType: [
        SIMULATED_TYPE,
        {**SIMULATED_TYPE, "other": {"readable": READABLE}, "differs": True},
    ],
    config.ProbeDecision: [typing.cast("list[Json]", PROBE["decisions"])[0]],
    config.TicketProbe: [PROBE],
    config.AccessSimulation: [
        ACCESS_SIMULATION,
        {**ACCESS_SIMULATION, "ticketProbe": None, "countsOnly": True},
    ],
    config.ConfigDeploy: [CONFIG_DEPLOY],
    config.ConfigOwnerApprove: [CONFIG_OWNER_APPROVE],
    config.ConfigPromote: [CONFIG_PROMOTE],
    config.ConfigMarkDegraded: [{"reason": "SOC L1 lost their queue."}],
    config.ConfigRollback: [CONFIG_ROLLBACK],
    config.ConfigGateCheck: [
        typing.cast("Json", CFG_GATE_CHECKS[3]),
        {"name": "owner_approval", "passed": True, "waived": True},
        {
            "name": "access_suite",
            "passed": False,
            "refusal": "access_case_removed",
            "caseIdsRemoved": ["admin-no-business-data"],
        },
    ],
    config.ConfigPromotionGate: [CONFIG_GATE, CONFIG_GATE_REFUSED],
    config.ConfigActivation: [
        CONFIG_ACTIVATION,
        {
            **CONFIG_ACTIVATION,
            "version": 1,
            "fromVersion": None,
            "kind": "baseline",
            "activatedBy": "vibesoar",
            "activatedAt": CFG_T0,
        },
    ],
    config.ConfigDocument: [CONFIG_DOCUMENT],
    config.ConfigVersionDetail: [
        CONFIG_VERSION_DETAIL,
        {"version": CONFIG_V3_DRAFT},
    ],
    config.ConfigDiffQuery: [{}, {"against": "1"}],
    config.ConfigTextDiff: [CONFIG_TEXT_DIFF],
    config.ConfigDiff: [CONFIG_DIFF],
    config.ConfigEvidence: [
        CONFIG_EVIDENCE,
        {"version": CONFIG_V1, "generatedAt": CFG_T1},
        {
            **CONFIG_EVIDENCE,
            "activations": [
                CONFIG_ACTIVATION,
                {**CONFIG_ACTIVATION, "version": 1, "fromVersion": 2, "kind": "rollback"},
            ],
        },
    ],
    config.ConfigEvidenceExportQuery: [{}, {"format": "html"}, {"format": "json"}],
    config.ConfigAsOfQuery: [
        {"at": "2026-11-15T10:00:00Z"},
        {"at": "2026-11-15T10:00:00Z", "userId": "pfrei", "ticketId": "SEC-INC-48213"},
        {
            "at": "2026-11-15T10:00:00Z",
            "userId": "pfrei",
            "ticketId": "SEC-INC-48213",
            "action": "ticket.read",
        },
    ],
    config.AsOfDirectoryFacts: [
        ASOF_FACTS,
        {"userId": "nobody", "rolesSource": "unknown", "groupsSource": "unknown"},
    ],
    config.AsOfDecision: [
        {"action": "ticket.read", "allowed": False, "reason": "no_rule"},
        {"action": "ticket.read", "allowed": True, "reason": "allowed", "roleSet": ["auditor"]},
    ],
    config.AccessAsOf: [ACCESS_AS_OF],
    config.ConfigAsOf: [
        CONFIG_AS_OF,
        {"domain": "rbac", "at": "2026-01-01T00:00:00Z"},
        {**CONFIG_AS_OF, "access": ACCESS_AS_OF},
    ],
    config.DirectoryGroupsSynced: [
        GROUPS_SYNCED,
        {**GROUPS_SYNCED, "groupIds": [], "groupsAdded": [], "groupsRemoved": ["ciso-office"]},
    ],
}
INVALID |= {
    config.ConfigVersion: [
        {**CONFIG_V2_PROD, "promotedBy": "admin1"},
        {**CONFIG_V2_PROD, "deployedBy": "admin2", "promotedBy": "admin2"},
        {**CONFIG_V2_TEST, "justification": None},
        {**CONFIG_V2_TEST, "justification": "Too short."},
        {**CONFIG_V3_DRAFT, "compiledSha256": CFG_COMPILED_2, "schemaVersion": 1},
        {**CONFIG_V1, "commitSha": CFG_COMMIT_2},
        {**CONFIG_V2_TEST, "status": "degraded"},
        {**CONFIG_V2_TEST, "emergency": True},
    ],
    config.ConfigVersionRef: [{"domain": "platform", "version": 1, "status": "in_prod"}],
    config.ConfigLoad: [{**CONFIG_LOAD, "refusal": "hash_mismatch"}],
    config.ConfigDomain: [
        {**CONFIG_DOMAIN, "loadedBy": 3},
        {**CONFIG_DOMAIN, "rollbackVersion": 1},
    ],
    config.ConfigVersionQuery: [{"limit": 0}],
    config.ConfigSyncResult: [{"domain": "rbac", "syncedAt": CFG_T2}],
    config.ConfigFailure: [
        {"reason": "no_rule"},
        {**CONFIG_FAILURE_PATH, "path": "roles.pl\u0430tform_admin"},
        {**CONFIG_FAILURE_PATH, "guardrail": "G18"},
    ],
    config.ConfigCheck: [
        {**CONFIG_CHECK_PASSED, "failureCount": 1},
        {**CONFIG_CHECK_FAILED, "failures": []},
        _without(CONFIG_CHECK_PASSED, "compiledSha256"),
    ],
    config.AccessCase: [{**ACCESS_CASE, "reason": "no_rule"}, {**ACCESS_CASE, "expect": "maybe"}],
    config.AccessTestRunCreate: [{}],
    config.AccessTestRun: [
        {**ACCESS_TEST_RUN, "casesFailed": 1},
        {**ACCESS_TEST_RUN, "status": "running"},
        {**ACCESS_TEST_RUN, "environment": "PROD"},
        {**ACCESS_TEST_RUN, "removedCaseIds": ["admin-no-business-data"]},
    ],
    config.ShadowCounts: [{"same": -1}],
    config.ShadowBreakdown: [{**SHADOW_BREAKDOWN, "role": "root"}],
    config.ShadowEvaluation: [
        {**SHADOW_EVALUATION, "prodVersion": 2},
        {**SHADOW_EVALUATION, "endedAt": None},
        {**SHADOW_EVALUATION, "counts": {"same": 1}},
    ],
    config.ImpactDiffLine: [
        {**IMPACT_LINE, "after": "[]"},
        {**IMPACT_LINE, "after": "Jana Meier; IBAN CH93"},
    ],
    config.PermissionRef: [
        {"action": "ticket.read"},
        {"needToKnow": "hr", "scope": "global"},
        {},
    ],
    config.ReadCountChange: [
        {"ticketType": "incident", "classification": "cid", "before": -1, "after": 0}
    ],
    config.PersonImpact: [{**PERSON_IMPACT, "gained": [], "readChanges": None}],
    config.ImpactTotals: [{"peopleGaining": -1, "peopleLosing": 0}],
    config.ShadowCoverageKind: [
        {"kind": "notebook", "read": 3, "notCovered": 1},
        {"kind": "notebook", "read": 3, "reason": "notebook_chain_unknown"},
        {"kind": "Notebook", "read": 3},
        {"kind": "notebook", "read": -1},
    ],
    config.ShadowCoverage: [
        {"contentDigest": "not-a-digest", "kinds": []},
        {"kinds": []},
    ],
    config.AccessImpact: [
        {**ACCESS_IMPACT, "totals": {"peopleGaining": 0, "peopleLosing": 0}},
        {**ACCESS_IMPACT, "wider": False},
        {**ACCESS_IMPACT, "againstVersion": 2},
    ],
    config.AccessSimulationRequest: [
        {"userId": "pfrei", "version": 0},
        {"userId": "pfrei", "roles": []},
        {"userId": "pfrei", "roles": ["analyst_l2", "analyst_l2"]},
    ],
    config.ReadableCounts: [{**READABLE, "cidRevealed": -1}],
    config.ActionGrant: [{"action": "ticket.read", "scope": "everything"}],
    config.ApprovalStepRef: [
        {"kind": "action_run", "step": 1},
        {"kind": "request", "step": 1},
        {"kind": "access_session", "riskClass": "low", "step": 1},
    ],
    config.SimulatedAccess: [{}],
    config.SimulatedType: [{**SIMULATED_TYPE, "differs": True}],
    config.ProbeDecision: [{"action": "ticket.read", "prodAllowed": True}],
    config.TicketProbe: [{**PROBE, "decisions": []}],
    config.AccessSimulation: [{**ACCESS_SIMULATION, "countsOnly": True}],
    config.ConfigDeploy: [
        {**CONFIG_DEPLOY, "justification": "Two lines of reasons:\nthe second one hidden."},
        {**CONFIG_DEPLOY, "justification": " " * 30},
        _without(CONFIG_DEPLOY, "justification"),
    ],
    config.ConfigOwnerApprove: [{**CONFIG_OWNER_APPROVE, "note": ""}],
    config.ConfigPromote: [
        {**CONFIG_PROMOTE, "reviewedShadowEvaluationIds": [CFG_UUID_SHADOW, CFG_UUID_SHADOW]},
        _without(CONFIG_PROMOTE, "restorePrevious"),
    ],
    config.ConfigMarkDegraded: [{"reason": ""}],
    config.ConfigRollback: [{**CONFIG_ROLLBACK, "toVersion": 3}],
    config.ConfigGateCheck: [
        {"name": "schema", "passed": True, "refusal": "not_validated"},
        {"name": "four_eyes", "passed": True, "waived": True},
        {"name": "schema", "passed": True, "shadowHours": 2.0},
    ],
    config.ConfigPromotionGate: [
        {**CONFIG_GATE, "allowed": False},
        {**CONFIG_GATE, "checks": list(reversed(CFG_GATE_CHECKS))},
    ],
    config.ConfigActivation: [
        {**CONFIG_ACTIVATION, "fromVersion": None},
        {**CONFIG_ACTIVATION, "kind": "rollback"},
    ],
    config.ConfigDocument: [
        {**CONFIG_DOCUMENT, "path": "config/rbac/../../etc/passwd.yaml"},
        {**CONFIG_DOCUMENT, "path": "flows/defender-xdr/flow.yaml"},
    ],
    config.ConfigVersionDetail: [{"version": CONFIG_V2_TEST}],
    config.ConfigDiffQuery: [{"against": "0"}, {"against": "candidate"}],
    config.ConfigTextDiff: [{**CONFIG_TEXT_DIFF, "path": "README.md"}],
    config.ConfigDiff: [{**CONFIG_DIFF, "againstVersion": 2}],
    config.ConfigEvidence: [
        {**CONFIG_EVIDENCE, "impact": {**ACCESS_IMPACT, "version": 3, "againstVersion": 2}},
        {
            **CONFIG_EVIDENCE,
            "activations": [{**CONFIG_ACTIVATION, "version": 4, "fromVersion": 3}],
        },
    ],
    config.ConfigEvidenceExportQuery: [{"format": "pdf"}],
    config.ConfigAsOfQuery: [
        {"at": "2026-11-15T10:00:00"},
        {"at": "2026-11-15T10:00:00Z", "userId": "pfrei"},
        {"at": "2026-11-15T10:00:00Z", "action": "ticket.read"},
    ],
    config.AsOfDirectoryFacts: [
        {**ASOF_FACTS, "rolesRecordedAt": None},
        {**ASOF_FACTS, "groupsRecordedAt": CFG_T0},
        {**ASOF_FACTS, "rolesSource": "unknown", "rolesRecordedAt": None},
    ],
    config.AsOfDecision: [
        {"action": "ticket.read", "allowed": True, "reason": "allowed"},
        {"action": "ticket.read", "allowed": False, "reason": "no_rule", "roleSet": ["auditor"]},
    ],
    config.AccessAsOf: [
        {**ACCESS_AS_OF, "userId": "lmeier"},
        {**ACCESS_AS_OF, "decisions": []},
    ],
    config.ConfigAsOf: [
        {**CONFIG_AS_OF, "activation": None},
        {**CONFIG_AS_OF, "at": "2026-11-01T00:00:00Z"},
        {"domain": "rbac", "at": "2026-01-01T00:00:00Z", "access": ACCESS_AS_OF},
    ],
    config.DirectoryGroupsSynced: [
        {**GROUPS_SYNCED, "groupsAdded": []},
        {**GROUPS_SYNCED, "source": "admin"},
    ],
}


CFG_PROPOSAL_ID = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e48"
"""A proposal of the matrix editor (CF-031): admin1 grants need-to-know hr to Insider Risk
(C14) in the form; the proposal is committed as admin1 by knots-api and synced as version 3.
A second one would give platform_admin ticket.read and is refused at its path."""
CFG_COMMIT_MESSAGE = "Grant need-to-know hr to Insider Risk (C14)"
CONFIG_PROPOSAL_DOCUMENT: Json = {
    "path": "config/rbac/attributes.yaml",
    "text": "schemaVersion: 1\nneedToKnow:\n  hr:\n    grantedToTeams: [insider-risk]\n",
}
CONFIG_PROPOSAL_ROLES: Json = {"path": "config/rbac/roles.yaml", "text": "schemaVersion: 1\n"}
CFG_PROPOSAL_TWO: list[JsonValue] = [CONFIG_PROPOSAL_DOCUMENT, CONFIG_PROPOSAL_ROLES]
CFG_PROPOSAL_TWICE: list[JsonValue] = [CONFIG_PROPOSAL_DOCUMENT, CONFIG_PROPOSAL_DOCUMENT]
CFG_PROPOSAL_TWO_DOMAINS: list[JsonValue] = [
    CONFIG_PROPOSAL_DOCUMENT,
    {"path": "config/sla/policies.yaml", "text": "schemaVersion: 1\n"},
]
CFG_PROPOSAL_TOO_LARGE: list[JsonValue] = [
    {"path": "config/rbac/roles.yaml", "text": "#" * 200_000},
    {"path": "config/rbac/attributes.yaml", "text": "#" * 100_000},
]
CONFIG_PROPOSAL: Json = {
    "baseCommitSha": CFG_COMMIT_2,
    "documents": [CONFIG_PROPOSAL_DOCUMENT],
    "commitMessage": CFG_COMMIT_MESSAGE,
}
CFG_PROPOSAL_REF: Json = {
    "domain": "rbac",
    "version": 3,
    "commitSha": CFG_COMMIT_3,
    "status": "validated",
}
CFG_PROPOSAL_CHECKS: list[JsonValue] = [
    {"kind": "schema", "passed": True, "checkedAt": CFG_T2},
    {"kind": "compile", "passed": True, "compiledSha256": CFG_COMPILED_2, "checkedAt": CFG_T2},
    {"kind": "guardrails", "passed": True, "compiledSha256": CFG_COMPILED_2, "checkedAt": CFG_T2},
    {
        "kind": "access_suite",
        "passed": True,
        "compiledSha256": CFG_COMPILED_2,
        "checkedAt": CFG_T2,
    },
]
CONFIG_PROPOSAL_COMMITTED: Json = {
    "id": CFG_PROPOSAL_ID,
    "domain": "rbac",
    "outcome": "committed",
    "baseCommitSha": CFG_COMMIT_2,
    "commitSha": CFG_COMMIT_3,
    "checks": CFG_PROPOSAL_CHECKS,
    "sync": {
        "domain": "rbac",
        "syncedAt": CFG_T2,
        "headCommitSha": CFG_COMMIT_3,
        "registered": [CFG_PROPOSAL_REF],
    },
    "version": CFG_PROPOSAL_REF,
    "proposedAt": CFG_T2,
}
CONFIG_PROPOSAL_REFUSED: Json = {
    "id": CFG_PROPOSAL_ID,
    "domain": "rbac",
    "outcome": "refused",
    "baseCommitSha": CFG_COMMIT_2,
    "checks": [
        {"kind": "schema", "passed": True, "checkedAt": CFG_T2},
        {
            "kind": "compile",
            "passed": False,
            "failures": [CONFIG_FAILURE_PATH],
            "failureCount": 1,
            "checkedAt": CFG_T2,
        },
    ],
    "proposedAt": CFG_T2,
}
CONFIG_PROPOSAL_MERGE_REQUEST: Json = {
    "id": CFG_PROPOSAL_ID,
    "domain": "rbac",
    "outcome": "merge_request",
    "baseCommitSha": CFG_COMMIT_2,
    "commitSha": CFG_COMMIT_3,
    "mergeRequestIid": 12,
    "checks": CFG_PROPOSAL_CHECKS,
    "proposedAt": CFG_T2,
}

VALID |= {
    config.ConfigProposalDocument: [CONFIG_PROPOSAL_DOCUMENT, CONFIG_PROPOSAL_ROLES],
    config.ConfigProposal: [
        CONFIG_PROPOSAL,
        {
            **CONFIG_PROPOSAL,
            "documents": CFG_PROPOSAL_TWO,
            "commitMessage": "  GP-009 for SOC L2 as well, bank change CHG-48292  ",
        },
    ],
    config.ConfigProposalResult: [
        CONFIG_PROPOSAL_COMMITTED,
        CONFIG_PROPOSAL_REFUSED,
        CONFIG_PROPOSAL_MERGE_REQUEST,
    ],
}
INVALID |= {
    config.ConfigProposalDocument: [
        {**CONFIG_PROPOSAL_DOCUMENT, "path": "config/rbac/tests/four-eyes.yaml"},
        {**CONFIG_PROPOSAL_DOCUMENT, "path": "flows/triage/flow.yaml"},
        {**CONFIG_PROPOSAL_DOCUMENT, "path": "config/rbac/../../flows/x.yaml"},
        {**CONFIG_PROPOSAL_DOCUMENT, "text": ""},
    ],
    config.ConfigProposal: [
        {**CONFIG_PROPOSAL, "documents": []},
        {**CONFIG_PROPOSAL, "documents": CFG_PROPOSAL_TWICE},
        {**CONFIG_PROPOSAL, "documents": CFG_PROPOSAL_TWO_DOMAINS},
        {**CONFIG_PROPOSAL, "commitMessage": "short"},
        {**CONFIG_PROPOSAL, "commitMessage": "Two lines\nof commit message"},
        {**CONFIG_PROPOSAL, "baseCommitSha": "main"},
        {**CONFIG_PROPOSAL, "documents": CFG_PROPOSAL_TOO_LARGE},
    ],
    config.ConfigProposalResult: [
        {**CONFIG_PROPOSAL_REFUSED, "commitSha": CFG_COMMIT_3},
        {**CONFIG_PROPOSAL_COMMITTED, "checks": CONFIG_PROPOSAL_REFUSED["checks"]},
        {**CONFIG_PROPOSAL_COMMITTED, "sync": None},
        {**CONFIG_PROPOSAL_COMMITTED, "version": {**CFG_PROPOSAL_REF, "commitSha": CFG_COMMIT_2}},
        {**CONFIG_PROPOSAL_MERGE_REQUEST, "mergeRequestIid": None},
        {**CONFIG_PROPOSAL_MERGE_REQUEST, "version": CFG_PROPOSAL_REF},
    ],
}

CN_T0 = "2026-11-02T08:00:00Z"
CN_T1 = "2026-11-02T09:00:00Z"
CN_T2 = "2026-11-03T10:00:00Z"
CN_T3 = "2026-11-03T10:05:00Z"
CN_COMMIT_2 = "5f0c6a7e1b2d3c4f5a6b7c8d9e0f1a2b3c4d5e6f"
CN_COMMIT_3 = "6a1d7b8f2c3e4d5a6b7c8d9e0f1a2b3c4d5e6f70"
CN_CONTENT_1 = "a1" * 32
CN_CONTENT_2 = "a2" * 32
CN_COMPILED_1 = "b1" * 32
CN_COMPILED_2 = "b2" * 32
CN_SCRIPT = "c1" * 32
CN_SCRIPT_TEST = "c2" * 32
CN_JUSTIFICATION = "Defender XDR in the native Graph shape (K16), bank change CHG-48291."
"""Of defender-xdr version 2, the demo's first read change (K16) after the shipped baseline,
version 1: the native Graph mapping, committed and deployed by admin1 with this
justification, read shadow reviewed, promoted by admin2. defender-endpoint version 2
implements endpoint.isolate as a script; sbrunner (ciso-office) approves it as owner. The
connector fixtures carry ids, hashes, counts, request names, test ids and field names
only."""
CN_PROMOTION = "Read shadow reviewed, all items the same; bank change CHG-48291."
CN_UUID_V1 = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e01"
CN_UUID_V2 = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e02"
CN_UUID_TEST_RUN = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e03"
CN_UUID_SCENARIO = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e04"
CN_UUID_SHADOW = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e05"
CN_UUID_ACT = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e06"
CN_UUID_STOP = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e07"
CN_UUID_APPROVAL = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e08"
CN_UUID_MDE_V2 = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e09"
CN_UUID_CANARY = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e0a"
CN_UUID_PLAN = "3e5a7c9e-1b3d-4f5a-8c7e-9a1b3c5d7e0b"
CN_YAML = "connectors/defender-xdr/connector.yaml"
CN_SCRIPT_PATH = "connectors/defender-endpoint/actions/endpoint_isolate.py"

CONNECTOR_V1: Json = {
    "id": CN_UUID_V1,
    "connectorId": "defender-xdr",
    "version": 1,
    "origin": "baseline",
    "commitSha": None,
    "contentSha256": CN_CONTENT_1,
    "compiledSha256": CN_COMPILED_1,
    "schemaVersion": 1,
    "readsChanged": False,
    "actionsChanged": False,
    "ownerApprovalRequired": False,
    "status": "in_prod",
    "authorId": "vibesoar",
    "contributorIds": [],
    "committedAt": CN_T0,
    "syncedAt": CN_T0,
}
CONNECTOR_V2_TEST: Json = {
    "id": CN_UUID_V2,
    "connectorId": "defender-xdr",
    "version": 2,
    "origin": "commit",
    "commitSha": CN_COMMIT_2,
    "contentSha256": CN_CONTENT_2,
    "compiledSha256": CN_COMPILED_2,
    "schemaVersion": 1,
    "readsChanged": True,
    "actionsChanged": False,
    "ownerApprovalRequired": False,
    "status": "in_test",
    "authorId": "admin1",
    "contributorIds": ["admin1"],
    "committedAt": CN_T0,
    "syncedAt": CN_T0,
    "deployedBy": "admin1",
    "deployedAt": CN_T1,
    "justification": CN_JUSTIFICATION,
}
CONNECTOR_V2_PROD: Json = {
    **CONNECTOR_V2_TEST,
    "status": "in_prod",
    "promotedBy": "admin2",
    "promotedAt": CN_T3,
    "restorePrevious": "allowed",
}
CONNECTOR_V3_DRAFT: Json = {
    "id": UUID_C,
    "connectorId": "defender-xdr",
    "version": 3,
    "commitSha": CN_COMMIT_3,
    "contentSha256": "a3" * 32,
    "status": "draft",
    "authorId": "admin2",
    "contributorIds": ["admin2"],
    "committedAt": CN_T2,
    "syncedAt": CN_T2,
}
SCRIPT_HASH: Json = {
    "actionId": "endpoint.isolate",
    "path": CN_SCRIPT_PATH,
    "sha256": CN_SCRIPT,
    "testSha256": CN_SCRIPT_TEST,
}
CONNECTOR_MDE_V2: Json = {
    **CONNECTOR_V2_TEST,
    "id": CN_UUID_MDE_V2,
    "connectorId": "defender-endpoint",
    "scriptHashes": [SCRIPT_HASH],
    "readsChanged": False,
    "actionsChanged": True,
    "ownerApprovalRequired": True,
}
CONNECTOR_REF_V1: Json = {"connectorId": "defender-xdr", "version": 1, "status": "in_prod"}
CONNECTOR_REF_V2: Json = {
    "connectorId": "defender-xdr",
    "version": 2,
    "commitSha": CN_COMMIT_2,
    "status": "in_test",
}
CONNECTOR_ACTION_DECLARATIVE: Json = {
    "actionId": "endpoint.release_isolation",
    "implementation": "declarative",
    "requestNames": ["action"],
}
CONNECTOR_ACTION_SCRIPT: Json = {
    "actionId": "endpoint.isolate",
    "implementation": "script",
    "requestNames": ["machines_by_name", "machine_isolate"],
}
CONNECTOR_SUMMARY_XDR: Json = {"reads": 2, "writes": 0, "role": "source"}
CONNECTOR_SUMMARY_MDE: Json = {
    "reads": 2,
    "writes": 2,
    "nonGetReads": ["query"],
    "nativeDryRuns": ["endpoint.release_isolation"],
    "actions": [CONNECTOR_ACTION_SCRIPT, CONNECTOR_ACTION_DECLARATIVE],
    "queryKinds": ["device", "device_timeline"],
    "role": "connector",
}
CONNECTOR_LOAD: Json = {
    "processInstance": "worker:knots-worker-1:3",
    "processKind": "worker",
    "connectorId": "defender-xdr",
    "version": 1,
    "status": "loaded",
    "loadedAt": CN_T0,
    "lastSeenAt": CN_T1,
}
CONNECTOR_LOAD_REFUSED: Json = {
    **CONNECTOR_LOAD,
    "processInstance": "api:knots-api-1:7",
    "processKind": "api",
    "status": "refused",
    "refusal": "hash_mismatch",
}
CONNECTOR_STOP_STATE: Json = {
    "stoppedBy": "pfrei",
    "stoppedAt": CN_T2,
    "activationId": CN_UUID_STOP,
}
CONNECTOR_DEFINITION: Json = {
    "connectorId": "defender-xdr",
    "product": "Microsoft Defender XDR",
    "capabilities": ["detection"],
    "role": "source",
    "prod": CONNECTOR_REF_V1,
    "test": CONNECTOR_REF_V2,
    "instanceHost": "mock-world:8090",
    "loads": [CONNECTOR_LOAD, {**CONNECTOR_LOAD, "processInstance": "worker:knots-worker-2:3"}],
    "processes": 3,
    "loadedBy": 2,
}
CONNECTOR_FAILURE_PATH: Json = {
    "path": "requests.alerts.headers.Authorization",
    "reason": "header_not_allowed",
    "guardrail": "CG4",
}
CONNECTOR_FAILURE_TEST: Json = {"testId": "replay:alerts", "reason": "mapping_rejected"}
CONNECTOR_CHECK_PASSED: Json = {
    "kind": "guardrails",
    "passed": True,
    "compiledSha256": CN_COMPILED_2,
    "checkedAt": CN_T0,
}
CONNECTOR_CHECK_FAILED: Json = {
    "kind": "schema",
    "passed": False,
    "failures": [CONNECTOR_FAILURE_PATH],
    "failureCount": 2,
    "checkedAt": CN_T2,
}
CONNECTOR_TEST_RUN: Json = {
    "id": CN_UUID_TEST_RUN,
    "connectorId": "defender-xdr",
    "version": 2,
    "environment": "TEST",
    "status": "passed",
    "compiledSha256": CN_COMPILED_2,
    "requestedBy": "admin1",
    "testsTotal": 14,
    "testsPassed": 14,
    "startedAt": CN_T1,
    "finishedAt": "2026-11-02T09:00:04Z",
}
CONNECTOR_TEST_RUN_FAILED: Json = {
    **CONNECTOR_TEST_RUN,
    "status": "failed",
    "testsPassed": 13,
    "testsFailed": 1,
    "failedTestIds": ["replay:alerts"],
}
CONNECTOR_SCENARIO_FAILURE: Json = {
    "expectationId": "only-the-laptop",
    "reason": "outside_targets",
    "requestName": "machine_isolate",
    "fields": ["healthStatus"],
}
CONNECTOR_SCENARIO_RUN: Json = {
    "id": CN_UUID_SCENARIO,
    "connectorId": "defender-xdr",
    "version": 2,
    "commitSha": CN_COMMIT_2,
    "check": "author_scenario",
    "scenarioId": "alerts-since-cursor",
    "scenarioSha256": "e1" * 32,
    "requestNames": ["alerts"],
    "status": "passed",
    "requestedBy": "admin1",
    "startedAt": CN_T1,
    "finishedAt": "2026-11-02T09:01:10Z",
}
CONNECTOR_PURITY_RUN: Json = {
    **CONNECTOR_SCENARIO_RUN,
    "check": "read_purity",
    "scenarioId": None,
    "scenarioSha256": None,
}
READ_SHADOW: Json = {
    "polls": 3,
    "same": 1260,
    "changed": 0,
    "new": 0,
    "missing": 0,
}
PLAN_SHADOW: Json = {
    "runs": 2,
    "same": 1,
    "differing": [{"requestName": "action", "part": "body_fields", "count": 1}],
}
CONNECTOR_SHADOW_RUN: Json = {
    "id": CN_UUID_SHADOW,
    "connectorId": "defender-xdr",
    "version": 2,
    "prodVersion": 1,
    "kind": "read",
    "status": "completed",
    "read": READ_SHADOW,
    "startedAt": CN_T1,
    "endedAt": CN_T2,
}
CONNECTOR_PLAN_SHADOW_RUN: Json = {
    "id": CN_UUID_PLAN,
    "connectorId": "defender-endpoint",
    "version": 2,
    "prodVersion": 1,
    "kind": "plan",
    "status": "completed",
    "plan": PLAN_SHADOW,
    "startedAt": CN_T1,
    "endedAt": CN_T2,
}
CONNECTOR_DIFF_LINE: Json = {
    "area": "mapping",
    "path": "source.events.record.occurredAt",
    "field": "occurredAt",
    "before": "/@knots.event/occurredAt",
    "after": "/createdDateTime",
    "direction": "both",
}
CONNECTOR_DIFF_ACTION_LINE: Json = {
    "area": "action",
    "path": "connector.actions.endpoint.isolate.script",
    "actionId": "endpoint.isolate",
    "after": "actions/endpoint_isolate.py",
    "direction": "both",
    "ownerApproval": True,
}
CONNECTOR_TEXT_DIFF: Json = {
    "path": CN_YAML,
    "unifiedDiff": "@@ -18 +18 @@\n-      occurredAt: /@knots.event/occurredAt\n"
    "+      occurredAt: /createdDateTime\n",
}
CONNECTOR_DIFF: Json = {
    "connectorId": "defender-xdr",
    "version": 2,
    "againstVersion": 1,
    "lines": [CONNECTOR_DIFF_LINE],
    "text": [CONNECTOR_TEXT_DIFF],
    "readsChanged": True,
    "actionsChanged": False,
    "ownerApprovalRequired": False,
}
CONNECTOR_DEPENDENCY: Json = {
    "kind": "action_in_use",
    "actionId": "endpoint.isolate",
    "playbookId": "credential-stealer-response",
}
CN_GATE_CHECKS: list[JsonValue] = [
    {"name": "schema", "passed": True},
    {"name": "kinds", "passed": True},
    {"name": "guardrails", "passed": True, "testRunIds": [CN_UUID_TEST_RUN]},
    {"name": "replay", "passed": True, "testRunIds": [CN_UUID_TEST_RUN]},
    {"name": "read_purity", "passed": True},
    {"name": "scenarios", "passed": True, "scenarioRunIds": [CN_UUID_SCENARIO]},
    {
        "name": "shadow",
        "passed": True,
        "shadowRunIds": [CN_UUID_SHADOW],
        "shadowPolls": 3,
        "shadowPollsRequired": 3,
        "shadowMissing": 0,
    },
    {"name": "dependencies", "passed": True},
    {"name": "owner_approval", "passed": True, "waived": True},
    {"name": "lint", "passed": True, "lint": LINT_CLEAN},
    {"name": "four_eyes", "passed": True},
    {"name": "justification", "passed": True, "justification": CN_JUSTIFICATION},
]
CONNECTOR_GATE: Json = {
    "connectorId": "defender-xdr",
    "version": 2,
    "commitSha": CN_COMMIT_2,
    "contentSha256": CN_CONTENT_2,
    "compiledSha256": CN_COMPILED_2,
    "allowed": True,
    "checks": CN_GATE_CHECKS,
    "ownerApprovalRequired": False,
    "evaluatedAt": CN_T2,
}
CONNECTOR_GATE_REFUSED: Json = {
    **CONNECTOR_GATE,
    "allowed": False,
    "checks": [
        *CN_GATE_CHECKS[:10],
        {"name": "four_eyes", "passed": False, "refusal": "own_commit"},
        *CN_GATE_CHECKS[11:],
    ],
}
CONNECTOR_DEPLOY: Json = {
    "commitSha": CN_COMMIT_2,
    "contentSha256": CN_CONTENT_2,
    "justification": CN_JUSTIFICATION,
    "note": "Defender XDR in the native Graph shape (K16).",
}
CONNECTOR_OWNER_APPROVE: Json = {
    "contentSha256": CN_CONTENT_2,
    "compiledSha256": CN_COMPILED_2,
    "scriptHashes": [SCRIPT_HASH],
    "note": "CISO office: look up by name, then isolate; one machine per device.",
}
CONNECTOR_PROMOTE: Json = {
    "commitSha": CN_COMMIT_2,
    "contentSha256": CN_CONTENT_2,
    "compiledSha256": CN_COMPILED_2,
    "reviewedShadowRunIds": [CN_UUID_SHADOW],
    "justification": CN_PROMOTION,
    "restorePrevious": "allowed",
    "note": "Read shadow reviewed: 3 polls, all items the same.",
}
CONNECTOR_ROLLBACK: Json = {
    "fromVersion": 2,
    "toVersion": 1,
    "reason": "The Defender XDR canary failed after the promotion.",
}
CONNECTOR_STOP: Json = {"reason": "The product answers with other tenants' alerts."}
CONNECTOR_RESUME: Json = {
    "stopActivationId": CN_UUID_STOP,
    "reason": "Vendor confirmed the fix; tenant isolation checked.",
}
CONNECTOR_ACTIVATION: Json = {
    "id": CN_UUID_ACT,
    "connectorId": "defender-xdr",
    "version": 2,
    "fromVersion": 1,
    "kind": "promote",
    "activatedBy": "admin2",
    "activatedAt": CN_T3,
}
CONNECTOR_STOP_ACTIVATION: Json = {
    "id": CN_UUID_STOP,
    "connectorId": "defender-xdr",
    "version": 2,
    "kind": "stop",
    "activatedBy": "pfrei",
    "activatedAt": "2026-11-04T07:30:00Z",
    "reason": "The product answers with other tenants' alerts.",
}
CONNECTOR_DOCUMENT: Json = {
    "path": CN_YAML,
    "sha256": "f1" * 32,
    "text": "schemaVersion: 1\nid: defender-xdr\nauth:\n  scheme: bearer\n  slot: api-token\n",
}
CONNECTOR_VERSION_DETAIL: Json = {
    "version": CONNECTOR_V2_TEST,
    "summary": CONNECTOR_SUMMARY_XDR,
    "documents": [CONNECTOR_DOCUMENT],
    "compiled": {"schemaVersion": 1, "id": "defender-xdr", "requests": {"alerts": {}}},
    "checks": [CONNECTOR_CHECK_PASSED],
}
CONNECTOR_APPROVAL: Json = {
    "id": CN_UUID_APPROVAL,
    "subjectType": "connector_version",
    "subjectId": CN_UUID_MDE_V2,
    "step": 1,
    "requestedBy": "admin1",
    "approverId": "sbrunner",
    "decision": "approve",
    "note": "CISO office: look up by name, then isolate; one machine per device.",
    "decidedAt": CN_T2,
}
CONNECTOR_EVIDENCE: Json = {
    "version": CONNECTOR_V2_PROD,
    "diff": CONNECTOR_DIFF,
    "checks": [CONNECTOR_CHECK_PASSED],
    "testRuns": [CONNECTOR_TEST_RUN],
    "scenarioRuns": [CONNECTOR_SCENARIO_RUN, CONNECTOR_PURITY_RUN],
    "shadowRuns": [CONNECTOR_SHADOW_RUN],
    "gate": CONNECTOR_GATE,
    "activations": [CONNECTOR_ACTIVATION],
    "loads": [{**CONNECTOR_LOAD, "version": 2, "loadedAt": CN_T3, "lastSeenAt": CN_T3}],
    "canaryRunIds": [CN_UUID_CANARY],
    "justification": CN_JUSTIFICATION,
    "generatedAt": "2026-11-04T08:00:00Z",
}
CONNECTOR_AS_OF: Json = {
    "connectorId": "defender-xdr",
    "at": "2026-11-15T10:00:00Z",
    "version": 2,
    "compiledSha256": CN_COMPILED_2,
    "activation": CONNECTOR_ACTIVATION,
}
ISOLATE_KIND: Json = {
    "actionId": "endpoint.isolate",
    "capability": "orchestration",
    "paramsSchema": {"type": "object", "required": ["deviceIds"]},
    "riskFloor": "high",
    "blastRadiusCeiling": 5,
    "dryRunModes": ["native", "preview"],
    "requiresDryRun": True,
    "writesPerTarget": 1,
    "timeoutCeilingSeconds": 120,
}
CONNECTOR_ACTION_DETAIL: Json = {
    "connectorId": "defender-endpoint",
    "version": 2,
    "kind": ISOLATE_KIND,
    "implementation": "script",
    "requestNames": ["machines_by_name", "machine_isolate"],
    "scriptPath": CN_SCRIPT_PATH,
    "scriptSha256": CN_SCRIPT,
    "scriptCoveragePercent": 100.0,
    "effectiveRiskClass": "high",
    "effectiveBlastRadiusLimit": 5,
    "dryRunMode": "preview",
    "playbookIds": ["credential-stealer-response"],
    "automationRuleIds": [],
    "runCounts": [{"status": "succeeded", "count": 4}, {"status": "rejected", "count": 1}],
    "medianDurationMs": 1840,
}
PAM_KIND: Json = {
    **ISOLATE_KIND,
    "actionId": "pam.checkout_account",
    "capability": "identity",
    "riskFloor": "critical",
    "blastRadiusCeiling": 1,
    "dryRunModes": ["preview"],
    "tier0": True,
}

VALID |= {
    connector_content.ScriptHash: [SCRIPT_HASH],
    connector_content.ConnectorVersion: [
        CONNECTOR_V1,
        CONNECTOR_V2_TEST,
        CONNECTOR_V2_PROD,
        CONNECTOR_V3_DRAFT,
        CONNECTOR_MDE_V2,
    ],
    connector_content.ConnectorVersionRef: [CONNECTOR_REF_V1, CONNECTOR_REF_V2],
    connector_content.ConnectorActionImplementation: [
        CONNECTOR_ACTION_DECLARATIVE,
        CONNECTOR_ACTION_SCRIPT,
    ],
    connector_content.ConnectorVersionSummary: [CONNECTOR_SUMMARY_XDR, CONNECTOR_SUMMARY_MDE],
    connector_content.ConnectorLoad: [CONNECTOR_LOAD, CONNECTOR_LOAD_REFUSED],
    connector_content.ConnectorStopState: [CONNECTOR_STOP_STATE],
    connector_content.ConnectorDefinitionSummary: [
        CONNECTOR_DEFINITION,
        {
            "connectorId": "defender-endpoint",
            "product": "Microsoft Defender for Endpoint",
            "capabilities": ["detection", "orchestration"],
            "role": "connector",
            "prod": {"connectorId": "defender-endpoint", "version": 1, "status": "degraded"},
            "rollbackVersion": None,
            "processes": 0,
            "loadedBy": 0,
            "stopped": CONNECTOR_STOP_STATE,
        },
    ],
    connector_content.ConnectorVersionQuery: [{}, {"status": "in_test", "limit": 20}],
    connector_content.ConnectorSyncResult: [
        {
            "syncedAt": CN_T2,
            "headCommitSha": CN_COMMIT_3,
            "registered": [
                {
                    "connectorId": "defender-xdr",
                    "version": 3,
                    "commitSha": CN_COMMIT_3,
                    "status": "draft",
                }
            ],
        }
    ],
    connector_content.ConnectorFailure: [CONNECTOR_FAILURE_PATH, CONNECTOR_FAILURE_TEST],
    connector_content.ConnectorCheck: [CONNECTOR_CHECK_PASSED, CONNECTOR_CHECK_FAILED],
    connector_content.ConnectorTestRunCreate: [{"compiledSha256": CN_COMPILED_2}],
    connector_content.ConnectorTestRun: [
        CONNECTOR_TEST_RUN,
        CONNECTOR_TEST_RUN_FAILED,
        {
            **CONNECTOR_TEST_RUN,
            "connectorId": "defender-endpoint",
            "environment": "PROD",
            "processInstance": "worker:knots-worker-1:3",
            "requestedBy": None,
            "scriptCoveragePercent": 100.0,
        },
    ],
    connector_content.ConnectorScenarioFailure: [
        CONNECTOR_SCENARIO_FAILURE,
        {"expectationId": "query-is-pure", "reason": "state_changed"},
    ],
    connector_content.ConnectorScenarioRunCreate: [{"commitSha": CN_COMMIT_2}],
    connector_content.ConnectorScenarioRun: [
        CONNECTOR_SCENARIO_RUN,
        CONNECTOR_PURITY_RUN,
        {
            **CONNECTOR_SCENARIO_RUN,
            "connectorId": "defender-endpoint",
            "check": "target_confinement",
            "scenarioId": None,
            "scenarioSha256": None,
            "requestNames": ["machine_isolate"],
            "actionIds": ["endpoint.isolate"],
            "status": "failed",
            "failures": [CONNECTOR_SCENARIO_FAILURE],
        },
    ],
    connector_content.ReadShadowCounts: [
        READ_SHADOW,
        {"polls": 1, "same": 418, "changed": 2, "changedFields": ["severity"]},
    ],
    connector_content.PlanDifference: [
        {"requestName": "action", "part": "body_fields", "count": 1}
    ],
    connector_content.PlanShadowCounts: [PLAN_SHADOW, {}],
    connector_content.ConnectorShadowRun: [
        CONNECTOR_SHADOW_RUN,
        CONNECTOR_PLAN_SHADOW_RUN,
        {**CONNECTOR_SHADOW_RUN, "status": "running", "endedAt": None},
    ],
    connector_content.ConnectorDiffLine: [
        CONNECTOR_DIFF_LINE,
        CONNECTOR_DIFF_ACTION_LINE,
        {
            "area": "limit",
            "path": "limits.pageSize",
            "before": "500",
            "after": "200",
            "direction": "narrower",
        },
    ],
    connector_content.ConnectorDiffQuery: [{}, {"against": "1"}],
    connector_content.ConnectorTextDiff: [CONNECTOR_TEXT_DIFF],
    connector_content.ConnectorDiff: [
        CONNECTOR_DIFF,
        {
            **CONNECTOR_DIFF,
            "connectorId": "defender-endpoint",
            "lines": [CONNECTOR_DIFF_ACTION_LINE],
            "text": [],
            "readsChanged": False,
            "actionsChanged": True,
            "ownerApprovalRequired": True,
        },
    ],
    connector_content.ConnectorDependency: [
        CONNECTOR_DEPENDENCY,
        {
            "kind": "automation_risk_raised",
            "actionId": "mail.purge",
            "automationRuleId": "purge-reported-phish",
        },
    ],
    connector_content.ConnectorGateCheck: [
        typing.cast("Json", CN_GATE_CHECKS[6]),
        {"name": "owner_approval", "passed": True, "approvalId": CN_UUID_APPROVAL},
        {
            "name": "dependencies",
            "passed": False,
            "refusal": "action_in_use",
            "dependencies": [CONNECTOR_DEPENDENCY],
        },
        {
            "name": "read_purity",
            "passed": False,
            "refusal": "purity_missing",
            "requestNames": ["query"],
        },
    ],
    connector_content.ConnectorPromotionGate: [CONNECTOR_GATE, CONNECTOR_GATE_REFUSED],
    connector_content.ConnectorDeploy: [CONNECTOR_DEPLOY],
    connector_content.ConnectorOwnerApprove: [CONNECTOR_OWNER_APPROVE],
    connector_content.ConnectorPromote: [
        CONNECTOR_PROMOTE,
        {**CONNECTOR_PROMOTE, "missingConfirmed": True, "restorePrevious": "blocked"},
    ],
    connector_content.ConnectorMarkDegraded: [{"reason": "The Defender XDR canary failed."}],
    connector_content.ConnectorRollback: [CONNECTOR_ROLLBACK],
    connector_content.ConnectorStop: [CONNECTOR_STOP],
    connector_content.ConnectorResume: [CONNECTOR_RESUME],
    connector_content.ConnectorActivation: [
        CONNECTOR_ACTIVATION,
        CONNECTOR_STOP_ACTIVATION,
        {
            **CONNECTOR_ACTIVATION,
            "version": 1,
            "fromVersion": None,
            "kind": "baseline",
            "activatedBy": "vibesoar",
            "activatedAt": CN_T0,
        },
    ],
    connector_content.ConnectorDocument: [
        CONNECTOR_DOCUMENT,
        {**CONNECTOR_DOCUMENT, "path": CN_SCRIPT_PATH, "text": '"""endpoint.isolate."""\n'},
    ],
    connector_content.ConnectorVersionDetail: [
        CONNECTOR_VERSION_DETAIL,
        {"version": CONNECTOR_V3_DRAFT},
    ],
    connector_content.ConnectorEvidence: [
        CONNECTOR_EVIDENCE,
        {"version": CONNECTOR_V1, "generatedAt": CN_T1},
        {
            "version": CONNECTOR_MDE_V2,
            "approvals": [CONNECTOR_APPROVAL],
            "shadowRuns": [CONNECTOR_PLAN_SHADOW_RUN],
            "generatedAt": CN_T2,
        },
    ],
    connector_content.ConnectorAsOfQuery: [{"at": "2026-11-15T10:00:00Z"}],
    connector_content.ConnectorAsOf: [
        CONNECTOR_AS_OF,
        {**CONNECTOR_AS_OF, "stopped": True},
        {"connectorId": "defender-xdr", "at": "2026-01-01T00:00:00Z"},
    ],
    connector_content.ActionKindContract: [ISOLATE_KIND, PAM_KIND],
    connector_content.ActionRunCount: [{"status": "succeeded", "count": 4}],
    connector_content.ConnectorActionDetail: [
        CONNECTOR_ACTION_DETAIL,
        {
            "connectorId": "cyberark",
            "kind": PAM_KIND,
            "effectiveRiskClass": "critical",
            "effectiveBlastRadiusLimit": 1,
        },
    ],
}
INVALID |= {
    connector_content.ScriptHash: [
        {**SCRIPT_HASH, "path": "connectors/defender-endpoint/actions/test_endpoint_isolate.py"},
        {**SCRIPT_HASH, "path": CN_YAML},
    ],
    connector_content.ConnectorVersion: [
        {**CONNECTOR_V2_PROD, "promotedBy": "admin1"},
        {**CONNECTOR_V2_PROD, "deployedBy": "admin2", "promotedBy": "admin2"},
        {**CONNECTOR_V2_TEST, "justification": None},
        {**CONNECTOR_V2_TEST, "justification": "Too short."},
        {**CONNECTOR_V3_DRAFT, "compiledSha256": CN_COMPILED_2, "schemaVersion": 1},
        {**CONNECTOR_V1, "commitSha": CN_COMMIT_2},
        {**CONNECTOR_V2_TEST, "status": "degraded"},
        {**CONNECTOR_MDE_V2, "ownerApprovalRequired": False},
        {**CONNECTOR_V2_TEST, "ownerApprovalRequired": None},
        {**CONNECTOR_V1, "readsChanged": True},
        {**CONNECTOR_MDE_V2, "scriptHashes": [SCRIPT_HASH, SCRIPT_HASH]},
    ],
    connector_content.ConnectorVersionRef: [
        {"connectorId": "Defender XDR", "version": 1, "status": "in_prod"}
    ],
    connector_content.ConnectorActionImplementation: [
        {**CONNECTOR_ACTION_DECLARATIVE, "requestNames": ["action", "query"]},
        {**CONNECTOR_ACTION_SCRIPT, "requestNames": []},
        {**CONNECTOR_ACTION_SCRIPT, "implementation": "code"},
    ],
    connector_content.ConnectorVersionSummary: [
        {**CONNECTOR_SUMMARY_XDR, "queryKinds": ["device"]},
        {**CONNECTOR_SUMMARY_MDE, "nativeDryRuns": ["endpoint.block_ioc"]},
        {**CONNECTOR_SUMMARY_XDR, "nonGetReads": ["a", "b", "c"]},
    ],
    connector_content.ConnectorLoad: [
        {**CONNECTOR_LOAD, "refusal": "hash_mismatch"},
        {**CONNECTOR_LOAD, "lastSeenAt": "2026-11-01T00:00:00Z"},
    ],
    connector_content.ConnectorStopState: [_without(CONNECTOR_STOP_STATE, "activationId")],
    connector_content.ConnectorDefinitionSummary: [
        {**CONNECTOR_DEFINITION, "loadedBy": 4},
        {**CONNECTOR_DEFINITION, "rollbackVersion": 1},
        {**CONNECTOR_DEFINITION, "instanceHost": "https://mock-world:8090/graph?token=x"},
        {**CONNECTOR_DEFINITION, "test": {**CONNECTOR_REF_V2, "connectorId": "tenable"}},
        {**CONNECTOR_DEFINITION, "capabilities": []},
    ],
    connector_content.ConnectorVersionQuery: [{"limit": 0}],
    connector_content.ConnectorSyncResult: [{"syncedAt": CN_T2}],
    connector_content.ConnectorFailure: [
        {"reason": "no_rule"},
        {**CONNECTOR_FAILURE_PATH, "guardrail": "CG21"},
        {**CONNECTOR_FAILURE_PATH, "guardrail": "G4"},
        {**CONNECTOR_FAILURE_PATH, "path": "requests.al\u0435rts.path"},
    ],
    connector_content.ConnectorCheck: [
        {**CONNECTOR_CHECK_PASSED, "failureCount": 1},
        {**CONNECTOR_CHECK_FAILED, "failures": []},
        _without(CONNECTOR_CHECK_PASSED, "compiledSha256"),
    ],
    connector_content.ConnectorTestRunCreate: [{}],
    connector_content.ConnectorTestRun: [
        {**CONNECTOR_TEST_RUN, "testsFailed": 1},
        {**CONNECTOR_TEST_RUN, "status": "running"},
        {**CONNECTOR_TEST_RUN, "environment": "PROD"},
        {**CONNECTOR_TEST_RUN, "scriptCoveragePercent": 98.5},
        {**CONNECTOR_TEST_RUN, "finishedAt": "2026-11-02T08:59:00Z"},
    ],
    connector_content.ConnectorScenarioFailure: [
        {**CONNECTOR_SCENARIO_FAILURE, "fields": ["J. Meier"]},
        {**CONNECTOR_SCENARIO_FAILURE, "reason": "wrong"},
    ],
    connector_content.ConnectorScenarioRunCreate: [{"commitSha": "HEAD"}],
    connector_content.ConnectorScenarioRun: [
        {**CONNECTOR_SCENARIO_RUN, "scenarioId": None},
        {**CONNECTOR_PURITY_RUN, "scenarioId": "alerts-since-cursor"},
        {**CONNECTOR_SCENARIO_RUN, "status": "failed"},
        {**CONNECTOR_SCENARIO_RUN, "failures": [CONNECTOR_SCENARIO_FAILURE]},
    ],
    connector_content.ReadShadowCounts: [
        {"missing": -1},
        {"changedFields": ["severity"]},
    ],
    connector_content.PlanDifference: [{"requestName": "action", "part": "url", "count": 1}],
    connector_content.PlanShadowCounts: [{"runs": 1, "same": 1, "renderErrors": 1}],
    connector_content.ConnectorShadowRun: [
        {**CONNECTOR_SHADOW_RUN, "prodVersion": 2},
        {**CONNECTOR_SHADOW_RUN, "endedAt": None},
        {**CONNECTOR_SHADOW_RUN, "kind": "plan"},
        {**CONNECTOR_PLAN_SHADOW_RUN, "read": READ_SHADOW},
    ],
    connector_content.ConnectorDiffLine: [
        {**CONNECTOR_DIFF_LINE, "after": "/@knots.event/occurredAt"},
        {**CONNECTOR_DIFF_ACTION_LINE, "ownerApproval": False},
        _without(CONNECTOR_DIFF_ACTION_LINE, "actionId"),
        {**CONNECTOR_DIFF_LINE, "after": "/alerts_v2?since=2026-11-02&token=x"},
    ],
    connector_content.ConnectorDiffQuery: [{"against": "0"}, {"against": "test"}],
    connector_content.ConnectorTextDiff: [
        {**CONNECTOR_TEXT_DIFF, "path": "connectors/defender-xdr/../../.env"},
        {**CONNECTOR_TEXT_DIFF, "path": "flows/defender-xdr/flow.yaml"},
    ],
    connector_content.ConnectorDiff: [
        {**CONNECTOR_DIFF, "againstVersion": 2},
        {**CONNECTOR_DIFF, "ownerApprovalRequired": True},
        {**CONNECTOR_DIFF, "actionsChanged": True},
    ],
    connector_content.ConnectorDependency: [
        {"kind": "action_in_use", "actionId": "endpoint.isolate"},
        {**CONNECTOR_DEPENDENCY, "automationRuleId": "purge-reported-phish"},
    ],
    connector_content.ConnectorGateCheck: [
        {"name": "schema", "passed": True, "refusal": "not_validated"},
        {"name": "four_eyes", "passed": True, "waived": True},
        {"name": "schema", "passed": True, "shadowPolls": 3},
        {"name": "dependencies", "passed": True, "dependencies": [CONNECTOR_DEPENDENCY]},
        {"name": "dependencies", "passed": False, "refusal": "action_in_use"},
        {"name": "four_eyes", "passed": True, "requestNames": ["query"]},
        {"name": "four_eyes", "passed": False, "refusal": "made_up"},
    ],
    connector_content.ConnectorPromotionGate: [
        {**CONNECTOR_GATE, "allowed": False},
        {**CONNECTOR_GATE, "checks": list(reversed(CN_GATE_CHECKS))},
        {**CONNECTOR_GATE, "ownerApprovalRequired": True},
    ],
    connector_content.ConnectorDeploy: [
        {**CONNECTOR_DEPLOY, "justification": "Two lines of reasons:\nthe second one hidden."},
        _without(CONNECTOR_DEPLOY, "justification"),
    ],
    connector_content.ConnectorOwnerApprove: [
        {**CONNECTOR_OWNER_APPROVE, "note": ""},
        _without(CONNECTOR_OWNER_APPROVE, "compiledSha256"),
    ],
    connector_content.ConnectorPromote: [
        {**CONNECTOR_PROMOTE, "reviewedShadowRunIds": [CN_UUID_SHADOW, CN_UUID_SHADOW]},
        _without(CONNECTOR_PROMOTE, "restorePrevious"),
        {**CONNECTOR_PROMOTE, "justification": "Too short."},
    ],
    connector_content.ConnectorMarkDegraded: [{"reason": ""}],
    connector_content.ConnectorRollback: [{**CONNECTOR_ROLLBACK, "toVersion": 2}],
    connector_content.ConnectorStop: [{"reason": ""}],
    connector_content.ConnectorResume: [_without(CONNECTOR_RESUME, "stopActivationId")],
    connector_content.ConnectorActivation: [
        {**CONNECTOR_ACTIVATION, "fromVersion": None},
        {**CONNECTOR_ACTIVATION, "kind": "rollback"},
        _without(CONNECTOR_STOP_ACTIVATION, "reason"),
        {**CONNECTOR_STOP_ACTIVATION, "fromVersion": 1},
    ],
    connector_content.ConnectorDocument: [
        {**CONNECTOR_DOCUMENT, "path": "connectors/defender-xdr/../../secrets/dev.json"},
        {**CONNECTOR_DOCUMENT, "path": "connectors/defender-xdr/README.md"},
    ],
    connector_content.ConnectorVersionDetail: [
        {"version": CONNECTOR_V2_TEST},
        {**CONNECTOR_VERSION_DETAIL, "summary": None},
        {
            **CONNECTOR_VERSION_DETAIL,
            "documents": [{**CONNECTOR_DOCUMENT, "path": "connectors/tenable/connector.yaml"}],
        },
    ],
    connector_content.ConnectorEvidence: [
        {**CONNECTOR_EVIDENCE, "testRuns": [{**CONNECTOR_TEST_RUN, "version": 3}]},
        {**CONNECTOR_EVIDENCE, "gate": CONNECTOR_GATE_REFUSED},
        {**CONNECTOR_EVIDENCE, "justification": "x" * 2001},
    ],
    connector_content.ConnectorAsOfQuery: [{"at": "2026-11-15T10:00:00"}],
    connector_content.ConnectorAsOf: [
        {**CONNECTOR_AS_OF, "activation": None},
        {**CONNECTOR_AS_OF, "at": "2026-11-01T00:00:00Z"},
        {**CONNECTOR_AS_OF, "activation": CONNECTOR_STOP_ACTIVATION},
        {"connectorId": "defender-xdr", "at": "2026-01-01T00:00:00Z", "stopped": True},
    ],
    connector_content.ActionKindContract: [
        {**ISOLATE_KIND, "dryRunModes": []},
        {**ISOLATE_KIND, "timeoutCeilingSeconds": 601},
        {**ISOLATE_KIND, "dryRunModes": ["native", "native"]},
    ],
    connector_content.ActionRunCount: [{"status": "succeeded", "count": -1}],
    connector_content.ConnectorActionDetail: [
        {**CONNECTOR_ACTION_DETAIL, "effectiveRiskClass": "medium"},
        {**CONNECTOR_ACTION_DETAIL, "effectiveBlastRadiusLimit": 6},
        {**CONNECTOR_ACTION_DETAIL, "scriptPath": None},
        {**CONNECTOR_ACTION_DETAIL, "kind": PAM_KIND, "effectiveRiskClass": "critical"},
        {**CONNECTOR_ACTION_DETAIL, "dryRunMode": None},
        {**CONNECTOR_ACTION_DETAIL, "version": None},
    ],
}


LY_T0 = "2026-11-02T08:00:00Z"
LY_T1 = "2026-11-02T09:00:00Z"
LY_T2 = "2026-11-02T10:15:00Z"
LY_T3 = "2026-11-02T11:00:00Z"
LY_DAY_FROM = "2026-10-27T00:00:00Z"
LY_UUID_ITEM = "3f8a1c5e-7b2d-5e4f-9a1c-3e5f7a9b1c2d"
LY_UUID_ITEM_2 = "6b2d4f8a-1c3e-5a7b-8d9f-2b4d6f8a0c1e"
LY_UUID_EVENT = "9d1f3b5a-7c2e-4f6a-8b0d-1e3f5a7c9b2d"
LY_UUID_REPORT = "1a3c5e7f-9b2d-4a6c-8e0f-3b5d7f9a1c4e"
LY_UUID_APPROVAL = "4c6e8a0b-2d4f-4b8d-9f1a-5c7e9b1d3f6a"
LY_UUID_ACTIVATION = "7e9a1b3d-5f7c-4e2a-8c4f-6a8c0e2b4d7f"
LY_UUID_DEACTIVATION = "2b4d6f8a-0c1e-4a3c-9e5f-7b9d1f3a5c8e"
LY_UUID_REPROCESS = "5d7f9b1c-3e5a-4c7e-8a9b-0d2f4b6d8f1a"
LY_UUID_RUN = "8f1b3d5e-7a9c-4b2d-9f4a-6c8e0a2c4e7b"
LY_CONFIG = "c" * 64

RECORDED_WINDOW: Json = {"from": LY_DAY_FROM, "to": LY_T0}
SHADOW_RUN_RECORDED: Json = {
    **SHADOW_RUN,
    "startedAt": LY_T1,
    "endedAt": LY_T2,
    "recorded": True,
    "windowFrom": "2026-10-27T09:00:00Z",
    "windowTo": LY_T0,
}
LAYER_RETENTION: Json = {
    "unlinkedDays": 14,
    "linked": "work_item",
    "testingDays": 2,
    "sealYears": 10,
    "maxBytesPerSourceDay": 2 * 1024**3,
}
LAYER_SOURCE_XDR: Json = {
    "sourceId": "defender-xdr",
    "classification": "confidential",
    "bronzeEnabled": True,
    "bronzeItems": 12400,
    "bronzeBytes": 12_697_600,
    "droppedBudget": 0,
    "silverSignals": 11950,
    "ignored": 430,
    "rejected": 20,
    "duplicates": 0,
    "goldOpened": 3,
    "goldJoined": 41,
}
LAYER_SOURCE_PORTAL: Json = {
    "sourceId": "portal",
    "classification": "cid",
    "bronzeEnabled": False,
    "silverSignals": 6,
}
SEAL_SUMMARY: Json = {
    "sealedHours": 24,
    "verifiedHours": 24,
    "failedHours": 0,
    "lastSealedAt": "2026-11-02T10:07:00Z",
}
BUILTIN_BACKEND: Json = {
    "id": "builtin",
    "active": True,
    "builtin": True,
    "capabilities": ["bronze_copy", "bronze_read"],
    "classificationCap": "cid",
}
DATABRICKS_BACKEND: Json = {
    "id": "databricks",
    "active": True,
    "builtin": False,
    "adapterVersion": "1.0.0",
    "capabilities": ["bronze_copy", "bronze_read", "silver_history"],
    "classificationCap": "confidential",
    "instanceId": "databricks-lakehouse",
    "configurationSha256": LY_CONFIG,
    "activatedAt": LY_T2,
    "shipLagSeconds": 40,
    "unshippedItems": 120,
}
LAYER_GAP: Json = {
    "backendId": "databricks",
    "sourceId": "sentinel",
    "day": "2026-10-20",
    "count": 3,
}
LAYER_STATUS: Json = {
    "bronzeEnabled": True,
    "windowFrom": "2026-11-01T11:00:00Z",
    "windowTo": LY_T3,
    "retention": LAYER_RETENTION,
    "backends": [BUILTIN_BACKEND],
    "sources": [LAYER_SOURCE_XDR, LAYER_SOURCE_PORTAL],
    "seals": SEAL_SUMMARY,
    "evidenceItems": 17,
}
BRONZE_SEAL: Json = {
    "sourceId": "defender-xdr",
    "hour": LY_T0,
    "rowCount": 516,
    "rootSha256": HASH_A,
    "sealedAt": "2026-11-02T10:07:00Z",
    "auditEventId": LY_UUID_EVENT,
}
BRONZE_STATS_DAY: Json = {
    "sourceId": "defender-xdr",
    "day": "2026-11-01",
    "items": 12400,
    "emitted": 11950,
    "ignored": 430,
    "rejected": 20,
    "duplicate": 0,
    "bytes": 12_697_600,
    "droppedBudget": 0,
}
BRONZE_ITEM_META: Json = {
    "id": LY_UUID_ITEM,
    "sourceId": "defender-xdr",
    "connectorVersion": 2,
    "requestName": "alerts",
    "eventKind": "alert",
    "receivedAt": "2026-10-27T07:41:30Z",
    "occurredAt": "2026-10-27T07:40:12Z",
    "outcome": "emitted",
    "step": "flow",
    "flowId": "defender-xdr-normalise",
    "flowVersion": 1,
    "payloadSha256": HASH_B,
    "payloadBytes": 2980,
    "classification": "confidential",
    "state": "sealed",
}
BRONZE_ITEM_REJECTED: Json = {
    **BRONZE_ITEM_META,
    "id": LY_UUID_ITEM_2,
    "connectorVersion": None,
    "requestName": None,
    "outcome": "rejected",
    "reason": "record_schema",
    "step": "builtin",
    "flowId": None,
    "flowVersion": None,
    "payloadBytes": 0,
    "payloadDropped": "budget",
    "state": "retained",
    "heldAt": LY_T1,
}
BRONZE_LINEAGE: Json = {
    "state": "sealed",
    "item": BRONZE_ITEM_META,
    "retainedUntil": "2026-11-10T07:41:30Z",
}
BRONZE_NOT_RECORDED: Json = {"state": "not_recorded"}
LINEAGE_SIGNAL: Json = {
    "signalId": LY_UUID_ITEM,
    "sourceId": "defender-xdr",
    "receivedAt": "2026-10-27T07:41:30Z",
    "observedAt": "2026-10-27T07:40:12Z",
    "flowId": "defender-xdr-normalise",
    "flowVersion": 1,
    "flowRunId": LY_UUID_RUN,
    "bronze": BRONZE_LINEAGE,
    "rawViewable": True,
}
LINEAGE_SIGNAL_HISTORY: Json = {
    "signalId": UUID_C,
    "sourceId": "sentinel",
    "receivedAt": "2026-10-20T10:00:00Z",
    "observedAt": "2026-10-20T09:59:00Z",
    "bronze": BRONZE_NOT_RECORDED,
}
LINEAGE_ALERT: Json = {
    "alertKey": "defender-endpoint:da637f0c1e2b",
    "eventId": LY_UUID_EVENT,
    "attachedAt": T0,
    "bronze": BRONZE_NOT_RECORDED,
}
LINEAGE_DECISION: Json = {
    "decisionId": UUID_D,
    "point": "ueba_user_risk",
    "status": "decided",
    "flowId": "simple-ueba",
    "flowVersion": 3,
    "decidedAt": T1,
    "inputRefs": ["user:jmeier", "device:LAPTOP-ZH-0412", "connector:entra-id@2"],
}
LINEAGE_CONTEXT: Json = {
    "kind": "endpoint",
    "status": "ok",
    "source": "defender-endpoint",
    "connectorVersion": 2,
    "fetchedAt": T0,
}
LINEAGE_BRONZE_REF: Json = {"id": LY_UUID_ITEM_2, "state": "sealed"}
LINEAGE: Json = {
    "ticketId": "SEC-INC-48213",
    "signals": [LINEAGE_SIGNAL, LINEAGE_SIGNAL_HISTORY],
    "alerts": [LINEAGE_ALERT],
    "decisions": [LINEAGE_DECISION],
    "context": [LINEAGE_CONTEXT],
    "generatedAt": LY_T3,
}
BRONZE_RAW_ITEM: Json = {
    "meta": BRONZE_ITEM_META,
    "transportId": "da637f0c1e2b",
    "entityIds": ["device:LAPTOP-ZH-0412", "ip:203.0.113.47"],
    "payload": {
        "alertId": "da637f0c1e2b",
        "deviceName": "LAPTOP-ZH-0412",
        "user": {"upn": MASKED_VALUE},
    },
    "maskedFields": ["user.upn"],
    "hashVerified": True,
    "viewedAt": LY_T3,
}
REPROCESS_REQUEST: Json = {
    "window": RECORDED_WINDOW,
    "reasonCode": "vendor_schema_change",
    "justification": "The vendor renamed the severity field; bank change CHG-48292.",
    "flowVersion": 4,
    "note": "The vendor renamed the severity field; v4 reads both names.",
}
REPROCESS_RUN: Json = {
    "id": LY_UUID_REPROCESS,
    "flowId": "defender-xdr-normalise",
    "flowVersion": 4,
    "windowFrom": LY_DAY_FROM,
    "windowTo": LY_T0,
    "reasonCode": "vendor_schema_change",
    "justification": "The vendor renamed the severity field; bank change CHG-48292.",
    "status": "finished",
    "requestedBy": "admin1",
    "requestedAt": LY_T0,
    "decidedBy": "sbrunner",
    "decidedAt": LY_T1,
    "startedAt": LY_T1,
    "endedAt": LY_T2,
    "itemsSelected": 2000,
    "signalsStored": 1990,
    "duplicates": 4,
    "rejectedAgain": 6,
    "batches": 1,
}
REPROCESS_REQUESTED: Json = {
    **_without(_without(REPROCESS_RUN, "decidedBy"), "decidedAt"),
    "status": "requested",
    "startedAt": None,
    "endedAt": None,
    "itemsSelected": 0,
    "signalsStored": 0,
    "duplicates": 0,
    "rejectedAgain": 0,
    "batches": 0,
}
CONFORMANCE_CASES: list[JsonValue] = [
    {"case": case, "passed": True, "durationMs": 120}
    for case in (
        "ship_idempotent",
        "read_back_hash",
        "classification_cap",
        "field_allowlist",
        "purge_effective",
        "linked_not_shipped_twice",
        "outage_bounded",
        "testing_marked",
        "no_values_in_logs",
        "egress_only_instance",
    )
]
CONFORMANCE_UPLOAD: Json = {
    "adapterVersion": "1.0.0",
    "configurationSha256": LY_CONFIG,
    "environment": "deployment",
    "cases": CONFORMANCE_CASES,
    "ranAt": LY_T0,
    "reportSha256": HASH_A,
    "signature": "MEUCIQDdemoSignatureOnlyForTheMockWorld0000000000AiB=",
    "keyId": "knots-checkpoint-2026",
}
CONFORMANCE_REPORT: Json = {
    "id": LY_UUID_REPORT,
    "backendId": "databricks",
    "adapterVersion": "1.0.0",
    "configurationSha256": LY_CONFIG,
    "environment": "deployment",
    "cases": CONFORMANCE_CASES,
    "passed": True,
    "ranAt": LY_T0,
    "reportSha256": HASH_A,
    "keyId": "knots-checkpoint-2026",
    "signatureVerified": True,
    "uploadedBy": "admin1",
    "uploadedAt": LY_T1,
}
LAYER_ACTIVATION: Json = {
    "id": LY_UUID_ACTIVATION,
    "backendId": "databricks",
    "kind": "activate",
    "adapterVersion": "1.0.0",
    "instanceId": "databricks-lakehouse",
    "configurationSha256": LY_CONFIG,
    "conformanceReportId": LY_UUID_REPORT,
    "actorId": "admin2",
    "requestedBy": "admin1",
    "ownerApprovedBy": "lmeier",
    "ownerApprovalId": LY_UUID_APPROVAL,
    "justification": "Lakehouse copy for the SOC; outsourcing assessment in bank change CHG-48293.",
    "reason": "Outsourcing assessment recorded in bank change CHG-48293.",
    "at": LY_T2,
}
LAYER_DEACTIVATION: Json = {
    "id": LY_UUID_DEACTIVATION,
    "backendId": "databricks",
    "kind": "deactivate",
    "actorId": "admin1",
    "reason": "Reconciliation mismatch on two hours; shipping stopped until clarified.",
    "at": LY_T3,
}
LAYER_SHIPPING: Json = {
    "sourceId": "defender-xdr",
    "lastShippedAt": LY_T2,
    "lastReconciledAt": "2026-11-02T10:10:00Z",
    "lagSeconds": 40,
    "unshippedItems": 120,
    "files": 31,
}
LAYER_BACKEND: Json = {
    "backend": DATABRICKS_BACKEND,
    "activations": [LAYER_ACTIVATION],
    "reports": [CONFORMANCE_REPORT],
    "shipping": [LAYER_SHIPPING],
}
BACKEND_OWNER_APPROVAL: Json = {
    "conformanceReportId": LY_UUID_REPORT,
    "configurationSha256": LY_CONFIG,
    "justification": "Lakehouse copy for the SOC; outsourcing assessment in bank change CHG-48293.",
    "note": "CISO office: Switzerland North, no CID, customer-managed keys.",
}
BACKEND_ACTIVATE: Json = {
    "conformanceReportId": LY_UUID_REPORT,
    "adapterVersion": "1.0.0",
    "configurationSha256": LY_CONFIG,
    "instanceId": "databricks-lakehouse",
    "ownerApprovalId": LY_UUID_APPROVAL,
    "justification": "Lakehouse copy for the SOC; outsourcing assessment in bank change CHG-48293.",
    "note": "Second admin: report, approval and assessment checked.",
}

VALID |= {
    content_tests.RecordedWindow: [RECORDED_WINDOW],
    layers.LayerRetention: [LAYER_RETENTION, {}],
    layers.LayerSourceCounts: [LAYER_SOURCE_XDR, LAYER_SOURCE_PORTAL],
    layers.SealSummary: [SEAL_SUMMARY, {}],
    layers.LayerGap: [LAYER_GAP],
    layers.BronzeSeal: [BRONZE_SEAL],
    layers.LayerBackendSummary: [BUILTIN_BACKEND, DATABRICKS_BACKEND],
    layers.LayerStatus: [
        LAYER_STATUS,
        {**LAYER_STATUS, "backends": [BUILTIN_BACKEND, DATABRICKS_BACKEND], "gaps": [LAYER_GAP]},
    ],
    layers.BronzeStatsQuery: [{"from": "2026-10-19T00:00:00Z", "to": LY_T0}],
    layers.BronzeStatsDay: [
        BRONZE_STATS_DAY,
        {**BRONZE_STATS_DAY, "items": 12403, "awaitingOutcome": 3},
    ],
    layers.BronzeStats: [{"from": LY_DAY_FROM, "to": LY_T0, "days": [BRONZE_STATS_DAY]}],
    layers.BronzeItemMeta: [BRONZE_ITEM_META, BRONZE_ITEM_REJECTED],
    layers.BronzeLineage: [BRONZE_LINEAGE, BRONZE_NOT_RECORDED, {"state": "expired_before_link"}],
    layers.LineageSignal: [LINEAGE_SIGNAL, LINEAGE_SIGNAL_HISTORY],
    layers.LineageAlert: [LINEAGE_ALERT],
    layers.LineageDecision: [
        LINEAGE_DECISION,
        {
            "decisionId": UUID_E,
            "point": "firewall_change_risk",
            "status": "fallback",
            "fallbackReason": "no_flow",
            "decidedAt": T1,
        },
    ],
    layers.LineageBronzeRef: [LINEAGE_BRONZE_REF, {"id": LY_UUID_ITEM, "state": "retained"}],
    layers.LineageContext: [
        LINEAGE_CONTEXT,
        {"kind": "identity_risk", "status": "degraded"},
        {**LINEAGE_CONTEXT, "bronzeRefs": [LINEAGE_BRONZE_REF]},
    ],
    layers.Lineage: [LINEAGE, {"ticketId": "SEC-INC-48180", "generatedAt": LY_T3}],
    layers.BronzeRawItem: [
        BRONZE_RAW_ITEM,
        {**BRONZE_RAW_ITEM, "meta": BRONZE_ITEM_REJECTED, "payload": None, "maskedFields": []},
    ],
    layers.ReprocessRequest: [REPROCESS_REQUEST],
    layers.ReprocessDecision: [{"flowVersion": 4, "note": "Fix confirmed in PROD."}],
    layers.ReprocessRunQuery: [{}, {"status": "requested"}],
    layers.ReprocessRun: [
        REPROCESS_RUN,
        REPROCESS_REQUESTED,
        {**REPROCESS_REQUESTED, "status": "rejected", "decidedBy": "sbrunner", "decidedAt": LY_T1},
    ],
    layers.ConformanceCaseResult: [
        {"case": "purge_effective", "passed": False, "durationMs": 900, "message": "rows: 2"}
    ],
    layers.ConformanceReportUpload: [CONFORMANCE_UPLOAD],
    layers.ConformanceReport: [CONFORMANCE_REPORT],
    layers.LayerBackendActivation: [LAYER_ACTIVATION, LAYER_DEACTIVATION],
    layers.LayerShipping: [LAYER_SHIPPING, {"sourceId": "sentinel"}],
    layers.LayerBackend: [
        LAYER_BACKEND,
        {"backend": BUILTIN_BACKEND},
    ],
    layers.BackendOwnerApproval: [BACKEND_OWNER_APPROVAL],
    layers.BackendActivate: [BACKEND_ACTIVATE],
    layers.BackendDeactivate: [{"reason": "Reconciliation mismatch."}],
}
VALID[content_tests.ShadowRun].append(SHADOW_RUN_RECORDED)
VALID[content_tests.ShadowRunCreate].append(
    {"commitSha": COMMIT_2, "batches": 50, "recorded": RECORDED_WINDOW}
)
VALID[content_tests.PromotionCheck].append(
    {
        "name": "shadow",
        "passed": True,
        "shadowBatches": 3,
        "shadowBatchesRequired": 3,
        "shadowRunIds": [UUID_H, LY_UUID_RUN],
        "recordedShadowRunIds": [LY_UUID_RUN],
    }
)
VALID[decisions.Decision].append(
    {**DECISION, "inputRefs": ["user:jmeier", "signal:" + LY_UUID_ITEM, "connector:entra-id@2"]}
)
VALID[context.ContextSection].append({**CONTEXT_SECTION, "connectorVersion": 2})
VALID[flows.Flow].append({**FLOW, "layer": "silver"})

INVALID |= {
    content_tests.RecordedWindow: [{"from": LY_T0, "to": LY_T0}, {"to": LY_T0}],
    layers.LayerRetention: [{"unlinkedDays": 0}, {"unlinkedDays": 91}, {"testingDays": 3}],
    layers.LayerSourceCounts: [
        {**LAYER_SOURCE_XDR, "silverSignals": 13000},
        {**LAYER_SOURCE_PORTAL, "bronzeItems": 1},
    ],
    layers.SealSummary: [{"sealedHours": 1}, {"verifiedHours": 1}],
    layers.LayerGap: [{**LAYER_GAP, "count": 0}],
    layers.BronzeSeal: [
        {**BRONZE_SEAL, "hour": "2026-11-02T08:30:00Z"},
        {**BRONZE_SEAL, "sealedAt": "2026-11-02T08:30:00Z"},
    ],
    layers.LayerBackendSummary: [
        {**BUILTIN_BACKEND, "active": False},
        {**DATABRICKS_BACKEND, "classificationCap": "cid"},
        {**DATABRICKS_BACKEND, "instanceId": None},
        {**BUILTIN_BACKEND, "builtin": False},
    ],
    layers.LayerStatus: [
        {**LAYER_STATUS, "backends": [DATABRICKS_BACKEND]},
        {**LAYER_STATUS, "windowTo": "2026-11-01T11:00:00Z"},
    ],
    layers.BronzeStatsQuery: [{"from": "2026-07-01T00:00:00Z", "to": LY_T0}, {"to": LY_T0}],
    layers.BronzeStatsDay: [
        {**BRONZE_STATS_DAY, "items": 1},
        {**BRONZE_STATS_DAY, "awaitingOutcome": 3},
        {**BRONZE_STATS_DAY, "items": 12403, "awaitingOutcome": -3},
    ],
    layers.BronzeStats: [{"from": LY_DAY_FROM}],
    layers.BronzeItemMeta: [
        {**BRONZE_ITEM_META, "reason": "schema"},
        {**BRONZE_ITEM_REJECTED, "reason": "oversize"},
        {**BRONZE_ITEM_META, "flowId": None},
        {**BRONZE_ITEM_META, "state": "not_recorded"},
        {**BRONZE_ITEM_META, "payloadBytes": 70000},
    ],
    layers.BronzeLineage: [{"state": "sealed"}, {**BRONZE_NOT_RECORDED, "item": BRONZE_ITEM_META}],
    layers.LineageSignal: [
        {**LINEAGE_SIGNAL, "flowVersion": None},
        {**LINEAGE_SIGNAL_HISTORY, "rawViewable": True},
    ],
    layers.LineageAlert: [{**LINEAGE_ALERT, "alertKey": "no key"}],
    layers.LineageDecision: [
        {**LINEAGE_DECISION, "inputRefs": ["user:jmeier", "user:jmeier"]},
        {**LINEAGE_DECISION, "inputRefs": ["a value with spaces"]},
    ],
    layers.LineageBronzeRef: [
        {**LINEAGE_BRONZE_REF, "state": "awaiting_outcome"},
        {**LINEAGE_BRONZE_REF, "id": "not-a-uuid"},
    ],
    layers.LineageContext: [
        {**LINEAGE_CONTEXT, "connectorVersion": 0},
        {**LINEAGE_CONTEXT, "bronzeRefs": [LINEAGE_BRONZE_REF, LINEAGE_BRONZE_REF]},
        {**LINEAGE_CONTEXT, "bronzeRefs": [LINEAGE_BRONZE_REF] * 65},
    ],
    layers.Lineage: [
        {**LINEAGE, "signals": [LINEAGE_SIGNAL, LINEAGE_SIGNAL]},
        {**LINEAGE, "ticketId": "INC-1"},
    ],
    layers.BronzeRawItem: [
        {**BRONZE_RAW_ITEM, "hashVerified": False},
        {**BRONZE_RAW_ITEM, "payload": None},
        {**BRONZE_RAW_ITEM, "maskedFields": ["user upn"]},
    ],
    layers.ReprocessRequest: [
        {**REPROCESS_REQUEST, "justification": "Too short."},
        {**REPROCESS_REQUEST, "reasonCode": "because"},
        {**REPROCESS_REQUEST, "window": {"from": "2026-07-01T00:00:00Z", "to": LY_T0}},
    ],
    layers.ReprocessDecision: [{"note": "missing version"}],
    layers.ReprocessRunQuery: [{"limit": 0}],
    layers.ReprocessRun: [
        {**REPROCESS_RUN, "decidedBy": "admin1"},
        {**REPROCESS_REQUESTED, "itemsSelected": 5},
        {**REPROCESS_RUN, "signalsStored": 5000},
        {**REPROCESS_RUN, "status": "failed"},
    ],
    layers.ConformanceCaseResult: [{"case": "flow_execute", "passed": True, "durationMs": 1}],
    layers.ConformanceReportUpload: [
        {**CONFORMANCE_UPLOAD, "cases": CONFORMANCE_CASES[:9]},
        {**CONFORMANCE_UPLOAD, "cases": [*CONFORMANCE_CASES[:9], CONFORMANCE_CASES[0]]},
    ],
    layers.ConformanceReport: [
        {**CONFORMANCE_REPORT, "passed": False},
        {**CONFORMANCE_REPORT, "uploadedAt": "2026-11-02T07:00:00Z"},
    ],
    layers.LayerBackendActivation: [
        {**LAYER_ACTIVATION, "actorId": "admin1"},
        {**LAYER_ACTIVATION, "ownerApprovedBy": "admin2"},
        {**LAYER_ACTIVATION, "conformanceReportId": None},
        {**LAYER_DEACTIVATION, "reason": ""},
        {**LAYER_ACTIVATION, "backendId": "builtin"},
    ],
    layers.LayerShipping: [{"sourceId": "sentinel", "lagSeconds": -1}],
    layers.LayerBackend: [
        {**LAYER_BACKEND, "activations": [{**LAYER_ACTIVATION, "backendId": "other"}]},
        {"backend": BUILTIN_BACKEND, "activations": [LAYER_ACTIVATION]},
    ],
    layers.BackendOwnerApproval: [{**BACKEND_OWNER_APPROVAL, "note": ""}],
    layers.BackendActivate: [
        {**BACKEND_ACTIVATE, "justification": "Line one\u0007 and a bell rings here."}
    ],
    layers.BackendDeactivate: [{"reason": ""}],
}
INVALID[content_tests.ShadowRun] += [
    {**SHADOW_RUN_RECORDED, "windowTo": None},
    {**SHADOW_RUN_RECORDED, "windowFrom": "2026-10-20T00:00:00Z"},
    {**SHADOW_RUN, "windowFrom": LY_DAY_FROM, "windowTo": LY_T0},
]
INVALID[content_tests.ShadowRunCreate] += [
    {"commitSha": COMMIT_2, "recorded": {"from": "2026-10-20T00:00:00Z", "to": LY_T0}},
    {"commitSha": COMMIT_2, "batches": 51, "recorded": RECORDED_WINDOW},
]
INVALID[content_tests.PromotionCheck].append(
    {"name": "shadow", "passed": True, "shadowRunIds": [UUID_H], "recordedShadowRunIds": [UUID_A]}
)
INVALID[decisions.Decision] += [
    {**DECISION, "inputRefs": ["user:jmeier", "user:jmeier"]},
    {**DECISION, "inputRefs": [f"signal:{i}" for i in range(65)]},
]
INVALID[context.ContextSection].append({**CONTEXT_SECTION, "connectorVersion": 0})
INVALID[flows.Flow] += [{**FLOW, "layer": "gold"}, {**FLOW, "layer": "bronze"}]


HUNT_ID = "3c9d2e71-8a4b-4f6c-9d10-2b7e5a6c8f41"
HUNT_PARAMS: Json = {
    "entityId": "user:jmeier",
    "since": "2026-05-10T00:00:00Z",
    "until": "2026-11-06T00:00:00Z",
}
HUNT_ROW: Json = {
    "entityIds": ["user:jmeier", "ip:198.51.100.10"],
    "at": "2026-05-11T07:12:00Z",
    "count": 212,
}
HUNT_RESULT: Json = {
    "id": HUNT_ID,
    "ticketId": "SEC-INC-48213",
    "connectorId": "databricks-lakehouse",
    "connectorVersion": 1,
    "templateId": "sign_ins_of_user",
    "params": HUNT_PARAMS,
    "rows": [HUNT_ROW, {**HUNT_ROW, "entityIds": ["user:jmeier", "ip:192.0.2.31"], "count": 3}],
    "truncated": False,
    "requestedBy": "rkeller",
    "ranAt": "2026-11-06T09:14:00Z",
}
HUNT_PROXY_RESULT: Json = {
    **HUNT_RESULT,
    "id": UUID_B,
    "ticketId": "SEC-HUN-48230",
    "templateId": "proxy_hits_to_ip",
    "params": {**HUNT_PARAMS, "entityId": "ip:203.0.113.47"},
    "rows": [
        {
            "entityIds": ["ip:203.0.113.47", "device:laptop-zh-0412", "user:jmeier"],
            "at": "2026-11-04T13:07:00Z",
            "count": 8,
        }
    ],
    "truncated": True,
    "connectorVersion": None,
}
HUNT_TEMPLATE: Json = {
    "templateId": "sign_ins_of_user",
    "connectorId": "databricks-lakehouse",
    "connectorVersion": 1,
    "entityKind": "user",
}
VALID |= {
    lakehouse_hunts.LakehouseHuntParams: [
        HUNT_PARAMS,
        {"entityId": "ip:203.0.113.47", "since": "2025-11-06T00:00:00Z", "until": T0},
    ],
    lakehouse_hunts.LakehouseHuntRequest: [
        {"templateId": "sign_ins_of_user", "params": HUNT_PARAMS},
        {
            "templateId": "proxy_hits_to_ip",
            "connectorId": "databricks-lakehouse",
            "params": {**HUNT_PARAMS, "entityId": "ip:203.0.113.47"},
        },
    ],
    lakehouse_hunts.LakehouseHuntRow: [HUNT_ROW, {**HUNT_ROW, "count": 0}],
    lakehouse_hunts.LakehouseHuntResult: [HUNT_RESULT, HUNT_PROXY_RESULT],
    lakehouse_hunts.LakehouseHuntTemplate: [
        HUNT_TEMPLATE,
        {**HUNT_TEMPLATE, "templateId": "proxy_hits_to_ip", "entityKind": "ip"},
    ],
}
INVALID |= {
    lakehouse_hunts.LakehouseHuntParams: [
        {**HUNT_PARAMS, "until": HUNT_PARAMS["since"]},
        {**HUNT_PARAMS, "since": "2025-11-01T00:00:00Z"},
        {**HUNT_PARAMS, "since": "2026-05-10T00:00:00"},
        {**HUNT_PARAMS, "entityId": "jmeier"},
    ],
    lakehouse_hunts.LakehouseHuntRequest: [
        {"templateId": "sign_ins_of_user", "params": HUNT_PARAMS, "statement": "SELECT 1"},
        {"templateId": "SELECT * FROM x", "params": HUNT_PARAMS},
        {"templateId": "sign_ins_of_user"},
        {"templateId": "sign_ins_of_user", "connectorId": "Databricks", "params": HUNT_PARAMS},
    ],
    lakehouse_hunts.LakehouseHuntRow: [
        {**HUNT_ROW, "entityIds": []},
        {**HUNT_ROW, "entityIds": ["user:jmeier", "user:jmeier"]},
        {**HUNT_ROW, "count": -1},
        {**HUNT_ROW, "note": "a value"},
        {**HUNT_ROW, "entityIds": [f"ip:198.51.100.{i}" for i in range(9)]},
    ],
    lakehouse_hunts.LakehouseHuntResult: [
        {**HUNT_RESULT, "ticketId": "FW-REQ-31402"},
        {**HUNT_RESULT, "rows": [HUNT_ROW] * 201},
        {**HUNT_RESULT, "connectorVersion": 0},
        {**HUNT_RESULT, "requestedBy": None},
    ],
    lakehouse_hunts.LakehouseHuntTemplate: [
        {**HUNT_TEMPLATE, "entityKind": "table"},
        {**HUNT_TEMPLATE, "statement": "SELECT 1"},
    ],
}


NB_T0 = "2026-11-05T02:00:00Z"
NB_T1 = "2026-11-06T14:32:00Z"
NB_T2 = "2026-10-29T10:00:00Z"
NB_T3 = "2026-11-04T09:00:00Z"
NB_COMMIT_V3 = "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39"
NB_COMMIT_V4 = "9e1d7b0c2a4f6e8d0c2b4a6f8e0d2c4b6a8f0e2d"
NB_COMMIT_V5 = "c03a5f2e4d6c8b0a2f4e6d8c0b2a4f6e8d0c2b4a"
NB_UUID_RUN = "4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d01"
NB_UUID_SHADOW = "4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d02"
NB_UUID_SCENARIO = "4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d03"
NB_UUID_EQUIVALENCE = "4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d04"
NB_UUID_APPROVAL = "4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d05"
NB_UUID_STOP = "4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d06"
NB_UUID_ITEM = "4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d07"
NB_UUID_CANARY = "4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d08"
NB_JUSTIFICATION = "Defender for Endpoint intake as a notebook (ADR 0021), bank change CHG-48410."
NB_FILE = "file:" + "3f" * 32

FIELD_INTERNAL: Json = {"classification": "internal"}
FIELD_HR: Json = {"classification": "confidential", "needToKnow": "hr"}
DATASET_FIELD: Json = {
    "name": "title",
    "type": "str <= 300",
    "required": True,
    "classification": {"classification": "confidential"},
}
DATASET_ALERTS: Json = (
    capability_data.gold_dataset(Capability.DETECTION, "alerts").schema().model_dump(mode="json")
)
DATASET_EVENTS: Json = (
    capability_data.gold_dataset(Capability.DETECTION, "detection_events")
    .schema()
    .model_dump(mode="json")
)
DATASET_INDICATORS: Json = (
    capability_data.gold_dataset(Capability.DETECTION, "indicators")
    .schema()
    .model_dump(mode="json")
)
DATASET_SILVER_SIGN_INS: Json = silver.CLOUD_SIGN_INS.schema().model_dump(mode="json")

SILVER_SIGNAL: Json = {
    "externalId": "da638612345678901234_1",
    "kind": "alert",
    "severity": "high",
    "title": "Credential stealer on LAPTOP-ZH-0412",
    "observedAt": T0,
    "entityRefs": ["device:laptop-zh-0412", "user:jmeier", "ip:203.0.113.47"],
    "classification": "confidential",
    "category": "credentialaccess",
    "techniques": ["T1555.003"],
}
ENTITY_OBSERVATION: Json = {
    "id": "device:laptop-zh-0412",
    "kind": "device",
    "displayName": "LAPTOP-ZH-0412",
    "attributes": {"osPlatform": "Windows11"},
    "sources": ["defender-endpoint"],
}
INVENTORY_OBSERVATION: Json = {
    "sourceId": "defender-endpoint",
    "entityId": "device:laptop-zh-0412",
    "kind": "device",
    "displayName": "LAPTOP-ZH-0412",
    "attributes": {"isolationState": "Isolated"},
    "observedAt": T0,
}
SILVER_EVENT: Json = {
    "sourceId": "defender-endpoint",
    "kind": "process",
    "eventId": "evt-48213-0007",
    "occurredAt": T0,
    "entityRefs": ["device:laptop-zh-0412", "user:jmeier"],
    "payload": {"FileName": "7zFM.exe", "ActionType": "ProcessCreated"},
}
DEVICE_RECORD: Json = {
    "sourceId": "defender-endpoint",
    "deviceId": "device:laptop-zh-0412",
    "machineId": "b2c4e6a8f0d1",
    "displayName": "LAPTOP-ZH-0412",
    "osPlatform": "Windows11",
    "healthStatus": "Active",
    "riskScore": "High",
    "isolated": True,
    "lastIpId": "ip:198.51.100.23",
    "loggedOnUserIds": ["user:jmeier"],
    "lastSeenAt": T0,
}
INDICATOR_RECORD: Json = {
    "sourceId": "threat-intel",
    "entityId": "ip:203.0.113.47",
    "indicatorType": "ip",
    "value": "203.0.113.47",
    "labels": ["c2", "stealer"],
    "malwareFamily": "VaultLeech",
    "confidence": 90,
    "tlp": "amber",
    "firstSeen": "2026-09-18T00:00:00Z",
    "lastSeen": "2026-10-26T18:00:00Z",
}
ACCOUNT_RECORD: Json = {
    "sourceId": "active-directory",
    "userId": "user:jmeier",
    "login": "jmeier",
    "accountKind": "directory",
    "displayName": "Jana Meier",
    "userPrincipalName": "jana.meier@privatbank.example",
    "department": "Finance",
    "office": "Zurich",
    "title": "Accountant",
    "enabled": True,
    "passwordLastSetAt": "2026-08-01T07:00:00Z",
    "mustChangePassword": False,
}
CLOUD_ACCOUNT_RECORD: Json = {
    **ACCOUNT_RECORD,
    "sourceId": "entra-id",
    "accountKind": "cloud",
    "passwordLastSetAt": None,
    "mustChangePassword": None,
    "riskLevel": "high",
    "riskState": "atRisk",
}
SIGN_IN_RECORD: Json = {
    "sourceId": "entra-id",
    "signInId": "a1b2c3d4-sign-in-0001",
    "userId": "user:jmeier",
    "at": T0,
    "success": True,
    "city": "Zurich",
    "ipId": "ip:198.51.100.23",
    "riskLevel": "none",
}
SESSION_RECORD: Json = {
    "sourceId": "citrix",
    "sessionId": "e1c4a7f2-5b8d-4e3a-9f60-2d7c1b4e8a95",
    "userId": "user:jmeier",
    "hostId": "device:ctx-zh-vda-07",
    "clientDeviceId": "device:laptop-zh-0412",
    "clientIpId": "ip:198.51.100.23",
    "applications": ["Core Banking Workspace", "Microsoft Outlook"],
    "state": "active",
    "protocol": "HDX",
    "startedAt": "2026-10-27T07:02:11Z",
}
FIREWALL_RULE_RECORD: Json = {
    "sourceId": "fortigate",
    "ruleId": "firewall_rule:fw-zh-01-88",
    "policyId": 88,
    "name": "Office-Clients to Srv-Finance SMB",
    "firewallId": "device:fw-zh-01",
    "sourceZoneIds": ["zone:office-clients"],
    "destinationZoneIds": ["zone:srv-finance"],
    "sourceAddresses": ["all"],
    "destinationAddresses": ["srv-fin-01"],
    "services": ["SMB"],
    "action": "accept",
    "enabled": True,
    "comments": "Open to all clients until FSSO is live",
    "hitCount": 1840,
    "lastHitAt": T0,
    "requestTicketId": "FW-REQ-31402",
    "businessOwnerId": "rhuber",
    "technicalOwnerGroupId": "network-security",
    "reason": "Finance clients need the finance share",
}
NAC_HOST_RECORD: Json = {
    "sourceId": "fortinac",
    "deviceId": "device:laptop-zh-0412",
    "ipId": "ip:198.51.100.23",
    "zoneId": "zone:office-clients",
    "vlan": 120,
    "quarantined": False,
    "switch": "sw-zh-3f-01",
    "port": "Gi1/0/14",
    "posture": "compliant",
}
RISK_RULE: Json = {
    "ruleId": "FL-UA-F-ext",
    "name": "Failed sign-in from an address never seen for this user",
    "reason": "Failed sign-in from 203.0.113.88, an address never seen for the user",
    "riskScore": 20,
    "observedAt": "2026-10-28T08:05:00Z",
}
RISK_ALERT_RECORD: Json = {
    "sourceId": "exabeam",
    "alertId": "5119d712-1d4c-4da4-9ae5-fd8ea7d88c20",
    "userId": "user:jmeier",
    "riskScore": 61,
    "priority": "HIGH",
    "alertName": "Multiple Anomalies",
    "createdAt": "2026-10-28T08:12:00Z",
    "useCases": ["Compromised Credentials"],
    "techniques": ["T1078", "T1555"],
    "rules": [RISK_RULE],
}
SAMPLE_VERDICT_RECORD: Json = {
    "sourceId": "anyrun",
    "fileId": NB_FILE,
    "taskId": "6a1f3c9e-2b7d-4e8a-9c41-5d0e7f2b8a63",
    "verdict": "malicious",
    "score": 100,
    "threatName": "VaultLeech Stealer",
    "techniques": ["T1566.001", "T1555.003"],
    "contactedIds": ["ip:203.0.113.47", "domain:cdn-update.example"],
    "completedAt": T0,
}
SANDBOX_REPORT: Json = {
    "status": "done",
    "environment": "win11-x64",
    "mainObject": {"filename": "Rechnung_2026-10.zip", "sha256": "a" * 64, "type": "zip"},
    "tags": ["stealer", "motw-bypass"],
    "mitre": [{"id": "T1566.001", "name": "Spearphishing Attachment"}],
    "droppedFiles": [{"filename": "update.exe", "sha256": "b" * 64}],
    "network": {
        "dns": [{"domain": "cdn-update.example", "ip": "203.0.113.47"}],
        "connections": [{"ip": "203.0.113.47", "port": 443, "protocol": "https"}],
    },
    "iocs": [{"type": "ip", "value": "203.0.113.47"}],
}
"""The report parts of a verdict as the sandbox lists them (NB-092)."""
SERVICE_RECORD: Json = {
    "sourceId": "servicenow-cmdb",
    "serviceId": "AA-1042",
    "entityId": "service:aa-1042",
    "name": "Finance File Services",
    "criticality": "tier1",
    "dataClassification": "confidential",
    "ownerId": "mfischer",
    "ownerName": "M. Fischer",
    "businessUnit": "Finance",
}
VULNERABILITY_RECORD: Json = {
    "sourceId": "tenable",
    "deviceId": "device:laptop-zh-0412",
    "vulnerabilityId": "vulnerability:cve-2025-0411",
    "applicationId": "application:7-zip",
    "pluginId": 214185,
    "name": "7-Zip < 24.09 Mark-of-the-Web Bypass (CVE-2025-0411)",
    "cves": ["CVE-2025-0411"],
    "severity": "high",
    "cvssV3": 7.0,
    "vpr": 8.4,
    "exploitAvailable": True,
    "installedVersion": "24.07",
    "fixedVersion": "24.09",
    "state": "ACTIVE",
    "firstFound": "2026-02-11T03:20:00Z",
    "lastFound": "2026-10-20T02:14:00Z",
}
ALERT_RECORD: Json = {
    "provider": "defender-endpoint",
    "externalId": "da638612345678901234_1",
    "via": "defender-endpoint",
    "title": "Credential stealer on LAPTOP-ZH-0412",
    "severity": "high",
    "occurredAt": T0,
    "entityIds": ["device:laptop-zh-0412", "user:jmeier"],
    "primaryEntityId": "device:laptop-zh-0412",
    "category": "credentialaccess",
    "techniques": ["T1555.003"],
    "signalId": UUID_A,
    "classification": "confidential",
}
ALERT_RECORD_BUILTIN: Json = {
    "provider": "builtin",
    "externalId": "vs-builtin-0001:defender-endpoint:evt-48213-0007",
    "via": "defender-endpoint",
    "title": "Archive tool spawned a credential reader",
    "severity": "medium",
    "occurredAt": T0,
    "entityIds": ["device:laptop-zh-0412"],
    "category": "detection",
    "ruleId": "vs-builtin-0001",
    "decisionId": UUID_B,
    "decidedBy": {"flowId": "simple-detection", "version": 7, "commitSha": COMMIT_2},
}
MEMBERSHIP_RECORD: Json = {
    "sourceId": "active-directory",
    "kind": "group",
    "memberId": "user:jmeier",
    "targetId": "group:finance-staff",
    "targetName": "GG-FS-ZH01-Finance-RW",
    "grantedByRequestId": "ACC-REQ-27760",
}
SHARE_ACCESS_RECORD: Json = {
    "sourceId": "active-directory",
    "kind": "share_access",
    "memberId": "group:finance-staff",
    "targetId": "share:srv-fin-01-finance",
    "targetName": "\\\\SRV-FIN-01\\Finance",
    "rights": ["read", "write"],
    "grantedByRequestId": "ACC-REQ-29815",
    "dataOwnerId": "user:mfischer",
}
ZONE_RECORD: Json = {
    "sourceId": "fortigate",
    "zoneId": "zone:office-clients",
    "displayName": "Office-Clients",
    "network": "198.51.100.0/24",
    "position": 4,
    "seenAt": T0,
}
GOLD_FIREWALL_RULE_RECORD: Json = {
    **FIREWALL_RULE_RECORD,
    "displayName": "fw-zh-01 #88",
    "sourceInterfaces": ["Office-Clients"],
    "destinationInterfaces": ["Srv-Finance"],
    "firewall": "fw-zh-01",
    "provenanceReported": True,
    "createdAt": "2022-03-14T09:12:00Z",
    "position": 3,
    "seenAt": T0,
}
RULEBASE_READ_RECORD: Json = {"sourceId": "fortigate", "observedAt": T0, "rejected": 0}
INVENTORY_READ_RECORD: Json = {"sourceId": "fortigate", "observedAt": T0, "items": 19}
USER_ACTIVITY_SIGN_IN: Json = {
    "sourceId": "entra-id",
    "activityId": "sign-in-0001",
    "userId": "user:jmeier",
    "kind": "sign_in",
    "at": T0,
    "city": "Zurich",
    "success": True,
}
USER_ACTIVITY_HR: Json = {
    "sourceId": "hr-feed",
    "activityId": "hr-jmeier-2026-10",
    "userId": "user:jmeier",
    "kind": "hr_signal",
    "hrSignal": "notice_period",
    "effectiveFrom": "2026-10-01",
}
PEER_BASELINE_RECORD: Json = {
    "sourceId": "databricks-lakehouse",
    "peerGroupId": "group:finance-staff",
    "metric": "files_read",
    "since": "2026-05-10",
    "until": "2026-11-06",
    "members": 14,
    "samples": 2380,
    "p50": 12,
    "p90": 40,
    "p99": 95,
}
FRESH_ALERTS_LATE: Json = {
    "dataset": "alerts",
    "targetSeconds": 300,
    "ageSeconds": 400,
    "newestAt": "2026-11-06T14:25:20Z",
    "status": "late",
    "lateSourceIds": ["fortianalyzer"],
}
FRESH_EVENTS: Json = {
    "dataset": "detection_events",
    "targetSeconds": 300,
    "ageSeconds": 18,
    "newestAt": "2026-11-06T14:31:42Z",
    "status": "within",
}

NB_REQUEST_HEALTH: Json = {"effect": "read", "method": "GET", "path": "/health"}
NB_REQUEST_ALERTS: Json = {
    "effect": "read",
    "method": "GET",
    "path": "/alerts",
    "query": {"since": "{{ cursor.since | iso8601 }}", "$top": "{{ page.size }}"},
    "response": {"envelope": {"list": "value", "next": "@odata.nextLink"}},
    "paging": {"strategy": "next_link", "keep": ["since", "top"]},
    "record": {"id": "/id", "kind": "alert", "time": "/alertCreationTime"},
}
NB_REQUEST_ISOLATE: Json = {
    "effect": "write",
    "method": "POST",
    "path": "/machines/{{ params.machine_id }}/isolate",
    "body": {"Comment": "{{ params.reason }}", "IsolationType": "Full"},
    "idempotency": {"header": "Idempotency-Key"},
}
NB_META_INTAKE: Json = {
    "kind": "bronze_intake",
    "capability": "detection",
    "source": "defender-endpoint",
    "outputs": ["bronze.defender-endpoint"],
    "requests": {"health": NB_REQUEST_HEALTH, "alerts": NB_REQUEST_ALERTS},
}
NB_META_REQUESTS: Json = {
    "kind": "bronze_requests",
    "capability": "detection",
    "source": "defender-endpoint",
    "outputs": ["bronze.defender-endpoint"],
    "requests": {
        "device": {"effect": "read", "method": "GET", "path": "/machines/{{ params.id }}"}
    },
    "queryKinds": ["device", "alerts", "device_timeline", "machine_actions", "indicators"],
}
NB_META_GOLD: Json = {
    "kind": "gold",
    "capability": "detection",
    "inputs": [{"dataset": "silver.signals"}, {"dataset": "silver.events"}],
    "outputs": ["gold.detection.alerts", "gold.detection.detection_events"],
    "schedule": {"everySeconds": 5},
}
NB_META_GOLD_CHANGES: Json = {
    **NB_META_GOLD,
    "inputs": [{"dataset": "silver.signals", "read": "changes"}, {"dataset": "silver.events"}],
}
NB_META_UEBA_GOLD: Json = {
    "kind": "gold",
    "capability": "ueba",
    "inputs": [
        {"dataset": "silver.cloud_sign_ins", "source": "entra-id"},
        {"dataset": "gold.identity.identities"},
    ],
    "outputs": ["gold.ueba.user_activity"],
}
NB_META_DECIDE: Json = {
    "kind": "decide",
    "capability": "detection",
    "inputs": [{"dataset": "gold.detection.detection_events"}],
    "decisionPoint": "detection_rules",
}
NB_META_ACT: Json = {
    "kind": "act",
    "capability": "detection",
    "source": "defender-endpoint",
    "requests": {"isolate": NB_REQUEST_ISOLATE},
    "action": "endpoint.isolate",
}
NB_META_SILVER: Json = {
    "kind": "silver",
    "capability": "identity",
    "source": "entra-id",
    "inputs": [{"dataset": "bronze.entra-id"}],
    "outputs": ["silver.cloud_accounts", "silver.cloud_sign_ins"],
}
SOURCE_RATE_LIMIT: Json = {
    "windows": [{"calls": 100, "seconds": 60}, {"calls": 1500, "seconds": 3600}],
    "requests": ["alerts"],
    "queryKinds": ["alerts"],
    "reference": "https://learn.microsoft.com/en-us/defender-endpoint/api/get-alerts",
}
SOURCE_MANIFEST: Json = {
    "product": "Microsoft Defender for Endpoint",
    "capabilities": ["detection"],
    "auth": {"scheme": "bearer", "slot": "api-token"},
    "headers": {"Accept": "application/json"},
    "basePaths": {"source": "/mde/api", "connector": "/mde/api"},
    "health": "health",
    "limits": {"pageSize": 500, "maxPages": 200},
    "rateLimits": {"list-alerts": SOURCE_RATE_LIMIT},
}
TWO_BUDGETS_ONE_REQUEST: Json = {
    "list-alerts": {"windows": [{"calls": 100, "seconds": 60}], "requests": ["alerts"]},
    "alerts-again": {"windows": [{"calls": 50, "seconds": 60}], "requests": ["alerts"]},
}
"""Invalid: one request draws from one budget only (NB-094)."""
CAPABILITY_MANIFEST: Json = {
    "schemaVersion": 1,
    "capability": "detection",
    "ownerGroupId": "soc-l2",
    "stepProviders": {"detect": "builtin", "investigate": "builtin", "act": "defender-endpoint"},
    "datasets": ["alerts", "detection_events", "indicators"],
    "sources": {"defender-endpoint": SOURCE_MANIFEST},
}

NB_FLAT_PATH = "capabilities/detection/bronze-defender-endpoint.ipynb"
"""The path of a version committed before the kind folders (FT-012): a version keeps it, a
notebook's current path never has it."""
NB_V3: Json = {
    "notebookId": "detection/bronze-defender-endpoint",
    "version": 3,
    "commitSha": NB_COMMIT_V3,
    "path": "capabilities/detection/bronze/bronze-defender-endpoint.ipynb",
    "notebookSha256": SHA_V1,
    "testSha256": SHA_T1,
    "requestsSha256": HASH_A,
    "manifestSha256": HASH_B,
    "testReport": REPORT_OK,
    "author": "admin1",
    "committedAt": NB_T2,
    "status": "in_prod",
    "environment": "PROD",
    "justification": NB_JUSTIFICATION,
    "deployedBy": "admin1",
    "deployedAt": NB_T2,
    "promotedBy": "admin2",
    "promotedAt": "2026-10-29T15:00:00Z",
    "legacyConnectorId": "defender-endpoint",
}
NB_V4: Json = {
    "notebookId": "detection/bronze-defender-endpoint",
    "version": 4,
    "commitSha": NB_COMMIT_V4,
    "path": "capabilities/detection/bronze/bronze-defender-endpoint.ipynb",
    "notebookSha256": SHA_V2,
    "testSha256": SHA_T1,
    "requestsSha256": HASH_A,
    "testReport": REPORT_OK,
    "author": "admin1",
    "committedAt": NB_T3,
    "status": "in_test",
    "environment": "TEST",
    "justification": NB_JUSTIFICATION,
    "deployedBy": "admin1",
    "deployedAt": NB_T3,
}
NB_V5: Json = {
    "notebookId": "detection/bronze-defender-endpoint",
    "version": 5,
    "commitSha": NB_COMMIT_V5,
    "path": "capabilities/detection/bronze/bronze-defender-endpoint.ipynb",
    "notebookSha256": HASH_B,
    "author": "admin1",
    "committedAt": NB_T1,
    "status": "draft",
}
NB_PROMOTION_KEYS = ("deployedBy", "deployedAt", "promotedBy", "promotedAt", "justification")
NOTEBOOK: Json = {
    "id": "detection/bronze-defender-endpoint",
    "capability": "detection",
    "stem": "bronze-defender-endpoint",
    "kind": "bronze_intake",
    "path": "capabilities/detection/bronze/bronze-defender-endpoint.ipynb",
    "sourceId": "defender-endpoint",
    "description": "Scheduled intake of Defender for Endpoint: alerts and machines.",
    "enabled": True,
    "testVersion": 4,
    "prodVersion": 3,
    "versions": [NB_V3, NB_V4, NB_V5],
    "legacyConnectorId": "defender-endpoint",
}
NOTEBOOK_GOLD: Json = {
    "id": "detection/gold",
    "capability": "detection",
    "stem": "gold",
    "kind": "gold",
    "path": "capabilities/detection/gold/gold.ipynb",
    "enabled": False,
}
NOTEBOOK_DECIDE: Json = {
    "id": "detection/decide-detection-rules",
    "capability": "detection",
    "stem": "decide-detection-rules",
    "kind": "decide",
    "path": "capabilities/detection/decide/decide-detection-rules.ipynb",
    "decisionPoint": "detection_rules",
    "enabled": False,
    "legacyFlowId": "simple-detection",
}


def _nb_check(name: str, **extra: JsonValue) -> Json:
    return {"name": name, "passed": True, **extra}


NB_GATE_INTAKE: Json = {
    "notebookId": "detection/bronze-defender-endpoint",
    "kind": "bronze_intake",
    "version": 4,
    "commitSha": NB_COMMIT_V4,
    "notebookSha256": SHA_V2,
    "requestsSha256": HASH_A,
    "allowed": True,
    "checks": [
        _nb_check("unit_test"),
        _nb_check("schema"),
        _nb_check("kinds"),
        _nb_check("guardrails", testRunIds=[NB_UUID_RUN]),
        _nb_check("replay", testRunIds=[NB_UUID_RUN]),
        _nb_check("read_purity", scenarioRunIds=[NB_UUID_SCENARIO]),
        _nb_check("test_run"),
        _nb_check("scenarios", scenarioRunIds=[NB_UUID_SCENARIO]),
        _nb_check("shadow", shadowRunIds=[NB_UUID_SHADOW], shadowReviewed=3, shadowRequired=3),
        _nb_check("owner_approval", waived=True),
        _nb_check("lint", lint=LINT_CLEAN),
        _nb_check("four_eyes"),
        _nb_check("justification", justification=NB_JUSTIFICATION),
    ],
    "ownerApprovalRequired": False,
    "shadowKind": "read",
    "evaluatedAt": NB_T1,
}
NB_GATE_V3: Json = {
    **NB_GATE_INTAKE,
    "version": 3,
    "commitSha": NB_COMMIT_V3,
    "notebookSha256": SHA_V1,
    "evaluatedAt": "2026-10-29T14:55:00Z",
}
NB_GATE_GOLD: Json = {
    "notebookId": "detection/gold",
    "kind": "gold",
    "version": 5,
    "commitSha": NB_COMMIT_V5,
    "notebookSha256": HASH_B,
    "allowed": False,
    "checks": [
        _nb_check("unit_test"),
        _nb_check("test_run"),
        _nb_check("scenarios", scenarioRunIds=[NB_UUID_SCENARIO]),
        _nb_check("shadow", shadowRunIds=[NB_UUID_SHADOW], shadowReviewed=3, shadowRequired=3),
        {"name": "equivalence", "passed": False, "refusal": "equivalence_missing"},
        _nb_check("lint", lint=LINT_CLEAN),
        _nb_check("four_eyes"),
        _nb_check("justification", justification=NB_JUSTIFICATION),
    ],
    "ownerApprovalRequired": False,
    "shadowKind": "record",
    "evaluatedAt": NB_T1,
}
NB_GATE_ACT: Json = {
    "notebookId": "detection/act-defender-endpoint-endpoint-isolate",
    "kind": "act",
    "version": 2,
    "commitSha": NB_COMMIT_V4,
    "notebookSha256": SHA_V2,
    "requestsSha256": HASH_A,
    "allowed": False,
    "checks": [
        _nb_check("unit_test"),
        _nb_check("schema"),
        _nb_check("kinds"),
        _nb_check("guardrails"),
        _nb_check("replay"),
        _nb_check("read_purity"),
        _nb_check("test_run"),
        _nb_check("scenarios"),
        _nb_check("shadow", shadowRunIds=[NB_UUID_SHADOW], shadowReviewed=3, shadowRequired=3),
        _nb_check("dependencies"),
        {"name": "owner_approval", "passed": False, "refusal": "owner_approval_missing"},
        _nb_check("lint", lint=LINT_CLEAN),
        _nb_check("four_eyes"),
        _nb_check("justification", justification=NB_JUSTIFICATION),
    ],
    "ownerApprovalRequired": True,
    "shadowKind": "plan",
    "evaluatedAt": NB_T1,
}

NB_REF_INTAKE: Json = {
    "id": "detection/bronze-defender-endpoint",
    "kind": "bronze_intake",
    "prodVersion": 3,
    "testVersion": 4,
    "everySeconds": 5,
    "canary": "passing",
}
NB_REF_REQUESTS: Json = {
    "id": "detection/bronze-defender-endpoint-requests",
    "kind": "bronze_requests",
    "prodVersion": 1,
    "queryKinds": 5,
}
NB_REF_SILVER: Json = {
    "id": "detection/silver-defender-endpoint",
    "kind": "silver",
    "prodVersion": 2,
}
NB_REF_GOLD: Json = {"id": "detection/gold", "kind": "gold", "prodVersion": 5, "everySeconds": 5}
NB_REF_DECIDE: Json = {
    "id": "detection/decide-detection-rules",
    "kind": "decide",
    "prodVersion": 7,
    "testVersion": 8,
    "canary": "passing",
}
NB_REF_ACT: Json = {
    "id": "detection/act-defender-endpoint-endpoint-isolate",
    "kind": "act",
    "prodVersion": 2,
}
DAY_VOLUME: Json = {"day": "2026-11-05", "items": 3200}
BRONZE_CARD: Json = {
    "sourceId": "defender-endpoint",
    "product": "Microsoft Defender for Endpoint",
    "homeCapability": "detection",
    "health": "ok",
    "lastItemAt": "2026-11-06T14:32:01Z",
    "lagSeconds": 9,
    "lagTargetSeconds": 300,
    "volume": [
        {"day": "2026-11-05", "items": 3200},
        {"day": "2026-11-06", "items": 2100, "partial": True},
    ],
    "intake": NB_REF_INTAKE,
    "requests": NB_REF_REQUESTS,
}
BRONZE_CARD_FAZ: Json = {
    "sourceId": "fortianalyzer",
    "product": "Fortinet FortiAnalyzer",
    "homeCapability": "detection",
    "health": "degraded",
    "lastItemAt": "2026-11-06T14:25:21Z",
    "lagSeconds": 400,
    "lagTargetSeconds": 300,
    "volume": [{"day": "2026-11-04", "items": 54100, "budgetDropped": True}],
    "intake": {"id": "detection/bronze-fortianalyzer", "kind": "bronze_intake", "prodVersion": 2},
}
SILVER_CARD: Json = {
    "sourceId": "defender-endpoint",
    "notebook": NB_REF_SILVER,
    "homeCapability": "detection",
    "itemsIn": 3332,
    "recordsOut": 3319,
    "rejected": 0,
}
GOLD_CARD: Json = {
    "notebook": NB_REF_GOLD,
    "emitted": [
        {"dataset": "alerts", "records": 3914},
        {"dataset": "detection_events", "records": 61907},
        {"dataset": "indicators", "records": 1204},
    ],
    "rejectedByContract": 0,
    "consumers": ["correlation", "routing", "work-items"],
    "readBy": [NB_REF_DECIDE],
    "workItems": 37,
}
PIPELINE: Json = {
    "windowHours": 24,
    "bronze": [BRONZE_CARD, BRONZE_CARD_FAZ],
    "silver": [SILVER_CARD],
    "gold": GOLD_CARD,
}
DETECTION_RULES_STATUS: Json = decisions.decision_point_status(
    flows.DecisionPoint.DETECTION_RULES
).model_dump(mode="json")
DECIDE_ENTRY: Json = {
    "status": DETECTION_RULES_STATUS,
    "notebook": NB_REF_DECIDE,
    "canary": "passing",
    "inputs": 61907,
    "decided": 61907,
    "fallbacks": 0,
}
ACT_ENTRY: Json = {
    "actionId": "endpoint.isolate",
    "sourceId": "defender-endpoint",
    "notebook": NB_REF_ACT,
    "riskClass": "high",
    "dryRunModes": ["native"],
    "blastRadiusCeiling": 5,
}
DETECTION_SUMMARY: Json = {
    "capability": "detection",
    "teamIds": ["soc-l1", "soc-l2"],
    "datasets": ["alerts", "detection_events", "indicators"],
    "sourceIds": [
        "sentinel",
        "defender-xdr",
        "defender-office",
        "defender-endpoint",
        "entra-id-protection",
        "fortianalyzer",
        "dlp-gateway",
        "report-phishing",
        "threat-intel",
    ],
    "health": "degraded",
    "degradedSourceIds": ["fortianalyzer"],
    "freshness": FRESH_ALERTS_LATE,
    "notebooksInProd": 30,
    "notebooksNewerInTest": 3,
}
UEBA_SUMMARY: Json = {
    "capability": "ueba",
    "teamIds": ["insider-risk"],
    "datasets": ["user_activity", "peer_baselines"],
    "sourceIds": ["databricks-lakehouse"],
    "inputSourceIds": ["entra-id"],
    "health": "ok",
    "notebooksInProd": 2,
    "notebooksTestOnly": 1,
}
ORCHESTRATION_SUMMARY: Json = {
    "capability": "orchestration",
    "teamIds": ["soc-leads"],
    "health": "no_datasets",
}
SWITCH_LEGACY: Json = {"capability": "detection", "mode": "legacy"}
SWITCH_GOLD: Json = {
    "capability": "detection",
    "mode": "gold",
    "goldVersion": 5,
    "equivalenceRunId": NB_UUID_EQUIVALENCE,
    "switchedBy": "admin2",
    "switchedAt": NB_T1,
}
OWNER_TEAM_CISO: Json = {"groupId": "ciso-office", "known": True}
OWNER_TEAM_SOC_L2: Json = {"groupId": "soc-l2", "name": "SOC L2", "known": True}
OWNER_SHIPPED: Json = {"team": OWNER_TEAM_CISO}
OWNER_BASELINE: Json = {
    "team": OWNER_TEAM_CISO,
    "kind": "baseline",
    "notebookId": "detection/bronze-defender-endpoint-requests",
    "version": 1,
    "activatedAt": NB_T2,
    "activatedBy": "knots",
}
OWNER_PROMOTED: Json = {
    "team": OWNER_TEAM_SOC_L2,
    "kind": "promote",
    "notebookId": "detection/act-defender-endpoint-endpoint-isolate",
    "version": 3,
    "commitSha": NB_COMMIT_V3,
    "activatedAt": NB_T1,
    "activatedBy": "admin2",
    "approverIds": ["sbrunner"],
}
OWNER_DETECTION: Json = {
    "inForce": OWNER_BASELINE,
    "pending": {"team": OWNER_TEAM_SOC_L2, "commitSha": NB_COMMIT_V4},
    "history": [OWNER_BASELINE],
}
OWNER_DETECTION_MOVED: Json = {
    "inForce": OWNER_PROMOTED,
    "history": [OWNER_PROMOTED, OWNER_BASELINE],
}
OWNER_DETECTION_SHIPPED: Json = {"inForce": OWNER_SHIPPED, "history": [OWNER_SHIPPED]}
CAPABILITY_PAGE: Json = {
    "summary": DETECTION_SUMMARY,
    "repositoryPath": "capabilities/detection/",
    "headCommitSha": NB_COMMIT_V3,
    "stepProviders": {"detect": "builtin", "investigate": "builtin", "act": "defender-endpoint"},
    "switch": SWITCH_LEGACY,
    "contract": [DATASET_ALERTS, DATASET_EVENTS, DATASET_INDICATORS],
    "freshness": [FRESH_ALERTS_LATE, FRESH_EVENTS],
    "pipeline": PIPELINE,
    "decide": [DECIDE_ENTRY],
    "act": [ACT_ENTRY],
    "owner": OWNER_DETECTION,
    "generatedAt": NB_T1,
}
CAPABILITY_PAGE_NARROW: Json = {
    "summary": DETECTION_SUMMARY,
    "repositoryPath": "capabilities/detection/",
    "switch": SWITCH_LEGACY,
    "contract": [DATASET_ALERTS, DATASET_EVENTS, DATASET_INDICATORS],
    "freshness": [FRESH_ALERTS_LATE],
    "owner": OWNER_DETECTION_SHIPPED,
    "generatedAt": NB_T1,
}
SOURCE_CONNECTION: Json = {
    "sourceId": "defender-endpoint",
    "capability": "detection",
    "product": "Microsoft Defender for Endpoint",
    "instanceId": "mde-prod",
    "baseUrl": "https://mde.privatbank.example/mde/api",
    "egress": ["mde.privatbank.example:443"],
    "tls": True,
    "slots": [{"slot": "api-token", "configured": True}],
    "enabled": True,
}
KERNEL_INTAKE: Json = {
    "kernelId": "intake:defender-endpoint",
    "notebookId": "detection/bronze-defender-endpoint",
    "kind": "bronze_intake",
    "version": 3,
    "state": "running",
    "holder": "worker:knots-worker-1:12",
    "runningSince": NB_T0,
    "ticks": 9024,
    "intervalSeconds": 5,
    "missedTicks": 0,
    "lastTickSeconds": 0.41,
    "tickTimeoutSeconds": 30,
    "rssBytes": 60_817_408,
    "memoryLimitBytes": 134_217_728,
    "restartsLastDay": 1,
    "lastRestartReason": "daily",
    "lastRestartAt": NB_T0,
    "confinement": ["landlock", "seccomp", "no_network", "empty_environment", "memory_limit"],
}
KERNEL_REQUESTS: Json = {
    "kernelId": "requests:defender-endpoint",
    "notebookId": "detection/bronze-defender-endpoint-requests",
    "kind": "bronze_requests",
    "state": "idle",
    "tickTimeoutSeconds": 10,
    "memoryLimitBytes": 134_217_728,
    "queueDepth": 0,
    "queueLimit": 4,
    "idleStopMinutes": 15,
    "confinement": ["landlock", "seccomp", "no_network", "empty_environment"],
}
EQUIVALENCE_RUN: Json = {
    "id": NB_UUID_EQUIVALENCE,
    "capability": "detection",
    "goldVersion": 5,
    "requestedBy": "admin1",
    "startedAt": "2026-11-06T09:00:00Z",
    "endedAt": "2026-11-06T09:20:00Z",
    "status": "passed",
    "consumers": ["correlation", "routing"],
    "compared": 3914,
}
EQUIVALENCE_RUN_FAILED: Json = {
    **EQUIVALENCE_RUN,
    "id": UUID_C,
    "status": "failed",
    "differing": 12,
    "differingConsumers": ["routing"],
}
STOP_STATUS: Json = {
    "sourceId": "defender-endpoint",
    "capability": "detection",
    "stopped": True,
    "stop": {"stoppedBy": "pfrei", "stoppedAt": NB_T1, "activationId": NB_UUID_STOP},
}
NB_VERSION_DETAIL: Json = {
    "version": NB_V3,
    "meta": NB_META_INTAKE,
    "notebook": RENDERED_NOTEBOOK,
    "testSource": "def test_reads_alerts():\n    assert run(fixture('alerts')).sealed == 3\n",
}
NB_EVIDENCE: Json = {
    "version": NB_V3,
    "gate": NB_GATE_V3,
    "testRunIds": [NB_UUID_RUN],
    "scenarioRunIds": [NB_UUID_SCENARIO],
    "shadowRunIds": [NB_UUID_SHADOW],
    "canaryRunIds": [NB_UUID_CANARY],
    "generatedAt": NB_T1,
}
NB_UUID_WAIVER = "4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d09"
NB_WAIVER_ENDPOINTS: Json = {
    "prodSha256": HASH_A,
    "candidateSha256": HASH_B,
    "apiRootChanged": True,
    "instanceChanged": True,
}
NB_WAIVER_REASON = (
    "The root-relative version reads the bank's own TAXII server.\n\n"
    "- The PROD instance is the mock world: the candidate is refused there.\n"
    "- Change CHG-48412."
)
NB_WAIVER_REQUESTED: Json = {
    "id": NB_UUID_WAIVER,
    "notebookId": "detection/bronze-taxii-cti",
    "version": 2,
    "shadowKind": "read",
    "prodVersion": 1,
    "endpoints": NB_WAIVER_ENDPOINTS,
    "status": "requested",
    "requestedBy": "admin1",
    "requestedAt": NB_T2,
    "reason": NB_WAIVER_REASON,
    "reasonHtml": "<p>The root-relative version reads the bank&#39;s own TAXII server.</p>",
    "decidedBy": None,
    "decidedAt": None,
    "decisionNote": "",
    "decisionNoteHtml": "",
    "binding": True,
}
NB_WAIVER_APPROVED: Json = {
    **NB_WAIVER_REQUESTED,
    "status": "approved",
    "decidedBy": "admin2",
    "decidedAt": NB_T1,
    "decisionNote": "Reviewed the TEST scenarios at the OpenCTI-like API root.",
    "decisionNoteHtml": "<p>Reviewed the TEST scenarios at the OpenCTI-like API root.</p>",
}
NB_WAIVER_REF: Json = {
    "id": NB_UUID_WAIVER,
    "requestedBy": "admin1",
    "approvedBy": "admin2",
    "approvedAt": NB_T1,
}
NB_WAIVER_ELIGIBLE: Json = {
    "applicable": True,
    "prodVersion": 1,
    "endpoints": NB_WAIVER_ENDPOINTS,
}
NB_WAIVERS: Json = {"eligibility": NB_WAIVER_ELIGIBLE, "waivers": [NB_WAIVER_APPROVED]}
NB_GATE_WAIVED_SHADOW: Json = _nb_check(
    "shadow", shadowReviewed=0, shadowRequired=3, waiver=NB_WAIVER_REF
)
NB_GATE_WAIVED: Json = {
    **NB_GATE_INTAKE,
    "notebookId": "detection/bronze-taxii-cti",
    "version": 2,
    "checks": [
        _nb_check("unit_test"),
        _nb_check("schema"),
        _nb_check("kinds"),
        _nb_check("guardrails", testRunIds=[NB_UUID_RUN]),
        _nb_check("replay", testRunIds=[NB_UUID_RUN]),
        _nb_check("read_purity", scenarioRunIds=[NB_UUID_SCENARIO]),
        _nb_check("test_run"),
        _nb_check("scenarios", scenarioRunIds=[NB_UUID_SCENARIO]),
        NB_GATE_WAIVED_SHADOW,
        _nb_check("owner_approval", waived=True),
        _nb_check("lint", lint=LINT_CLEAN),
        _nb_check("four_eyes"),
        _nb_check("justification", justification=NB_JUSTIFICATION),
    ],
}
NB_GATE_WAIVER_STALE: Json = {
    **NB_GATE_WAIVED,
    "allowed": False,
    "checks": [
        c
        if c != NB_GATE_WAIVED_SHADOW
        else {**c, "passed": False, "refusal": "shadow_waiver_stale"}
        for c in [
            _nb_check("unit_test"),
            _nb_check("schema"),
            _nb_check("kinds"),
            _nb_check("guardrails", testRunIds=[NB_UUID_RUN]),
            _nb_check("replay", testRunIds=[NB_UUID_RUN]),
            _nb_check("read_purity", scenarioRunIds=[NB_UUID_SCENARIO]),
            _nb_check("test_run"),
            _nb_check("scenarios", scenarioRunIds=[NB_UUID_SCENARIO]),
            NB_GATE_WAIVED_SHADOW,
            _nb_check("owner_approval", waived=True),
            _nb_check("lint", lint=LINT_CLEAN),
            _nb_check("four_eyes"),
            _nb_check("justification", justification=NB_JUSTIFICATION),
        ]
    ],
}
NB_SYNC_RESULT: Json = {
    "syncedAt": NB_T1,
    "headCommitSha": NB_COMMIT_V5,
    "registered": [
        {
            "notebookId": "detection/bronze-defender-endpoint",
            "version": 5,
            "commitSha": NB_COMMIT_V5,
        }
    ],
    "refused": [
        {
            "path": "capabilities/detection/bronze/bronze-sentinel-requests.ipynb",
            "reason": "request_conflict",
            "requestNames": ["incidents"],
        }
    ],
}
BRONZE_ITEM_AWAITING: Json = {
    **_without(BRONZE_ITEM_META, "outcome"),
    "id": NB_UUID_ITEM,
    "step": "intake",
    "flowId": None,
    "flowVersion": None,
    "state": "awaiting_outcome",
}

VALID |= {
    datasets.FieldClassification: [FIELD_INTERNAL, FIELD_HR],
    datasets.DatasetField: [DATASET_FIELD],
    datasets.DatasetSchema: [DATASET_ALERTS, DATASET_SILVER_SIGN_INS],
    silver.SilverSignal: [
        SILVER_SIGNAL,
        _without(_without(SILVER_SIGNAL, "category"), "techniques"),
    ],
    silver.EntityObservation: [ENTITY_OBSERVATION],
    silver.InventoryObservation: [INVENTORY_OBSERVATION],
    silver.SilverEvent: [SILVER_EVENT],
    silver.DeviceRecord: [DEVICE_RECORD],
    silver.IndicatorRecord: [
        INDICATOR_RECORD,
        {
            "sourceId": "defender-endpoint",
            "entityId": NB_FILE,
            "indicatorType": "file_sha256",
            "value": "3f" * 32,
            "action": "block",
            "expiresAt": "2026-12-01T00:00:00Z",
        },
    ],
    silver.AccountRecord: [ACCOUNT_RECORD, CLOUD_ACCOUNT_RECORD],
    silver.SignInRecord: [SIGN_IN_RECORD],
    silver.SessionRecord: [
        SESSION_RECORD,
        {**SESSION_RECORD, "state": "ended", "endedAt": "2026-10-27T09:12:00Z"},
    ],
    silver.FirewallRuleRecord: [FIREWALL_RULE_RECORD],
    silver.NacHostRecord: [NAC_HOST_RECORD],
    silver.InventoryReadRecord: [INVENTORY_READ_RECORD, {**INVENTORY_READ_RECORD, "items": 0}],
    silver.SampleVerdictRecord: [
        SAMPLE_VERDICT_RECORD,
        {**SAMPLE_VERDICT_RECORD, **SANDBOX_REPORT},
    ],
    silver.SandboxObject: [{"filename": "Rechnung_2026-10.zip", "sha256": "a" * 64}, {}],
    silver.SandboxTechnique: [{"id": "T1566.001", "name": "Spearphishing Attachment"}, {"id": "x"}],
    silver.DroppedFile: [{"filename": "update.exe", "sha256": "b" * 64}],
    silver.DnsAnswer: [{"domain": "cdn-update.example", "ip": "203.0.113.47"}],
    silver.SandboxConnection: [{"ip": "203.0.113.47", "port": 443, "protocol": "https"}],
    silver.SandboxNetwork: [{"dns": [], "connections": []}, {}],
    silver.SandboxIoc: [{"type": "domain", "value": "cdn-update.example"}],
    silver.ServiceRecord: [SERVICE_RECORD],
    silver.RiskRule: [RISK_RULE, {"ruleId": "AS-UA-F", "name": "First access", "riskScore": 0}],
    silver.RiskAlertRecord: [
        RISK_ALERT_RECORD,
        {**RISK_ALERT_RECORD, "priority": None, "useCases": [], "techniques": [], "rules": []},
    ],
    silver.VulnerabilityRecord: [
        VULNERABILITY_RECORD,
        {
            **VULNERABILITY_RECORD,
            "path": "C:\\Program Files\\7-Zip\\7zFM.exe",
            "cisaKnownExploited": True,
        },
    ],
    capability_data.AlertRecord: [ALERT_RECORD, ALERT_RECORD_BUILTIN],
    capability_data.MembershipRecord: [
        MEMBERSHIP_RECORD,
        SHARE_ACCESS_RECORD,
        {**SHARE_ACCESS_RECORD, "memberName": "GG-FS-ZH01-Finance-RW", "rights": ["Modify"]},
    ],
    capability_data.ZoneRecord: [ZONE_RECORD],
    capability_data.GoldFirewallRuleRecord: [
        GOLD_FIREWALL_RULE_RECORD,
        {**GOLD_FIREWALL_RULE_RECORD, "provenanceReported": False, "createdAt": None},
    ],
    capability_data.RulebaseReadRecord: [RULEBASE_READ_RECORD],
    capability_data.UserActivityRecord: [
        USER_ACTIVITY_SIGN_IN,
        USER_ACTIVITY_HR,
        {
            "sourceId": "defender-endpoint",
            "activityId": "da638612345678901234_1",
            "userId": "user:jmeier",
            "kind": "malware_alert",
            "at": T0,
            "alertId": "da638612345678901234_1",
            "deviceId": "device:laptop-zh-0412",
            "deviceName": "LAPTOP-ZH-0412",
            "threat": "VaultLeech",
        },
        {**USER_ACTIVITY_SIGN_IN, "userPrincipalName": "jmeier@privatbank.example"},
    ],
    capability_data.PeerBaselineRecord: [PEER_BASELINE_RECORD],
    capability_data.GoldAccountRecord: [
        {**ACCOUNT_RECORD, "seenAt": "2026-10-28T09:00:00Z", "position": 0},
        {**ACCOUNT_RECORD, "seenAt": "2026-10-28T09:00:00Z"},
    ],
    capability_data.ShareGrant: [
        {"rights": "Modify", "position": 0},
        {"rights": ["Read", "Write"], "position": 3},
    ],
    capability_data.ActivityReadRecord: [
        {"sourceId": "defender-endpoint", "observedAt": "2026-10-28T09:00:00Z"}
    ],
    capability_data.DatasetFreshness: [
        FRESH_ALERTS_LATE,
        FRESH_EVENTS,
        {"dataset": "indicators", "targetSeconds": 3600, "status": "unknown"},
    ],
    notebooks.DeclaredRequest: [NB_REQUEST_ALERTS, NB_REQUEST_ISOLATE],
    notebooks.DatasetInput: [
        {"dataset": "silver.cloud_sign_ins", "source": "entra-id"},
        {"dataset": "silver.signals", "read": "changes"},
        {
            "dataset": "silver.cloud_sign_ins",
            "source": "entra-id",
            "read": "window",
            "window": "P30D",
        },
    ],
    notebooks.NotebookSchedule: [{"everySeconds": 5}],
    notebooks.NotebookMeta: [
        NB_META_INTAKE,
        NB_META_REQUESTS,
        NB_META_GOLD,
        NB_META_GOLD_CHANGES,
        NB_META_UEBA_GOLD,
        NB_META_DECIDE,
        NB_META_ACT,
        NB_META_SILVER,
    ],
    notebooks.SourceAuth: [{"scheme": "bearer", "slot": "api-token"}],
    notebooks.SourceBasePaths: [{"source": "/mde/api"}],
    notebooks.SourceLimits: [{"pageSize": 500, "maxPages": 200}, {}],
    notebooks.RateWindow: [{"calls": 100, "seconds": 60}],
    notebooks.SourceRateLimit: [
        SOURCE_RATE_LIMIT,
        {"windows": [{"calls": 5, "seconds": 10}], "requests": ["audit_logs_sign_ins"]},
    ],
    notebooks.SourceManifest: [SOURCE_MANIFEST, _without(SOURCE_MANIFEST, "rateLimits")],
    notebooks.CapabilityManifest: [
        CAPABILITY_MANIFEST,
        {"schemaVersion": 1, "capability": "orchestration", "ownerGroupId": "soc-leads"},
    ],
    notebooks.NotebookVersion: [
        NB_V3,
        NB_V4,
        NB_V5,
        {**NB_V3, "path": NB_FLAT_PATH},
        {
            **{k: v for k, v in NB_V3.items() if k not in NB_PROMOTION_KEYS},
            "version": 1,
            "origin": "baseline",
        },
    ],
    notebooks.Notebook: [NOTEBOOK, NOTEBOOK_GOLD, NOTEBOOK_DECIDE],
    notebooks.NotebookVersionDetail: [NB_VERSION_DETAIL],
    notebooks.NotebookVersionRef: [
        {"notebookId": "detection/gold", "version": 5, "commitSha": NB_COMMIT_V5}
    ],
    notebooks.NotebookSyncRefused: typing.cast("list[Json]", NB_SYNC_RESULT["refused"]),
    notebooks.NotebookSyncResult: [NB_SYNC_RESULT],
    notebooks.NotebookGateCheck: [
        _nb_check("shadow", shadowRunIds=[NB_UUID_SHADOW], shadowReviewed=3, shadowRequired=3),
        NB_GATE_WAIVED_SHADOW,
        {
            "name": "shadow",
            "passed": False,
            "refusal": "shadow_waiver_stale",
            "waiver": NB_WAIVER_REF,
        },
        {"name": "equivalence", "passed": False, "refusal": "equivalence_missing"},
        {
            "name": "dependencies",
            "passed": False,
            "refusal": "action_in_use",
            "dependencies": [
                {
                    "kind": "action_in_use",
                    "actionId": "endpoint.isolate",
                    "playbookId": "malware-containment",
                }
            ],
        },
    ],
    notebooks.NotebookPromotionGate: [
        NB_GATE_INTAKE,
        NB_GATE_GOLD,
        NB_GATE_ACT,
        NB_GATE_WAIVED,
        NB_GATE_WAIVER_STALE,
    ],
    notebooks.NotebookDeploy: [
        {"commitSha": NB_COMMIT_V4, "notebookSha256": SHA_V2, "justification": NB_JUSTIFICATION}
    ],
    notebooks.NotebookOwnerApprove: [
        {
            "notebookSha256": SHA_V2,
            "requestsSha256": HASH_A,
            "codeSha256": HASH_B,
            "justification": NB_JUSTIFICATION,
        }
    ],
    notebooks.NotebookPromote: [
        {
            "commitSha": NB_COMMIT_V4,
            "notebookSha256": SHA_V2,
            "testSha256": SHA_T1,
            "requestsSha256": HASH_A,
            "reviewedShadowRunIds": [NB_UUID_SHADOW],
            "justification": NB_JUSTIFICATION,
            "restorePrevious": "allowed",
            "note": "3,331 items = 3,331 in PROD",
        }
    ],
    notebooks.NotebookMarkDegraded: [{"reason": "FortiAnalyzer pages arrive slower than 5 min"}],
    notebooks.NotebookRollback: [
        {"fromVersion": 4, "toVersion": 3, "justification": NB_JUSTIFICATION}
    ],
    notebooks.SourceStop: [
        {"justification": "The product answers with other tenants' alerts (INC-4)."}
    ],
    notebooks.SourceResume: [
        {
            "stopActivationId": NB_UUID_STOP,
            "justification": "Vendor fixed the tenant filter, ticket VND-2291.",
        }
    ],
    notebooks.SourceStopStatus: [
        STOP_STATUS,
        {"sourceId": "defender-endpoint", "capability": "detection", "stopped": False},
    ],
    notebooks.CapabilitySwitch: [
        {
            "mode": "gold",
            "goldVersion": 5,
            "equivalenceRunId": NB_UUID_EQUIVALENCE,
            "justification": NB_JUSTIFICATION,
        },
        {"mode": "legacy", "justification": "Gold alerts arrive late, back to legacy (INC-5)."},
    ],
    notebooks.CapabilitySwitchState: [SWITCH_LEGACY, SWITCH_GOLD],
    notebooks.GoldEquivalenceRunCreate: [{"goldVersion": 5, "justification": NB_JUSTIFICATION}],
    notebooks.GoldEquivalenceRun: [EQUIVALENCE_RUN, EQUIVALENCE_RUN_FAILED],
    notebooks.NotebookEvidence: [
        NB_EVIDENCE,
        {**NB_EVIDENCE, "shadowWaivers": [{**NB_WAIVER_APPROVED, "binding": None}]},
    ],
    notebooks.ShadowWaiverEndpoints: [NB_WAIVER_ENDPOINTS],
    notebooks.ShadowWaiverEligibility: [
        NB_WAIVER_ELIGIBLE,
        {"applicable": False, "refusal": "endpoint_unchanged", "prodVersion": 1},
    ],
    notebooks.ShadowWaiverRequest: [
        {
            "reason": NB_WAIVER_REASON,
            "prodVersion": 1,
            "prodEndpointSha256": HASH_A,
            "candidateEndpointSha256": HASH_B,
        }
    ],
    notebooks.ShadowWaiverDecision: [
        {"decision": "approve", "note": NB_WAIVER_APPROVED["decisionNote"]},
        {"decision": "reject", "note": "The bank's server is not yet on the egress allowlist."},
    ],
    notebooks.ShadowWaiver: [NB_WAIVER_REQUESTED, NB_WAIVER_APPROVED],
    notebooks.ShadowWaivers: [NB_WAIVERS, {**NB_WAIVERS, "waivers": []}],
    notebooks.ShadowWaiverRef: [NB_WAIVER_REF],
    notebooks.KernelStatus: [KERNEL_INTAKE, KERNEL_REQUESTS],
    notebooks.NotebookRef: [NB_REF_INTAKE, NB_REF_REQUESTS, NB_REF_ACT],
    notebooks.DayVolume: [{"day": "2026-11-05", "items": 3200}],
    notebooks.BronzeCard: [BRONZE_CARD, BRONZE_CARD_FAZ],
    notebooks.SilverCard: [SILVER_CARD],
    notebooks.DatasetCount: [{"dataset": "alerts", "records": 3914}],
    notebooks.GoldCard: [GOLD_CARD, {}],
    notebooks.CapabilityPipeline: [PIPELINE],
    notebooks.DecideEntry: [DECIDE_ENTRY],
    notebooks.ActEntry: [ACT_ENTRY],
    notebooks.CapabilitySummary: [DETECTION_SUMMARY, UEBA_SUMMARY, ORCHESTRATION_SUMMARY],
    notebooks.CapabilityPage: [CAPABILITY_PAGE, CAPABILITY_PAGE_NARROW],
    notebooks.SlotStatus: [{"slot": "api-token", "configured": True}],
    notebooks.SourceConnection: [
        SOURCE_CONNECTION,
        {
            "sourceId": "fortianalyzer",
            "capability": "detection",
            "product": "Fortinet FortiAnalyzer",
            "tls": False,
            "enabled": False,
        },
    ],
    notebooks.LegacyMappingQuery: [
        {"flowId": "defender-xdr-normalise"},
        {"connectorId": "defender-endpoint", "actionId": "endpoint.isolate", "version": 2},
    ],
    notebooks.LegacyMapping: [
        {
            "notebookId": "detection/silver-defender-xdr",
            "capability": "detection",
            "kind": "silver",
            "version": 2,
        }
    ],
}
VALID[layers.BronzeItemMeta].append(BRONZE_ITEM_AWAITING)
VALID[layers.BronzeLineage].append({"state": "awaiting_outcome", "item": BRONZE_ITEM_AWAITING})
VALID[context.ContextSection].append({**CONTEXT_SECTION, "bronzeRefs": [NB_UUID_ITEM]})
VALID[flows.Flow].append(
    {**FLOW, "notebookId": "detection/silver-defender-xdr", "capabilityId": "detection"}
)
VALID[flows.FlowVersion].append(
    {**FLOW_V1, "notebookId": "detection/silver-defender-xdr", "capabilityId": "detection"}
)

INVALID |= {
    datasets.FieldClassification: [{"classification": "secret"}, {**FIELD_HR, "needToKnow": "HR"}],
    datasets.DatasetField: [
        {**DATASET_FIELD, "name": "Title"},
        {**DATASET_FIELD, "type": "str; drop"},
    ],
    datasets.DatasetSchema: [
        {**DATASET_ALERTS, "ceiling": "internal"},
        _without(DATASET_ALERTS, "freshnessTargetSeconds"),
        {**DATASET_ALERTS, "key": ["notAField"]},
        {**DATASET_SILVER_SIGN_INS, "freshnessTargetSeconds": 60},
    ],
    silver.SilverSignal: [
        {**SILVER_SIGNAL, "externalId": "two words"},
        {**SILVER_SIGNAL, "techniques": ["credential theft"]},
        {**SILVER_SIGNAL, "sourceId": "defender-xdr"},
        {**SILVER_SIGNAL, "entityRefs": ["laptop"]},
    ],
    silver.EntityObservation: [{**ENTITY_OBSERVATION, "kind": "user"}],
    silver.InventoryObservation: [{**INVENTORY_OBSERVATION, "kind": "user"}],
    silver.SilverEvent: [{**SILVER_EVENT, "kind": ""}, _without(SILVER_EVENT, "eventId")],
    silver.DeviceRecord: [
        {**DEVICE_RECORD, "lastIpId": "user:jmeier"},
        {**DEVICE_RECORD, "loggedOnUserIds": ["user:jmeier", "user:jmeier"]},
    ],
    silver.IndicatorRecord: [
        {**INDICATOR_RECORD, "indicatorType": "domain"},
        {**INDICATOR_RECORD, "confidence": 101},
        {**INDICATOR_RECORD, "lastSeen": "2026-01-01T00:00:00Z"},
        {**INDICATOR_RECORD, "entityId": "url:evil.example"},
    ],
    silver.AccountRecord: [
        {**ACCOUNT_RECORD, "riskLevel": "high"},
        {**ACCOUNT_RECORD, "userId": "device:laptop-zh-0412"},
    ],
    silver.SignInRecord: [
        {**SIGN_IN_RECORD, "ipId": "user:jmeier"},
        _without(SIGN_IN_RECORD, "success"),
    ],
    silver.SessionRecord: [
        {**SESSION_RECORD, "state": "ended"},
        {**SESSION_RECORD, "endedAt": "2026-10-27T09:12:00Z"},
    ],
    silver.FirewallRuleRecord: [
        {**FIREWALL_RULE_RECORD, "action": "allow"},
        {**FIREWALL_RULE_RECORD, "sourceZoneIds": ["device:fw-zh-01"]},
        {**FIREWALL_RULE_RECORD, "services": []},
    ],
    silver.NacHostRecord: [
        {**NAC_HOST_RECORD, "vlan": -1},
        {**NAC_HOST_RECORD, "zoneId": "ip:192.0.2.1"},
    ],
    silver.InventoryReadRecord: [
        {**INVENTORY_READ_RECORD, "items": -1},
        {**INVENTORY_READ_RECORD, "observedAt": "2026-10-27T07:42:00"},
    ],
    silver.SampleVerdictRecord: [
        {**SAMPLE_VERDICT_RECORD, "contactedIds": ["device:laptop-zh-0412"]},
        {**SAMPLE_VERDICT_RECORD, "score": 101},
        {**SAMPLE_VERDICT_RECORD, "tags": ["x" * 201]},
    ],
    silver.SandboxObject: [{"sha256": "not-a-hash"}, {"filename": "x" * 256}],
    silver.SandboxTechnique: [{"id": "T" * 21}, {"name": "no id"}],
    silver.DroppedFile: [{"sha256": "B" * 64}],
    silver.DnsAnswer: [{"domain": ""}, {"ip": "203.0.113.47"}],
    silver.SandboxConnection: [{"ip": "203.0.113.47", "port": 70000}],
    silver.SandboxNetwork: [{"dns": [{"domain": ""}]}],
    silver.SandboxIoc: [{"type": "ip"}, {"type": "", "value": "203.0.113.47"}],
    silver.ServiceRecord: [{**SERVICE_RECORD, "entityId": "service:aa-9999"}],
    silver.RiskRule: [
        {**RISK_RULE, "riskScore": 1001},
        {**RISK_RULE, "ruleId": "with space"},
        {**RISK_RULE, "reason": "<script>"},
    ],
    silver.RiskAlertRecord: [
        {**RISK_ALERT_RECORD, "userId": "device:laptop-zh-0412"},
        {**RISK_ALERT_RECORD, "riskScore": -1},
        {**RISK_ALERT_RECORD, "techniques": ["T1078", "T1078"]},
        {**RISK_ALERT_RECORD, "createdAt": "2026-10-28T08:12:00"},
        {**RISK_ALERT_RECORD, "priority": "high"},
    ],
    silver.VulnerabilityRecord: [
        {**VULNERABILITY_RECORD, "severity": "severe"},
        {**VULNERABILITY_RECORD, "cves": ["CVE-25-1"]},
        {**VULNERABILITY_RECORD, "path": "x" * 1025},
    ],
    capability_data.AlertRecord: [
        {**ALERT_RECORD, "primaryEntityId": "ip:203.0.113.47"},
        {**ALERT_RECORD, "severity": "severe"},
    ],
    capability_data.MembershipRecord: [
        {**MEMBERSHIP_RECORD, "rights": ["read"]},
        {**SHARE_ACCESS_RECORD, "memberId": "user:jmeier"},
        {**SHARE_ACCESS_RECORD, "rights": ["M" * 65]},
        {**SHARE_ACCESS_RECORD, "rights": ["Mod\u0007ify"]},
        {**SHARE_ACCESS_RECORD, "rights": ["Modify"] * 21},
        {**SHARE_ACCESS_RECORD, "memberName": ""},
    ],
    capability_data.ZoneRecord: [
        {**ZONE_RECORD, "zoneId": "device:fw-zh-01"},
        {**ZONE_RECORD, "seenAt": "2026-10-27T07:42:00"},
        {**ZONE_RECORD, "position": -1},
    ],
    capability_data.GoldFirewallRuleRecord: [
        _without(GOLD_FIREWALL_RULE_RECORD, "displayName"),
        {**GOLD_FIREWALL_RULE_RECORD, "sourceInterfaces": []},
        {**GOLD_FIREWALL_RULE_RECORD, "createdAt": "2022-03-14T09:12:00"},
    ],
    capability_data.RulebaseReadRecord: [
        {**RULEBASE_READ_RECORD, "rejected": -1},
        _without(RULEBASE_READ_RECORD, "observedAt"),
    ],
    capability_data.UserActivityRecord: [
        {**USER_ACTIVITY_SIGN_IN, "filesRead": 3},
        {**USER_ACTIVITY_SIGN_IN, "deviceName": "LAPTOP-ZH-0412"},
        {**USER_ACTIVITY_HR, "userPrincipalName": "jmeier@privatbank.example"},
        _without(USER_ACTIVITY_HR, "effectiveFrom"),
    ],
    capability_data.PeerBaselineRecord: [
        {**PEER_BASELINE_RECORD, "p50": 50},
        {**PEER_BASELINE_RECORD, "until": "2026-01-01"},
    ],
    capability_data.GoldAccountRecord: [
        ACCOUNT_RECORD,
        {**ACCOUNT_RECORD, "seenAt": "2026-10-28T09:00:00Z", "position": -1},
    ],
    capability_data.ShareGrant: [
        {"rights": [], "position": 0},
        {"rights": ["M" * 65], "position": 0},
        {"rights": 7, "position": 0},
        {"rights": "Modify"},
    ],
    capability_data.ActivityReadRecord: [
        {"sourceId": "defender-endpoint", "observedAt": "2026-10-28T09:00:00"},
        {"observedAt": "2026-10-28T09:00:00Z"},
    ],
    capability_data.DatasetFreshness: [
        {**FRESH_ALERTS_LATE, "status": "within"},
        {**FRESH_EVENTS, "lateSourceIds": ["fortianalyzer"]},
    ],
    notebooks.DeclaredRequest: [
        {**NB_REQUEST_ALERTS, "method": "TRACE"},
        {**NB_REQUEST_ALERTS, "effect": "delete"},
        {**NB_REQUEST_ALERTS, "secret": "x"},
    ],
    notebooks.DatasetInput: [
        {"dataset": "gold.detection.alerts", "source": "entra-id"},
        {"dataset": "gold.detection.alerts", "read": "changes"},
        {"dataset": "silver.signals", "read": "window"},
        {"dataset": "silver.signals", "read": "window", "window": "PT30S"},
        {"dataset": "silver.signals", "read": "window", "window": "P91D"},
        {"dataset": "silver.signals", "read": "all", "window": "P1D"},
    ],
    notebooks.NotebookSchedule: [{"everySeconds": 0}],
    notebooks.NotebookMeta: [
        {**NB_META_GOLD, "source": "defender-endpoint"},
        {
            **NB_META_SILVER,
            "inputs": [{"dataset": "bronze.entra-id", "read": "window", "window": "P1D"}],
        },
        {**NB_META_INTAKE, "requests": {}},
        {**NB_META_DECIDE, "decisionPoint": "ueba_user_risk"},
        {**NB_META_SILVER, "outputs": ["gold.identity.identities"]},
        _without(NB_META_ACT, "action"),
        {**NB_META_INTAKE, "schedule": {"everySeconds": 5}},
        {**NB_META_INTAKE, "capability": "orchestration"},
        {**NB_META_GOLD, "outputs": ["gold.ueba.user_activity"]},
        {**NB_META_REQUESTS, "queryKinds": []},
    ],
    notebooks.SourceAuth: [{"scheme": "bearer", "slot": "api-token", "secret": "x"}],
    notebooks.SourceBasePaths: [{}, {"source": "mde/api"}],
    notebooks.SourceLimits: [{"pageSize": 0}],
    notebooks.RateWindow: [{"calls": 0, "seconds": 60}, {"calls": 100, "seconds": 86_401}],
    notebooks.SourceRateLimit: [
        {"windows": [], "requests": ["alerts"]},
        {"windows": [{"calls": 100, "seconds": 60}]},
        {
            "windows": [{"calls": 100, "seconds": 60}, {"calls": 50, "seconds": 60}],
            "requests": ["alerts"],
        },
        {"windows": [{"calls": 100, "seconds": 60}], "requests": ["alerts", "alerts"]},
        {
            "windows": [{"calls": 100, "seconds": 60}],
            "requests": ["alerts"],
            "reference": "http://vendor.example/limits",
        },
    ],
    notebooks.SourceManifest: [
        {**SOURCE_MANIFEST, "rateLimits": TWO_BUDGETS_ONE_REQUEST},
        {**SOURCE_MANIFEST, "requests": {}},
        {**SOURCE_MANIFEST, "capabilities": ["detection", "detection"]},
    ],
    notebooks.CapabilityManifest: [
        {**CAPABILITY_MANIFEST, "capability": "identity"},
        {**CAPABILITY_MANIFEST, "schemaVersion": 2},
        {"schemaVersion": 1, "capability": "orchestration", "datasets": ["work_items"]},
    ],
    notebooks.NotebookVersion: [
        {**NB_V3, "promotedBy": "admin1"},
        {**NB_V3, "origin": "baseline"},
        _without(NB_V4, "justification"),
        {**NB_V3, "legacyFlowId": "defender-endpoint-normalise"},
        {**NB_V3, "path": "capabilities/detection/bronze/bronze-sentinel.ipynb"},
        {**NB_V3, "path": "capabilities/detection/tests/bronze-defender-endpoint.ipynb"},
        {**NB_V3, "notebookId": "detection/../secrets"},
    ],
    notebooks.Notebook: [
        {**NOTEBOOK, "path": NB_FLAT_PATH},
        {**NOTEBOOK, "path": "capabilities/detection/silver/bronze-defender-endpoint.ipynb"},
        {**NOTEBOOK, "kind": "silver"},
        {**NOTEBOOK, "layer": "silver"},
        {**NOTEBOOK_GOLD, "stopped": True},
        {**NOTEBOOK_GOLD, "enabled": True},
        {**NOTEBOOK, "testVersion": 3},
        {**NOTEBOOK, "id": "identity/bronze-defender-endpoint"},
    ],
    notebooks.NotebookVersionDetail: [
        {**NB_VERSION_DETAIL, "version": NB_V4},
        {**NB_VERSION_DETAIL, "meta": NB_META_SILVER},
    ],
    notebooks.NotebookVersionRef: [{"notebookId": "gold", "version": 5, "commitSha": NB_COMMIT_V5}],
    notebooks.NotebookSyncRefused: [
        {"path": "flows/defender-xdr/flow.ipynb", "reason": "request_conflict"},
        {"path": "capabilities/detection/gold.ipynb", "reason": "because"},
    ],
    notebooks.NotebookSyncResult: [_without(NB_SYNC_RESULT, "headCommitSha")],
    notebooks.NotebookGateCheck: [
        {"name": "shadow", "passed": True, "refusal": "shadow_insufficient"},
        {"name": "four_eyes", "passed": True, "waived": True},
        {"name": "four_eyes", "passed": True, "waiver": NB_WAIVER_REF},
        {"name": "shadow", "passed": True, "waived": True, "waiver": NB_WAIVER_REF},
        {
            "name": "shadow",
            "passed": False,
            "refusal": "shadow_insufficient",
            "waiver": NB_WAIVER_REF,
        },
        {"name": "unit_test", "passed": True, "approvalId": NB_UUID_APPROVAL},
        {
            "name": "dependencies",
            "passed": True,
            "dependencies": [
                {
                    "kind": "action_in_use",
                    "actionId": "endpoint.isolate",
                    "playbookId": "malware-containment",
                }
            ],
        },
        {"name": "shadow", "passed": False, "refusal": "made_up"},
    ],
    notebooks.NotebookPromotionGate: [
        {**NB_GATE_INTAKE, "kind": "gold"},
        {**NB_GATE_GOLD, "allowed": True},
        {**NB_GATE_ACT, "ownerApprovalRequired": False},
        {**NB_GATE_INTAKE, "shadowKind": "record"},
        _without(NB_GATE_INTAKE, "requestsSha256"),
    ],
    notebooks.NotebookDeploy: [
        {"commitSha": NB_COMMIT_V4, "notebookSha256": SHA_V2, "justification": "too short"}
    ],
    notebooks.NotebookOwnerApprove: [{"notebookSha256": "abc", "justification": NB_JUSTIFICATION}],
    notebooks.NotebookPromote: [
        {
            "commitSha": NB_COMMIT_V4,
            "notebookSha256": SHA_V2,
            "testSha256": SHA_T1,
            "reviewedShadowRunIds": [NB_UUID_SHADOW, NB_UUID_SHADOW],
            "justification": NB_JUSTIFICATION,
            "restorePrevious": "allowed",
        }
    ],
    notebooks.NotebookMarkDegraded: [{"reason": ""}],
    notebooks.NotebookRollback: [
        {"fromVersion": 3, "toVersion": 4, "justification": NB_JUSTIFICATION}
    ],
    notebooks.SourceStop: [{"reason": "no justification"}],
    notebooks.SourceResume: [{"stopActivationId": "x", "justification": NB_JUSTIFICATION}],
    notebooks.SourceStopStatus: [{**STOP_STATUS, "stopped": False}],
    notebooks.CapabilitySwitch: [
        {"mode": "gold", "goldVersion": 5, "justification": NB_JUSTIFICATION},
        {
            "mode": "legacy",
            "equivalenceRunId": NB_UUID_EQUIVALENCE,
            "justification": NB_JUSTIFICATION,
        },
    ],
    notebooks.CapabilitySwitchState: [
        {
            "capability": "orchestration",
            "mode": "gold",
            "goldVersion": 1,
            "equivalenceRunId": NB_UUID_EQUIVALENCE,
            "switchedBy": "admin2",
            "switchedAt": NB_T1,
        },
        {"capability": "detection", "mode": "gold"},
        {**SWITCH_LEGACY, "goldVersion": 5},
    ],
    notebooks.GoldEquivalenceRunCreate: [{"goldVersion": 0, "justification": NB_JUSTIFICATION}],
    notebooks.GoldEquivalenceRun: [
        {**EQUIVALENCE_RUN, "differing": 2},
        {**EQUIVALENCE_RUN, "status": "running"},
        {**EQUIVALENCE_RUN_FAILED, "differingConsumers": ["ueba"]},
    ],
    notebooks.NotebookEvidence: [{**NB_EVIDENCE, "gate": NB_GATE_INTAKE}],
    notebooks.ShadowWaiverEndpoints: [
        {**NB_WAIVER_ENDPOINTS, "candidateSha256": HASH_A},
        {**NB_WAIVER_ENDPOINTS, "apiRootChanged": False, "instanceChanged": False},
    ],
    notebooks.ShadowWaiverEligibility: [
        {"applicable": True, "prodVersion": 1},
        {"applicable": False},
        {"applicable": True, "refusal": "endpoint_unchanged"},
    ],
    notebooks.ShadowWaiverRequest: [
        {
            "reason": "Too short.",
            "prodVersion": 1,
            "prodEndpointSha256": HASH_A,
            "candidateEndpointSha256": HASH_B,
        },
        {"prodVersion": 1, "prodEndpointSha256": HASH_A, "candidateEndpointSha256": HASH_B},
        {
            "reason": "A reason with a bell \x07 character in it.",
            "prodVersion": 1,
            "prodEndpointSha256": HASH_A,
            "candidateEndpointSha256": HASH_B,
        },
    ],
    notebooks.ShadowWaiverDecision: [
        {"decision": "approve", "note": ""},
        {"decision": "approve"},
        {"decision": "pass", "note": NB_WAIVER_APPROVED["decisionNote"]},
    ],
    notebooks.ShadowWaiver: [
        {**NB_WAIVER_APPROVED, "decidedBy": "admin1"},
        {**NB_WAIVER_APPROVED, "decidedAt": None},
        {**NB_WAIVER_REQUESTED, "decidedBy": "admin2"},
        {**NB_WAIVER_REQUESTED, "shadowKind": "plan"},
    ],
    notebooks.ShadowWaivers: [{**NB_WAIVERS, "waivers": [NB_WAIVER_APPROVED] * 51}],
    notebooks.ShadowWaiverRef: [{**NB_WAIVER_REF, "approvedAt": None}, {"id": NB_UUID_WAIVER}],
    notebooks.KernelStatus: [
        {**KERNEL_INTAKE, "kind": "silver"},
        {**KERNEL_INTAKE, "queueLimit": 4, "idleStopMinutes": 15},
        {**KERNEL_INTAKE, "state": "idle"},
        _without(KERNEL_INTAKE, "runningSince"),
        {**KERNEL_INTAKE, "kernelId": "gold:detection"},
        {**KERNEL_REQUESTS, "queueDepth": 5},
    ],
    notebooks.NotebookRef: [
        {**NB_REF_INTAKE, "queryKinds": 2},
        {**NB_REF_SILVER, "stopped": True},
    ],
    notebooks.DayVolume: [{"day": "2026-11-05", "items": -1}],
    notebooks.BronzeCard: [
        {**BRONZE_CARD, "intake": NB_REF_REQUESTS},
        {**BRONZE_CARD, "volume": [DAY_VOLUME, DAY_VOLUME]},
    ],
    notebooks.SilverCard: [{**SILVER_CARD, "notebook": NB_REF_GOLD}],
    notebooks.DatasetCount: [{"dataset": "Alerts", "records": 1}],
    notebooks.GoldCard: [
        {**GOLD_CARD, "readBy": [NB_REF_SILVER]},
        {**GOLD_CARD, "notebook": NB_REF_SILVER},
    ],
    notebooks.CapabilityPipeline: [{**PIPELINE, "bronze": [BRONZE_CARD, BRONZE_CARD]}],
    notebooks.DecideEntry: [{**DECIDE_ENTRY, "notebook": NB_REF_ACT}],
    notebooks.ActEntry: [
        {**ACT_ENTRY, "notebook": NB_REF_DECIDE},
        {**ACT_ENTRY, "riskClass": "extreme"},
    ],
    notebooks.CapabilitySummary: [
        {**ORCHESTRATION_SUMMARY, "health": "ok"},
        {**DETECTION_SUMMARY, "health": "no_datasets"},
        {**DETECTION_SUMMARY, "health": "ok"},
        {**ORCHESTRATION_SUMMARY, "datasets": ["work_items"]},
    ],
    notebooks.CapabilityPage: [
        {**CAPABILITY_PAGE, "repositoryPath": "capabilities/identity/"},
        {**CAPABILITY_PAGE, "contract": [DATASET_EVENTS, DATASET_ALERTS, DATASET_INDICATORS]},
        {**CAPABILITY_PAGE, "switch": SWITCH_GOLD},
        {**CAPABILITY_PAGE, "connection": [SOURCE_CONNECTION]},
    ],
    notebooks.SlotStatus: [{"slot": "api-token", "configured": True, "value": "s3cr3t"}],
    notebooks.SourceConnection: [
        {**SOURCE_CONNECTION, "baseUrl": "https://user:pw@mde.privatbank.example/mde/api"},
        {**SOURCE_CONNECTION, "baseUrl": "https://mde.privatbank.example/mde/api?key=1"},
        {**SOURCE_CONNECTION, "tls": False},
        {**SOURCE_CONNECTION, "secretRef": "defender-endpoint/api-token"},
    ],
    notebooks.LegacyMappingQuery: [
        {"flowId": "defender-xdr-normalise", "connectorId": "defender-xdr"},
        {"flowId": "defender-xdr-normalise", "actionId": "endpoint.isolate"},
        {},
    ],
    notebooks.LegacyMapping: [
        {"notebookId": "identity/silver-defender-xdr", "capability": "detection", "kind": "silver"}
    ],
}
NB_DRAFT_OPEN: Json = {
    "branch": "draft/admin1/detection-2026-11-07",
    "userId": "admin1",
    "capability": "detection",
    "openedOn": "2026-11-07",
    "state": "open",
    "headCommitSha": NB_COMMIT_V4,
    "contentSha256": SHA_V1,
    "changedPaths": [
        "capabilities/detection/bronze/bronze-defender-endpoint.ipynb",
        "capabilities/detection/tests/test_bronze_defender_endpoint.py",
    ],
    "workspace": "admin1/detection-2026-11-07/capabilities/detection",
    "assistant": {"enabled": False, "offReason": "switched_off"},
}
NB_DRAFT_SUBMITTED: Json = {
    **{k: v for k, v in NB_DRAFT_OPEN.items() if k != "workspace"},
    "state": "submitted",
    "headCommitSha": NB_COMMIT_V5,
    "contentSha256": SHA_V2,
    "versions": [
        {
            "notebookId": "detection/bronze-defender-endpoint",
            "version": 5,
            "commitSha": NB_COMMIT_V5,
        }
    ],
    "assistedBy": ["claude"],
    "assistant": {"enabled": True, "offReason": None, "organisationRestricted": True},
}
NB_REF_UEBA: Json = {"notebookId": "ueba/gold", "version": 1, "commitSha": NB_COMMIT_V5}
VALID.update(
    {
        notebooks.AiAssistantStatus: [
            {},
            {"enabled": False, "offReason": "no_egress"},
            {"enabled": True, "offReason": None, "organisationRestricted": True},
        ],
        notebooks.NotebookDraft: [
            NB_DRAFT_OPEN,
            NB_DRAFT_SUBMITTED,
            {**NB_DRAFT_SUBMITTED, "state": "in_test"},
            {**NB_DRAFT_OPEN, "state": "discarded", "workspace": None},
        ],
        notebooks.NotebookDraftSubmit: [
            {
                "headCommitSha": NB_COMMIT_V4,
                "contentSha256": SHA_V1,
                "justification": NB_JUSTIFICATION,
                "assistedBy": ["claude"],
                "note": "paging of the machine actions",
            },
            {
                "headCommitSha": NB_COMMIT_V5,
                "contentSha256": SHA_V2,
                "justification": NB_JUSTIFICATION,
            },
        ],
        notebooks.NotebookDraftDiscard: [{"headCommitSha": NB_COMMIT_V4, "contentSha256": SHA_V1}],
        notebooks.EditorAccess: [{"allowed": True, "enabled": True}, {"allowed": True}],
    }
)
VALID[notebooks.NotebookVersion].append({**NB_V3, "assistedBy": ["claude"]})
INVALID.update(
    {
        notebooks.AiAssistantStatus: [
            {"enabled": True},
            {"enabled": False, "offReason": None},
            {"enabled": False, "offReason": "unknown"},
        ],
        notebooks.NotebookDraft: [
            {**NB_DRAFT_OPEN, "branch": "draft/admin2/detection-2026-11-07"},
            {**NB_DRAFT_OPEN, "branch": "main"},
            {**NB_DRAFT_OPEN, "workspace": "admin1/detection-2026-11-06/capabilities/detection"},
            {**NB_DRAFT_SUBMITTED, "workspace": NB_DRAFT_OPEN["workspace"]},
            {**NB_DRAFT_OPEN, "versions": NB_DRAFT_SUBMITTED["versions"]},
            {**NB_DRAFT_OPEN, "changedPaths": ["capabilities/identity/gold.ipynb"]},
            {**NB_DRAFT_OPEN, "changedPaths": ["capabilities/detection/../flows/x"]},
            {**NB_DRAFT_SUBMITTED, "versions": [NB_REF_UEBA]},
            {**NB_DRAFT_SUBMITTED, "assistedBy": ["claude", "claude"]},
        ],
        notebooks.NotebookDraftSubmit: [
            {"headCommitSha": NB_COMMIT_V4, "contentSha256": SHA_V1},
            {
                "headCommitSha": NB_COMMIT_V4,
                "contentSha256": SHA_V1,
                "justification": NB_JUSTIFICATION,
                "assistedBy": ["copilot"],
            },
            {
                "headCommitSha": NB_COMMIT_V4,
                "contentSha256": SHA_V1,
                "justification": "too short",
            },
        ],
        notebooks.NotebookDraftDiscard: [{"headCommitSha": "main", "contentSha256": SHA_V1}],
        notebooks.EditorAccess: [{"allowed": False}, {}, {"allowed": True, "enabled": None}],
    }
)
INVALID[notebooks.NotebookVersion].append({**NB_V3, "assistedBy": ["claude", "claude"]})
INVALID[layers.BronzeItemMeta] += [
    {**BRONZE_ITEM_AWAITING, "outcome": "emitted"},
    {**BRONZE_ITEM_AWAITING, "state": "sealed"},
]
INVALID[context.ContextSection].append({**CONTEXT_SECTION, "bronzeRefs": [NB_UUID_ITEM] * 65})
INVALID[flows.Flow] += [
    {**FLOW, "notebookId": "detection/silver-defender-xdr"},
    {**FLOW, "notebookId": "detection/silver-defender-xdr", "capabilityId": "identity"},
]
INVALID[flows.FlowVersion].append({**FLOW_V1, "capabilityId": "detection"})


RISK_BY_DEFAULT: Json = {"kind": "default", "fallbackReason": "no_flow"}
RISK_BY_FLOW: Json = {"kind": "flow", "flowId": "simple-ueba", "version": 1}
RISK_FACTOR_BULK: Json = {
    "id": "bulk_downloads",
    "label": "Bulk downloads or staging",
    "status": "observed",
    "evidenceKind": "data_access",
    "points": 24,
    "maxPoints": 24,
    "observed": "3 day(s) with at least 500 files read, last 2026-10-29",
    "evidence": {"bulkDays": 3, "threshold": 500},
}
RISK_FACTOR_HR_MASKED: Json = {
    "id": "hr_signals",
    "label": "HR signals",
    "status": "restricted",
    "evidenceKind": "hr",
    "needToKnow": "hr",
    "maxPoints": 24,
}
RISK_FACTOR_HR: Json = {
    **RISK_FACTOR_HR_MASKED,
    "status": "observed",
    "points": 16,
    "observed": "In notice period, no role change",
    "evidence": {"noticePeriod": 1, "roleChange": 0},
}
RISK_RESTRICTED_MASKED: Json = {"needToKnow": "hr", "masked": True, "factorIds": ["hr_signals"]}
RISK_POINT: Json = {
    "at": "2026-10-29T18:17:00Z",
    "score": 62,
    "band": "high",
    "factorPoints": {
        "off_hours_activity": 18,
        "bulk_downloads": 24,
        "unusual_sign_in_location": 20,
        "malware_on_own_device": 0,
    },
    "scoredBy": RISK_BY_DEFAULT,
}
RISK_PEER_GROUP: Json = {
    "id": "client-advisory-zh-zurich",
    "label": "Client Advisory ZH, Zurich",
    "size": 6,
}
RISK_POINT_FIRST: Json = {**RISK_POINT, "at": "2026-10-20T08:17:00Z", "score": 0, "band": "low"}
RISK_SCORE: Json = {
    "provider": "builtin",
    "mode": "builtin",
    "score": 62,
    "maxScore": 100,
    "band": "high",
    "verdict": "review",
    "complete": True,
    "windowDays": 30,
    "weightsVersion": "ueba-lite-1",
    "computedAt": "2026-10-29T18:17:00Z",
    "scoredBy": RISK_BY_DEFAULT,
    "peerGroup": RISK_PEER_GROUP,
    "factors": [RISK_FACTOR_BULK, RISK_FACTOR_HR_MASKED],
    "restricted": RISK_RESTRICTED_MASKED,
    "history": [RISK_POINT_FIRST, RISK_POINT],
}
RISK_TICKET: Json = {
    "id": "SEC-INC-48198",
    "type": "incident",
    "title": "[CID masked]",
    "state": "in_progress",
    "priority": "high",
    "classification": "cid",
    "createdAt": "2026-10-29T18:05:00Z",
    "via": ["signal"],
}
RISK_ENTITY: Json = {
    "id": "device:laptop-zh-0322",
    "kind": "device",
    "displayName": "LAPTOP-ZH-0322",
    "edgeKind": "logged_on_to",
    "outgoing": True,
}
USER_RISK: Json = {
    "userId": "u10227",
    "entityId": "user:u10227",
    "displayName": "Demo Employee C (u10227)",
    "scores": [RISK_SCORE],
    "tickets": [RISK_TICKET],
    "entities": [RISK_ENTITY],
}
VALID |= {
    ueba.RiskScoredBy: [
        RISK_BY_DEFAULT,
        RISK_BY_FLOW,
        {"kind": "default"},
        {"kind": "product", "connectorId": "exabeam"},
    ],
    ueba.RiskPeerGroup: [RISK_PEER_GROUP],
    ueba.RiskFactor: [
        RISK_FACTOR_BULK,
        RISK_FACTOR_HR_MASKED,
        RISK_FACTOR_HR,
        {
            "id": "unusual_sign_in_location",
            "label": "Unusual sign-in location",
            "status": "unavailable",
            "evidenceKind": "sign_ins",
            "points": 0,
            "maxPoints": 20,
            "observed": "No sign-in source available",
        },
    ],
    ueba.RiskRestricted: [
        RISK_RESTRICTED_MASKED,
        {
            **RISK_RESTRICTED_MASKED,
            "masked": False,
            "scoreWithRestricted": 78,
            "bandWithRestricted": "high",
            "verdictWithRestricted": "review",
        },
    ],
    ueba.RiskScorePoint: [
        RISK_POINT,
        {**RISK_POINT, "scoreWithRestricted": 78, "scoredBy": RISK_BY_FLOW},
    ],
    ueba.RiskScore: [
        RISK_SCORE,
        {
            **RISK_SCORE,
            "provider": "exabeam",
            "mode": "overlay",
            "scoredBy": {"kind": "product", "connectorId": "exabeam"},
            "restricted": None,
            "history": [],
        },
    ],
    ueba.RiskTicket: [RISK_TICKET, {**RISK_TICKET, "via": ["signal", "activity"]}],
    ueba.RiskEntity: [RISK_ENTITY],
    ueba.UserRisk: [
        USER_RISK,
        {"userId": "tmeyer", "entityId": "user:tmeyer", "displayName": "Tim Meyer"},
    ],
    ueba.UserRiskCaseCreate: [
        {"reason": "Departing relationship manager: bulk export after the resignation."},
        {"reason": "Review with Insider Risk.", "priority": "high"},
    ],
}
INVALID |= {
    ueba.RiskScoredBy: [
        {"kind": "flow", "flowId": "simple-ueba"},
        {"kind": "default", "flowId": "simple-ueba", "version": 1},
        {"kind": "product"},
        {"kind": "flow", "flowId": "simple-ueba", "version": 1, "fallbackReason": "no_flow"},
    ],
    ueba.RiskPeerGroup: [{**RISK_PEER_GROUP, "size": 0}],
    ueba.RiskFactor: [
        {**RISK_FACTOR_HR_MASKED, "points": 16},
        {**RISK_FACTOR_HR_MASKED, "observed": "In notice period"},
        {**RISK_FACTOR_HR_MASKED, "needToKnow": None},
        _without(RISK_FACTOR_BULK, "points"),
        {**RISK_FACTOR_BULK, "evidenceKind": "gossip"},
    ],
    ueba.RiskRestricted: [{**RISK_RESTRICTED_MASKED, "scoreWithRestricted": 78}],
    ueba.RiskScorePoint: [{**RISK_POINT, "score": 101}, _without(RISK_POINT, "scoredBy")],
    ueba.RiskScore: [
        {**RISK_SCORE, "provider": "Exabeam"},
        {**RISK_SCORE, "history": [RISK_POINT] * 101},
    ],
    ueba.RiskTicket: [{**RISK_TICKET, "via": []}, {**RISK_TICKET, "title": ""}],
    ueba.RiskEntity: [{**RISK_ENTITY, "edgeKind": "knows"}],
    ueba.UserRisk: [_without(USER_RISK, "entityId"), {**USER_RISK, "userId": "U10227"}],
    ueba.UserRiskCaseCreate: [{"reason": ""}, {"reason": "x" * 2001}, {}],
}


def example_for(annotation: object) -> JsonValue:
    """The first valid example for a model, ``list[Model]``, ``Page[Model]`` or a text body."""
    if annotation is str:
        return json.dumps(AUDIT_RECORD, separators=(",", ":")) + "\n"
    if typing.get_origin(annotation) is list:
        (item,) = typing.get_args(annotation)
        return [example_for(item)]
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        generic = annotation.__pydantic_generic_metadata__
        if generic["origin"] is common.Page:
            (item,) = generic["args"]
            return {"items": [example_for(item)], "nextCursor": None}
        if issubclass(annotation, ContractModel):
            return VALID[annotation][0]
    msg = f"no example for {annotation!r}"
    raise TypeError(msg)


def _required_field(model: type[BaseModel]) -> str | None:
    for name, info in model.model_fields.items():
        if info.is_required():
            return info.alias or name
    return None


OPERATION_RESPONSES: dict[str, JsonValue] = {
    "getAttachment": "2026-10-27T07:41:58Z proxy CONNECT 203.0.113.47:443 blocked\n",
    "listWorkflows": [w.model_dump(mode="json") for w in workflows.WORKFLOWS],
    "getTicketContext": typing.cast("list[JsonValue]", SEC_INC_48213_CONTEXT),
    "listTags": [TAG_TESTING, TAG_MIGRATED, TAG_THIRD_PARTY],
    "activateRole": ROLE_SESSION,
    "deactivateRole": {
        **ROLE_SESSION,
        "user": {**typing.cast("Json", ROLE_SESSION["user"]), "roles": ["analyst_l2", "employee"]},
        "activeRoles": [ACTIVE_EMPLOYEE, ACTIVE_DEFAULT],
    },
    "listRoleActivations": {"items": [ROLE_ACTIVATION, ROLE_ACTIVATION_ENDED], "nextCursor": None},
    "addTicketTag": TAGGED_INCIDENT,
    "removeTicketTag": INCIDENT,
    "listFlowScenarios": [FLOW_SCENARIO, SCENARIO_NEGATIVE],
    "rollbackFlow": {
        **FLOW_DEGRADED,
        "prodVersion": 1,
        "rollbackVersion": None,
        "versions": [
            {**FLOW_V1, "restoredBy": "admin1", "restoredAt": "2026-10-27T09:50:00Z"},
            {**FLOW_V2_DEGRADED, "status": "retired", "environment": "none"},
            FLOW_V3,
        ],
    },
}
"""Responses richer than the first model example: every workflow, so the mock UI can
change state on every ticket type, and all seven context sections of SEC-INC-48213."""


def operation_examples() -> dict[str, Json]:
    """Per operation: method, path, status, a response example and body examples."""
    out: dict[str, Json] = {}
    for route in ROUTES:
        response = OPERATION_RESPONSES.get(route.operation_id)
        entry: Json = {
            "method": route.method,
            "path": route.full_path,
            "status": route.status_code,
            "response": example_for(route.response) if response is None else response,
        }
        if route.body is not None and issubclass(route.body, ContractModel):
            valid_body = VALID[route.body][0]
            entry["body"] = valid_body
            required = _required_field(route.body)
            if required is not None:
                entry["invalidBody"] = _without(valid_body, required)
        out[route.operation_id] = entry
    return out


def render_fixtures() -> str:
    payload = {
        "models": {
            model.__name__: {"valid": VALID[model], "invalid": INVALID[model]} for model in VALID
        },
        "operations": operation_examples(),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


EXPECTED_RECORD: Json = {
    "id": "finance-service",
    "dataset": "silver.cmdb_services",
    "fields": {"serviceId": "AA-1107", "criticality": "tier1", "ownerId": "rhuber"},
}
SILVER_SCENARIO: Json = {
    "id": "a-service-and-a-broken-one",
    "flowId": "ticketing-silver-servicenow-cmdb",
    "name": "A business service becomes a CMDB service, a broken one is rejected",
    "path": "flows/ticketing-silver-servicenow-cmdb/scenarios/a-service-and-a-broken-one.yaml",
    "sha256": "c" * 64,
    "silverInputs": [
        {"request": "table_cmdb_ci", "payloadRef": "payloads/finance-file-services.json"},
        {"request": "table_cmdb_ci", "payloadRef": "payloads/unknown-criticality.json"},
    ],
    "expect": {
        "records": [EXPECTED_RECORD],
        "rejected": [{"id": "broken-service", "reason": "schema"}],
    },
}
SILVER_EXPECT: Json = {
    "records": [EXPECTED_RECORD],
    "rejected": [{"id": "broken-service", "reason": "schema"}],
}
VALID |= {
    content_tests.SilverScenarioInput: [
        {"request": "table_cmdb_ci", "payloadRef": "payloads/finance-file-services.json"}
    ],
    content_tests.ExpectedRecord: [
        EXPECTED_RECORD,
        {"id": "no-alert", "dataset": "silver.endpoint_alerts", "count": 0},
        {"id": "a-score", "dataset": "silver.sandbox_analyses", "fields": {"score": 100}},
    ],
    content_tests.ExpectedRejection: [
        {"id": "broken-service", "reason": "schema"},
        {"id": "no-duplicate", "reason": "duplicate", "count": 0},
    ],
}
VALID[content_tests.FlowScenario].append(SILVER_SCENARIO)
INVALID |= {
    content_tests.SilverScenarioInput: [
        {"request": "Table CI", "payloadRef": "payloads/x.json"},
        {"request": "table_cmdb_ci", "payloadRef": "../x.json"},
    ],
    content_tests.ExpectedRecord: [
        {**EXPECTED_RECORD, "dataset": "gold.ticketing.services"},
        {**EXPECTED_RECORD, "count": 101},
        {**EXPECTED_RECORD, "fields": {"Bad Field": 1}},
    ],
    content_tests.ExpectedRejection: [
        {"id": "x-y", "reason": "Schema!"},
        {"id": "x-y", "reason": "schema", "count": -1},
    ],
}
INVALID[content_tests.FlowScenario] += [
    {**SILVER_SCENARIO, "inputs": FLOW_SCENARIO["inputs"]},
    {**SILVER_SCENARIO, "expect": FLOW_SCENARIO["expect"]},
    {**SILVER_SCENARIO, "silverInputs": []},
    {**FLOW_SCENARIO, "expect": SILVER_EXPECT},
    {**SILVER_SCENARIO, "expect": {**SILVER_EXPECT, "decisions": [EXPECTED_DECISION]}},
]


EXPECTED_GOLD_RECORD: Json = {
    "id": "rule-88",
    "dataset": "gold.firewall_policy.firewall_rules",
    "fields": {"ruleId": "firewall_rule:fw-zh-01-88", "requestTicketId": "FW-REQ-31402"},
}
GOLD_INPUT: Json = {
    "dataset": "silver.inventory",
    "source": "fortigate",
    "payloadRef": "payloads/rule-88.json",
}
GOLD_SCENARIO: Json = {
    "id": "rule-88-keeps-its-request",
    "flowId": "firewall-policy-gold",
    "name": "Rule 88 keeps the request that created it in Gold",
    "path": "flows/firewall-policy-gold/scenarios/rule-88-keeps-its-request.yaml",
    "sha256": "d" * 64,
    "goldInputs": [GOLD_INPUT],
    "expect": {"goldRecords": [EXPECTED_GOLD_RECORD]},
}
VALID |= {
    content_tests.GoldScenarioInput: [GOLD_INPUT],
    content_tests.ExpectedGoldRecord: [
        EXPECTED_GOLD_RECORD,
        {"id": "no-zone", "dataset": "gold.firewall_policy.zones", "count": 0},
    ],
}
VALID[content_tests.FlowScenario].append(GOLD_SCENARIO)
INVALID |= {
    content_tests.GoldScenarioInput: [
        {**GOLD_INPUT, "dataset": "gold.firewall_policy.zones"},
        {**GOLD_INPUT, "source": "Forti Gate"},
        {**GOLD_INPUT, "payloadRef": "../x.json"},
    ],
    content_tests.ExpectedGoldRecord: [
        {**EXPECTED_GOLD_RECORD, "dataset": "silver.inventory"},
        {**EXPECTED_GOLD_RECORD, "count": 101},
        {**EXPECTED_GOLD_RECORD, "fields": {"Bad Field": 1}},
    ],
}
INVALID[content_tests.FlowScenario] += [
    {**GOLD_SCENARIO, "silverInputs": SILVER_SCENARIO["silverInputs"]},
    {**GOLD_SCENARIO, "expect": SILVER_EXPECT},
    {**GOLD_SCENARIO, "goldInputs": []},
    {**SILVER_SCENARIO, "expect": {"goldRecords": [EXPECTED_GOLD_RECORD]}},
    {**GOLD_SCENARIO, "expect": {"goldRecords": [EXPECTED_GOLD_RECORD], **SILVER_EXPECT}},
    {**GOLD_SCENARIO, "lookupsRef": "payloads/lookups.json"},
]

ENDPOINT_ALERT: Json = {
    "sourceId": "defender-endpoint",
    "externalId": "da638662145103912345_1827364591",
    "title": "Information stealing malware on LAPTOP-ZH-0412",
    "severity": "high",
    "occurredAt": "2026-10-28T08:47:00Z",
    "entityIds": ["device:laptop-zh-0412", "user:jmeier", "ip:203.0.113.47"],
    "category": "credentialaccess",
    "techniques": ["T1566.001", "T1555.003"],
}
VALID[silver.EndpointAlertRecord] = [
    ENDPOINT_ALERT,
    {**ENDPOINT_ALERT, "externalId": "da-ümläut", "techniques": ["T1059"] * 50},
]
INVALID[silver.EndpointAlertRecord] = [
    {**ENDPOINT_ALERT, "externalId": "da 1"},
    {**ENDPOINT_ALERT, "techniques": ["T1059"] * 51},
    _without(ENDPOINT_ALERT, "occurredAt"),
]
ENDPOINT_THREAT: Json = {
    "sourceId": "defender-endpoint",
    "externalId": "da638662145103912345_1827364591",
    "machineId": "4f1c9e7a2b6d8035c1e4a9f70b2d6c8e1a3f5b79",
    "at": "2026-10-28T08:47:00Z",
    "category": "CredentialAccess",
    "threatFamilyName": "VaultLeech",
}
VALID[silver.EndpointThreatRecord] = [
    ENDPOINT_THREAT,
    {**ENDPOINT_THREAT, "threatFamilyName": None, "classification": "FalsePositive"},
    {**ENDPOINT_THREAT, "position": 3, "seenAt": "2026-10-28T09:00:00Z"},
]
MACHINE_LOGON: Json = {
    "sourceId": "defender-endpoint",
    "machineId": "4f1c9e7a2b6d8035c1e4a9f70b2d6c8e1a3f5b79",
    "deviceId": "device:laptop-zh-0412",
    "computerDnsName": "laptop-zh-0412.corp.privatbank.example",
    "loggedOnUsers": ["JMeier"],
    "seenAt": "2026-10-28T09:00:00Z",
}
VALID[silver.MachineLogonRecord] = [MACHINE_LOGON, {**MACHINE_LOGON, "loggedOnUsers": []}]
INVALID[silver.MachineLogonRecord] = [
    {**MACHINE_LOGON, "deviceId": "user:jmeier"},
    {**MACHINE_LOGON, "machineId": ""},
    {**MACHINE_LOGON, "loggedOnUsers": ["x" * 101]},
    _without(MACHINE_LOGON, "seenAt"),
]
INVALID[silver.EndpointThreatRecord] = [
    {**ENDPOINT_THREAT, "machineId": ""},
    {**ENDPOINT_THREAT, "at": "2026-10-28T08:47:00"},
    {**ENDPOINT_THREAT, "threatFamilyName": "x" * 101},
    {**ENDPOINT_THREAT, "position": -1},
    _without(ENDPOINT_THREAT, "machineId"),
]


VALID[notebooks.CapabilityOwnerTeam] = [
    OWNER_TEAM_CISO,
    OWNER_TEAM_SOC_L2,
    {"groupId": "insider-risk", "name": "Insider Risk", "known": False},
]
INVALID[notebooks.CapabilityOwnerTeam] = [
    {"groupId": "CISO Office", "known": True},
    {"groupId": "soc-l2", "name": "", "known": True},
    {"groupId": "soc-l2"},
]
VALID[notebooks.CapabilityOwnerChange] = [
    OWNER_SHIPPED,
    {},
    OWNER_BASELINE,
    {**OWNER_BASELINE, "team": None},
    OWNER_PROMOTED,
    {**OWNER_PROMOTED, "kind": "upgrade", "approverIds": []},
]
INVALID[notebooks.CapabilityOwnerChange] = [
    {**OWNER_SHIPPED, "version": 1},
    {**OWNER_SHIPPED, "approverIds": ["sbrunner"]},
    {**OWNER_PROMOTED, "kind": "rollback"},
    {**OWNER_PROMOTED, "kind": "break_glass"},
    _without(OWNER_PROMOTED, "activatedBy"),
    {**OWNER_BASELINE, "commitSha": NB_COMMIT_V3},
    {**OWNER_BASELINE, "approverIds": ["sbrunner"]},
    {**OWNER_PROMOTED, "approverIds": ["sbrunner", "sbrunner"]},
    {**OWNER_PROMOTED, "notebookId": "detection--act-defender-endpoint-endpoint-isolate"},
]
VALID[notebooks.CapabilityPendingOwner] = [{"team": OWNER_TEAM_SOC_L2, "commitSha": NB_COMMIT_V4}]
INVALID[notebooks.CapabilityPendingOwner] = [
    {"team": OWNER_TEAM_SOC_L2},
    {"commitSha": NB_COMMIT_V4},
]
VALID[notebooks.CapabilityOwner] = [
    OWNER_DETECTION,
    OWNER_DETECTION_MOVED,
    OWNER_DETECTION_SHIPPED,
    {"inForce": {}, "history": [{}], "historyTruncated": True},
]
INVALID[notebooks.CapabilityOwner] = [
    {"inForce": OWNER_BASELINE, "history": []},
    {"inForce": OWNER_PROMOTED, "history": [OWNER_BASELINE, OWNER_PROMOTED]},
    {**OWNER_DETECTION_MOVED, "pending": {"team": OWNER_TEAM_SOC_L2, "commitSha": NB_COMMIT_V4}},
    _without(OWNER_DETECTION, "inForce"),
]
INVALID[notebooks.CapabilityPage].append(_without(CAPABILITY_PAGE, "owner"))


SUPPRESSION_SCOPE: Json = {
    "sourceId": "fortianalyzer",
    "kinds": ["alert"],
    "severities": ["medium"],
    "detection": {"category": "network-anomaly", "titlePrefix": "tcp_port_scan"},
    "entities": ["ip:198.51.100.110", "device:prt-zh-01"],
}
SUPPRESSION_CREATE: Json = {
    "ticketId": "SEC-PRB-48990",
    "reason": "Printer discovery of PRT-ZH-01 every hour, reported as a port scan.",
    "scope": SUPPRESSION_SCOPE,
    "outcome": "suppress",
    "expiresAt": "2026-11-27T09:00:00Z",
}
SUPPRESSION: Json = {
    "id": "SUP-1",
    "revision": 1,
    "state": "active",
    "ticketId": "SEC-PRB-48990",
    "createdBy": "avogel",
    "createdAt": "2026-11-20T08:00:00Z",
    "reason": "Printer discovery of PRT-ZH-01 every hour, reported as a port scan.",
    "scope": SUPPRESSION_SCOPE,
    "width": "entities",
    "outcome": "suppress",
    "startsAt": "2026-11-20T09:00:00Z",
    "expiresAt": "2026-11-27T09:00:00Z",
    "renewals": 0,
    "guardrailsVersion": "detection:1",
    "classification": "confidential",
}
VALID |= {
    suppressions.SuppressionDetectionKey: [
        {"category": "network-anomaly"},
        {"title": "Port scan", "ruleId": "vs-builtin-0002"},
        {},
    ],
    suppressions.SuppressionScope: [
        SUPPRESSION_SCOPE,
        {**SUPPRESSION_SCOPE, "entities": [], "serviceId": "AA-1580"},
        {**SUPPRESSION_SCOPE, "entities": []},
    ],
    suppressions.SuppressionCreate: [SUPPRESSION_CREATE, _without(SUPPRESSION_CREATE, "outcome")],
    suppressions.Suppression: [
        SUPPRESSION,
        {**SUPPRESSION, "state": "requested", "startsAt": None},
        {**SUPPRESSION, "state": "suspended", "reviewReason": "review_required"},
    ],
}
INVALID |= {
    suppressions.SuppressionDetectionKey: [
        {"category": "Network Anomaly"},
        {"title": "line\nbreak"},
        {"regex": ".*"},
    ],
    suppressions.SuppressionScope: [
        _without(SUPPRESSION_SCOPE, "sourceId"),
        {**SUPPRESSION_SCOPE, "kinds": []},
        {**SUPPRESSION_SCOPE, "severities": []},
        {**SUPPRESSION_SCOPE, "kinds": ["alert", "alert"]},
        {**SUPPRESSION_SCOPE, "entities": ["printer"]},
        {**SUPPRESSION_SCOPE, "serviceId": "print"},
        {**SUPPRESSION_SCOPE, "query": "index=main"},
    ],
    suppressions.SuppressionCreate: [
        {**SUPPRESSION_CREATE, "reason": "too short"},
        _without(SUPPRESSION_CREATE, "expiresAt"),
        {**SUPPRESSION_CREATE, "outcome": "delete"},
        {**SUPPRESSION_CREATE, "ticketId": "SUP-1"},
    ],
    suppressions.Suppression: [
        {**SUPPRESSION, "id": "SUP-0"},
        {**SUPPRESSION, "width": "service"},
        {**SUPPRESSION, "classification": "cid"},
        {**SUPPRESSION, "startsAt": None},
        {**SUPPRESSION, "expiresAt": "2026-11-20T09:00:00Z"},
        {**SUPPRESSION, "state": "suspended"},
        {**SUPPRESSION, "reviewReason": "review_required"},
        {**SUPPRESSION, "guardrailsVersion": "rbac:1"},
    ],
}


SHA_SCOPE = "a" * 64
SHA_PREVIEW = "b" * 64
SUPPRESSION_PREVIEW_DAY: Json = {
    "day": "2026-11-19",
    "matched": 24,
    "byDisposition": [{"disposition": "new", "count": 24}],
}
SUPPRESSION_PREVIEW: Json = {
    "since": "2026-10-21T09:00:00Z",
    "until": "2026-11-20T09:00:00Z",
    "rowsScanned": 720,
    "truncated": False,
    "matched": 24,
    "maxPerDay": 24,
    "days": [SUPPRESSION_PREVIEW_DAY],
    "canariesSkipped": 0,
    "uncheckedKeys": ["category"],
    "signalIds": [UUID_A],
    "approvalSteps": ["peer"],
    "refusals": [],
    "previewSha256": SHA_PREVIEW,
}
SUPPRESSION_APPROVAL: Json = {
    "revision": 1,
    "step": "peer",
    "approverId": "rkeller",
    "decision": "approve",
    "note": "",
    "decidedAt": "2026-11-20T09:00:00Z",
}
SUPPRESSION_REVISION: Json = {
    "revision": 1,
    "scopeSha256": SHA_SCOPE,
    "previewSha256": SHA_PREVIEW,
    "expiresAt": "2026-11-27T09:00:00Z",
    "guardrailsVersion": "detection:1",
    "requestedBy": "avogel",
    "requestedAt": "2026-11-20T08:00:00Z",
    "approvalSteps": ["peer"],
    "preview": SUPPRESSION_PREVIEW,
}
SUPPRESSION_MATCH_DAY: Json = {
    "day": "2026-11-20",
    "suppressed": 24,
    "downgraded": 0,
    "joinedOpenCase": 1,
    "canaryNotSuppressed": 0,
    "firstMatchAt": "2026-11-20T00:05:00Z",
    "lastMatchAt": "2026-11-20T23:05:00Z",
    "digestSha256": SHA_SCOPE,
    "notedAt": "2026-11-21T00:01:00Z",
}
SUPPRESSION_DETAIL: Json = {
    "suppression": SUPPRESSION,
    "pendingRevision": None,
    "revisions": [SUPPRESSION_REVISION],
    "approvals": [SUPPRESSION_APPROVAL],
    "matchDays": [SUPPRESSION_MATCH_DAY],
    "matchCount": 25,
}
SUPPRESSION_MATCH_RECORD: Json = {
    "id": 1,
    "suppressionId": "SUP-1",
    "revision": 1,
    "signalId": UUID_A,
    "sourceId": "fortianalyzer",
    "kind": "alert",
    "severity": "medium",
    "observedAt": "2026-11-20T10:00:00Z",
    "matchedAt": "2026-11-20T10:00:01Z",
    "entityIds": ["ip:198.51.100.110", "device:prt-zh-01"],
    "classification": "confidential",
    "outcome": "suppressed",
    "ticketId": None,
    "flagged": False,
}
SUPPRESSION_DECISION: Json = {
    "revision": 1,
    "step": "peer",
    "decision": "approve",
    "scopeSha256": SHA_SCOPE,
    "previewSha256": SHA_PREVIEW,
    "note": "",
}
SUPPRESSION_EVIDENCE_ITEM: Json = {
    "id": "SUP-1",
    "ticketId": "SEC-PRB-48990",
    "state": "active",
    "createdBy": "avogel",
    "createdAt": "2026-11-20T08:00:00Z",
    "sourceId": "fortianalyzer",
    "width": "entities",
    "outcome": "suppress",
    "entityCount": 2,
    "startsAt": "2026-11-20T09:00:00Z",
    "expiresAt": "2026-11-27T09:00:00Z",
    "renewals": 0,
    "guardrailsVersion": "detection:1",
    "approvals": [SUPPRESSION_APPROVAL],
    "reviewCount": 0,
    "suppressed": 24,
    "downgraded": 0,
    "joinedOpenCase": 1,
    "canaryNotSuppressed": 0,
}
SUPPRESSION_EVIDENCE: Json = {
    "since": "2026-11-01T00:00:00Z",
    "until": "2026-12-01T00:00:00Z",
    "generatedAt": "2026-12-01T08:00:00Z",
    "items": [SUPPRESSION_EVIDENCE_ITEM],
    "truncated": False,
    "reportSha256": SHA_SCOPE,
}
SUPPRESSION_CONTEXT_ITEM: Json = {
    "suppressionId": "SUP-1",
    "state": "suspended",
    "entityId": "ip:198.51.100.110",
    "count": 24,
    "lastMatchedAt": "2026-11-21T08:00:04Z",
}
SUPPRESSION_CONTEXT: Json = {
    "ticketId": "SEC-INC-48270",
    "since": "2026-10-22T09:00:00Z",
    "until": "2026-11-21T09:00:00Z",
    "items": [SUPPRESSION_CONTEXT_ITEM],
    "truncated": False,
}
INBOX_SUPPRESSION_FACTS: Json = {
    "suppressionId": "SUP-1",
    "revision": 1,
    "sourceId": "fortianalyzer",
    "width": "entities",
    "outcome": "suppress",
    "entityCount": 2,
    "days": 7,
    "renewal": False,
    "scopeSha256": SHA_SCOPE,
    "previewSha256": SHA_PREVIEW,
    "previewMatched": 168,
}
INBOX_SUPPRESSION: Json = {
    "subjectType": "suppression",
    "subjectId": "SUP-1:1",
    "ticketId": "SEC-PRB-48990",
    "ticketType": "problem",
    "title": "Printer discovery of PRT-ZH-01 reported as a port scan",
    "requestedBy": "avogel",
    "requesterName": "A. Vogel",
    "requestedAt": "2026-11-20T08:00:00Z",
    "suppression": INBOX_SUPPRESSION_FACTS,
    "step": 1,
    "stepsTotal": 1,
    "steps": [{"step": 1, "label": "suppression_peer", "status": "pending"}],
    "rule": "suppression",
}
VALID[inbox.ApprovalInboxItem].append(INBOX_SUPPRESSION)
INVALID[inbox.ApprovalInboxItem] += [
    {**INBOX_SUPPRESSION, "approvalId": UUID_B},
    _without(INBOX_SUPPRESSION, "suppression"),
    {**INBOX_RUN, "suppression": INBOX_SUPPRESSION_FACTS},
]
VALID[inbox.ApprovalInboxSuppression] = [
    INBOX_SUPPRESSION_FACTS,
    {**INBOX_SUPPRESSION_FACTS, "revision": 2, "renewal": True, "width": "source_rule"},
]
INVALID[inbox.ApprovalInboxSuppression] = [
    {**INBOX_SUPPRESSION_FACTS, "days": 91},
    {**INBOX_SUPPRESSION_FACTS, "width": "everything"},
    {**INBOX_SUPPRESSION_FACTS, "scopeSha256": "abc"},
]
VALID |= {
    suppressions.SuppressionPreviewRequest: [
        {"scope": SUPPRESSION_SCOPE},
        {
            "ticketId": "SEC-PRB-48990",
            "scope": SUPPRESSION_SCOPE,
            "outcome": "downgrade",
            "expiresAt": "2026-11-27T09:00:00Z",
        },
    ],
    suppressions.SuppressionPreviewCount: [{"disposition": "correlated", "count": 1}],
    suppressions.SuppressionPreviewDay: [
        SUPPRESSION_PREVIEW_DAY,
        {"day": "2026-11-18", "matched": 0},
    ],
    suppressions.SuppressionPreview: [
        SUPPRESSION_PREVIEW,
        {**SUPPRESSION_PREVIEW, "matched": 0, "maxPerDay": 0, "days": [], "signalIds": []},
    ],
    suppressions.SuppressionQuery: [{}, {"ticketId": "SEC-PRB-48990", "state": "active"}],
    suppressions.SuppressionApprovalView: [SUPPRESSION_APPROVAL],
    suppressions.SuppressionRevisionView: [
        SUPPRESSION_REVISION,
        {**SUPPRESSION_REVISION, "preview": None, "previewSha256": None},
    ],
    suppressions.SuppressionMatchDay: [SUPPRESSION_MATCH_DAY],
    suppressions.SuppressionDetail: [
        SUPPRESSION_DETAIL,
        {**SUPPRESSION_DETAIL, "pendingRevision": 2},
    ],
    suppressions.SuppressionMatchQuery: [{}, {"outcome": "joined_open_case", "limit": 10}],
    suppressions.SuppressionMatchRecord: [
        SUPPRESSION_MATCH_RECORD,
        {**SUPPRESSION_MATCH_RECORD, "signalId": None, "flagged": True},
    ],
    suppressions.SuppressionDecision: [
        SUPPRESSION_DECISION,
        {**SUPPRESSION_DECISION, "step": "soc_lead", "decision": "reject", "note": "Too wide."},
    ],
    suppressions.SuppressionRenew: [{"expiresAt": "2026-12-04T09:00:00Z"}],
    suppressions.SuppressionEnd: [{"reason": "The printer discovery was switched off today."}],
    suppressions.SuppressionWithdraw: [{}, {"note": "Asked for the wrong entities."}],
    suppressions.SuppressionReview: [
        {"decision": "resume", "note": "The high alert was the patch run, not the printer."},
        {"decision": "end", "note": "Credential theft on the print server: no more hiding."},
    ],
    suppressions.SuppressionSuspendAll: [
        {"reason": "Major incident: every suppression stops."},
        {"reason": "Major incident: every suppression stops.", "dryRun": True},
    ],
    suppressions.SuppressionSuspendAllResult: [
        {"suspendedIds": ["SUP-1", "SUP-2"]},
        {},
        {"suspendedIds": ["SUP-1"], "dryRun": True},
    ],
    suppressions.SuppressionContextQuery: [{"ticketId": "SEC-INC-48270"}],
    suppressions.SuppressionContextItem: [SUPPRESSION_CONTEXT_ITEM],
    suppressions.SuppressionContext: [
        SUPPRESSION_CONTEXT,
        {**SUPPRESSION_CONTEXT, "items": [], "truncated": True},
    ],
    suppressions.SuppressionFlag: [{"note": "This sweep came from a host that is not ours."}],
    suppressions.SuppressionEvidenceQuery: [
        {"since": "2026-11-01T00:00:00Z", "until": "2026-12-01T00:00:00Z"}
    ],
    suppressions.SuppressionEvidenceItem: [
        SUPPRESSION_EVIDENCE_ITEM,
        {
            **SUPPRESSION_EVIDENCE_ITEM,
            "state": "ended",
            "endedBy": "kzimmermann",
            "endedAt": "2026-11-22T09:00:00Z",
        },
    ],
    suppressions.SuppressionEvidence: [SUPPRESSION_EVIDENCE, {**SUPPRESSION_EVIDENCE, "items": []}],
}
INVALID |= {
    suppressions.SuppressionPreviewRequest: [{}, {"scope": SUPPRESSION_SCOPE, "outcome": "drop"}],
    suppressions.SuppressionPreviewCount: [{"disposition": "hidden", "count": 1}],
    suppressions.SuppressionPreviewDay: [{"day": "2026-11-18", "matched": -1}],
    suppressions.SuppressionPreview: [
        {**SUPPRESSION_PREVIEW, "matched": 25},
        {**SUPPRESSION_PREVIEW, "until": "2026-10-20T09:00:00Z"},
        {**SUPPRESSION_PREVIEW, "signalIds": [UUID_A] * 51},
        {**SUPPRESSION_PREVIEW, "uncheckedKeys": ["payload"]},
    ],
    suppressions.SuppressionQuery: [{"state": "hidden"}, {"limit": 0}],
    suppressions.SuppressionApprovalView: [_without(SUPPRESSION_APPROVAL, "decision")],
    suppressions.SuppressionRevisionView: [{**SUPPRESSION_REVISION, "approvalSteps": []}],
    suppressions.SuppressionMatchDay: [_without(SUPPRESSION_MATCH_DAY, "digestSha256")],
    suppressions.SuppressionDetail: [{**SUPPRESSION_DETAIL, "revisions": []}],
    suppressions.SuppressionMatchQuery: [{"outcome": "deleted"}],
    suppressions.SuppressionMatchRecord: [{**SUPPRESSION_MATCH_RECORD, "outcome": "dropped"}],
    suppressions.SuppressionDecision: [
        _without(SUPPRESSION_DECISION, "scopeSha256"),
        {**SUPPRESSION_DECISION, "step": "approver"},
        {**SUPPRESSION_DECISION, "note": "line\nbreak"},
    ],
    suppressions.SuppressionRenew: [{}],
    suppressions.SuppressionEnd: [{"reason": "short"}],
    suppressions.SuppressionWithdraw: [{"note": "x" * 501}],
    suppressions.SuppressionReview: [
        {"decision": "resume"},
        {"decision": "resume", "note": "ok"},
        {"decision": "extend", "note": "Extend it by a month please."},
    ],
    suppressions.SuppressionSuspendAll: [{}, {"dryRun": True}],
    suppressions.SuppressionSuspendAllResult: [{"suspendedIds": ["SEC-INC-1"]}],
    suppressions.SuppressionContextQuery: [{}, {"ticketId": "SUP-1"}],
    suppressions.SuppressionContextItem: [
        {**SUPPRESSION_CONTEXT_ITEM, "count": 0},
        {**SUPPRESSION_CONTEXT_ITEM, "entityId": "printer"},
    ],
    suppressions.SuppressionContext: [
        {**SUPPRESSION_CONTEXT, "items": [SUPPRESSION_CONTEXT_ITEM] * 201},
        _without(SUPPRESSION_CONTEXT, "since"),
    ],
    suppressions.SuppressionFlag: [{}],
    suppressions.SuppressionEvidenceQuery: [
        {"since": "2026-12-01T00:00:00Z", "until": "2026-11-01T00:00:00Z"}
    ],
    suppressions.SuppressionEvidenceItem: [{**SUPPRESSION_EVIDENCE_ITEM, "width": "all"}],
    suppressions.SuppressionEvidence: [_without(SUPPRESSION_EVIDENCE, "reportSha256")],
}


VALID |= CTI_VALID
INVALID |= CTI_INVALID
VALID[ticket_details.AdvisoryApplicability].append({**APPLICABILITY, "source": ADVISORY_SOURCE})
INVALID[ticket_details.AdvisoryApplicability].append(
    {**APPLICABILITY, "source": {**ADVISORY_SOURCE, "stixId": "report-x"}}
)


BREACH_TICKET: Json = {
    "id": "SEC-PDB-48301",
    "type": "data_breach",
    "title": "Mailbox reachable with stolen session cookies",
    "state": "assessing",
    "priority": "high",
    "classification": "confidential",
    "assignmentGroupId": "dpo-ch",
    "assigneeId": "nmeyer",
    "createdBy": "rkeller",
    "parentId": "SEC-INC-48213",
    "createdAt": T1,
}
VALID[tickets.Ticket].append(BREACH_TICKET)
INVALID[tickets.Ticket].append(_with(BREACH_TICKET, state="in_progress"))
VALID[compliance.DeadlineRule] += [
    {
        "id": "report",
        "name": "Report to the FDPIC (bank target)",
        "offsets": [{"anchor": "discovered", "amount": 72, "unit": "hours"}],
        "kind": "target",
    },
    {
        "id": "subjects",
        "name": "Information of the data subjects (bank target)",
        "offsets": [{"anchor": "discovered", "amount": 144, "unit": "hours"}],
        "kind": "target",
        "satisfiedByNotice": True,
    },
]
INVALID[compliance.DeadlineRule].append(
    {
        "id": "report",
        "name": "Report",
        "offsets": [{"anchor": "discovered", "amount": 72, "unit": "hours"}],
        "kind": "soon",
    }
)
INVALID[compliance.DeadlineRule].append(
    {
        "id": "subjects",
        "name": "Information of the data subjects",
        "offsets": [{"anchor": "discovered", "amount": 144, "unit": "hours"}],
        "satisfiedByNotice": "sent",
    }
)
VALID[compliance.Submission].append(
    _with(SUBMISSION, delayReason="The processor reported the exfiltration on day four.")
)
INVALID[compliance.Submission].append(_with(SUBMISSION, delayReason=""))
VALID[compliance.SubmissionCreate].append(
    {
        "ruleId": "notification",
        "submittedAt": T2,
        "authorityReference": "CNPD-2026-0815",
        "delayReason": "The processor reported the exfiltration on day four.",
    }
)
VALID[compliance.ComputedDeadline].append({"ruleId": "report", "dueAt": T2, "kind": "target"})
INVALID[compliance.ComputedDeadline].append({"ruleId": "report", "dueAt": T2, "kind": "x"})

SHA_ASSESSMENT = "a3" * 32
SHA_DRAFT = "b4" * 32
SHA_NOTICE = "c5" * 32
APPROX_350: Json = {"min": 300, "max": 400, "estimate": True}
BREACH_CONTENT: Json = {
    "breachTypes": ["confidentiality"],
    "occurredFrom": T0,
    "occurredTo": T2,
    "dataCategories": ["contact", "account_financial", "credentials"],
    "subjectCategories": ["counterparties", "employees"],
    "subjectsApprox": APPROX_350,
    "recordsApprox": {"min": 1200, "max": 1200, "estimate": True},
    "subjectJurisdictions": ["CH"],
    "dataProtected": "none",
    "consequencesMd": "Follow-up phishing and invoice fraud against the people concerned.",
    "likelyHarms": ["phishing_follow_up", "fraud"],
    "measuresMd": "Sessions revoked, password reset, mailbox rules reviewed.",
    "likelihood": "high",
    "severity": "medium",
    "riskRating": "high",
    "subjectInformationNeeded": "yes",
    "rationaleMd": "Invoices with IBANs were readable; invoice fraud is likely.",
}
BREACH_SIGN_OFF: Json = {
    "revision": 2,
    "sha256": SHA_ASSESSMENT,
    "status": "approved",
    "requestedBy": "nmeyer",
    "requestedAt": T2,
    "decidedBy": "ebaumann",
    "decidedAt": T2,
    "note": "Signed off; the risk rating is high.",
}
BREACH_ASSESSMENT: Json = {
    "ticketId": "SEC-PDB-48301",
    "controllerId": "example-privatbank-ag",
    "revision": 2,
    "sha256": SHA_ASSESSMENT,
    "content": BREACH_CONTENT,
    "assessedBy": "nmeyer",
    "assessedAt": T2,
    "suggestedRating": "high",
    "suggestionInputs": ["matrix_high_medium", "floor_credentials"],
    "suggestedDataCategories": ["credentials", "contact"],
    "signOff": BREACH_SIGN_OFF,
}
BREACH_DRAFT: Json = {
    "id": UUID_A,
    "ticketId": "SEC-PDB-48301",
    "regimeId": "fadp-art24",
    "ruleId": "report",
    "textMd": "Type: confidentiality. About 350 persons, contact and account data.",
    "sha256": SHA_DRAFT,
    "cidRemoved": True,
    "assessmentRevision": 2,
    "authorId": "nmeyer",
    "createdAt": T2,
    "status": "pending",
}
NOTICE_SECTIONS: list[JsonValue] = [
    {"section": "breach_type", "textMd": "Someone could read invoices sent to us."},
    {"section": "consequences", "textMd": "You may receive fake invoices."},
    {"section": "measures", "textMd": "We closed the access. Check payment requests."},
    {"section": "contact", "textMd": "Write to dpo@privatbank.example."},
]
NOTICE_SENT: Json = {
    "channel": "letter",
    "recipientCount": 350,
    "sentAt": T2,
    "mailingReference": "MAIL-2026-11-0042",
}
BREACH_NOTICE: Json = {
    "id": UUID_B,
    "ticketId": "SEC-PDB-48301",
    "templateId": "letter-default",
    "sections": NOTICE_SECTIONS,
    "sha256": SHA_NOTICE,
    "assessmentRevision": 2,
    "authorId": "nmeyer",
    "createdAt": T2,
    "status": "approved",
    "decidedBy": "ebaumann",
    "decidedAt": T2,
    "sent": NOTICE_SENT,
    "confirmedBy": "nmeyer",
}
BREACH_OBLIGATION: Json = {
    "regimeId": "fadp-art24",
    "status": "applies",
    "deadlines": [{"ruleId": "report", "kind": "target", "dueAt": T2, "metAt": T2, "late": False}],
    "submissions": [
        {"ruleId": "report", "submittedAt": T2, "authorityReference": "FDPIC-DB-2026-1107"}
    ],
}
BREACH_EXPORT: Json = {
    "ticketId": "SEC-PDB-48301",
    "controllerId": "example-privatbank-ag",
    "state": "closed",
    "classification": "confidential",
    "discoveredAt": T1,
    "createdAt": T1,
    "closedAt": T2,
    "breachTypes": ["confidentiality"],
    "dataCategories": ["contact", "account_financial", "credentials"],
    "subjectCategories": ["counterparties"],
    "subjectsApprox": APPROX_350,
    "recordsApprox": APPROX_350,
    "riskRating": "high",
    "rationaleMd": "Invoices with IBANs were readable.",
    "signedOffBy": "ebaumann",
    "signedOffAt": T2,
    "obligations": [BREACH_OBLIGATION],
    "notices": [NOTICE_SENT],
    "documentationComplete": True,
}
BREACH_ENTRY: Json = {
    **BREACH_EXPORT,
    "title": "Mailbox reachable with stolen session cookies",
    "parentId": "SEC-INC-48213",
}
BREACH_FLOOR: Json = {
    "id": "client_identifying",
    "categories": ["client_identifying"],
    "severity": "high",
    "why": "client_identifying (bank client confidentiality), in the demo data (PD2)",
}
BREACH_SECTION: Json = {
    "section": "breach_type",
    "heading": "What happened",
    "guidance": "Plain language.",
}
BREACH_TEMPLATE: Json = {
    "id": "letter",
    "name": "Letter to the persons concerned",
    "sections": [
        BREACH_SECTION,
        {"section": "consequences", "heading": "What this may mean", "guidance": "Harms."},
        {"section": "measures", "heading": "What we have done", "guidance": "Measures."},
        {"section": "contact", "heading": "Who to contact", "guidance": "The DPO."},
    ],
}
BREACH_VOCABULARIES: Json = {
    "validated": False,
    "controllers": [
        {
            "id": "example-privatbank-ag",
            "name": "Example Privatbank AG",
            "jurisdiction": "CH",
            "dpoTeamId": "dpo-ch",
        },
        {
            "id": "eu-subsidiary",
            "name": "Example Privatbank (Europe) S.A.",
            "jurisdiction": "LU",
            "dpoTeamId": "dpo-eu",
        },
    ],
    "dataCategories": [
        {"id": "contact", "label": "Contact data", "sensitive": False, "clientIdentifying": False},
        {
            "id": "client_identifying",
            "label": "Client-identifying data (CID)",
            "sensitive": False,
            "clientIdentifying": True,
        },
        {"id": "health", "label": "Health data", "sensitive": True, "clientIdentifying": False},
    ],
    "subjectCategories": [{"id": "clients", "label": "Clients"}],
    "likelyHarms": [{"id": "fraud", "label": "Fraud"}],
    "ratingFloors": [BREACH_FLOOR],
    "noticeTemplates": [BREACH_TEMPLATE],
    "retentionYears": 10,
}
SHA_DISCOVERY = "c5" * 32
T_EARLIER = "2026-10-27T06:55:00Z"
BREACH_DISCOVERY_REQUEST: Json = {
    "id": "6f1c2a90-5b7e-4d3a-9c21-0e8f4b7a1d55",
    "previousAt": T0,
    "discoveredAt": T_EARLIER,
    "reason": "The processor's first mail arrived earlier than noted.",
    "sha256": SHA_DISCOVERY,
    "status": "approved",
    "requestedBy": "nmeyer",
    "requestedAt": T1,
    "decidedBy": "ebaumann",
    "decidedAt": T2,
    "note": "Checked against the processor's mail.",
}
BREACH_DISCOVERY_CORRECTION: Json = {
    "previousAt": T0,
    "correctedAt": T_EARLIER,
    "reason": "The processor's first mail arrived earlier than noted.",
    "requestedBy": "nmeyer",
    "approvedBy": "ebaumann",
    "appliedAt": T2,
}
BREACH_DELAY_REASON: Json = {
    "id": "3d2c1b0a-9f8e-4d7c-8b6a-5f4e3d2c1b0a",
    "dueAt": T1,
    "reason": "The awareness was established earlier only after the processor's log came in.",
    "sha256": "d4" * 32,
    "givenBy": "nmeyer",
    "givenAt": T2,
    "correctedAt": T_EARLIER,
}
BREACH_LATE_SUBMISSION: Json = {
    "submissionId": UUID_C,
    "regimeId": "gdpr-art33",
    "ruleId": "notification",
    "submittedAt": T2,
    "dueAt": T1,
    "late": True,
    "reasonMissing": False,
    "reasons": [BREACH_DELAY_REASON],
}
BREACH_DISCOVERY: Json = {
    "ticketId": "SEC-PDB-48301",
    "discoveredAt": T_EARLIER,
    "discoveredRationale": "The analyst confirmed mailbox access with the stolen cookies.",
    "corrections": [BREACH_DISCOVERY_CORRECTION],
    "requests": [BREACH_DISCOVERY_REQUEST],
    "lateSubmissions": [BREACH_LATE_SUBMISSION],
}
VALID |= {
    breaches.BreachController: [
        {
            "id": "example-privatbank-ag",
            "name": "Example Privatbank AG",
            "jurisdiction": "CH",
            "dpoTeamId": "dpo-ch",
        },
        {
            "id": "eu-subsidiary",
            "name": "EU subsidiary",
            "jurisdiction": "LU",
            "dpoTeamId": "dpo-eu",
        },
    ],
    breaches.BreachCreate: [
        {
            "controllerId": "example-privatbank-ag",
            "parentId": "SEC-INC-48213",
            "title": "Mailbox reachable with stolen session cookies",
            "discoveredAt": T1,
            "discoveredRationale": "The stealer's log shows the mail session was taken.",
        },
        {
            "controllerId": "example-privatbank-ag",
            "title": "Statement mailed to the wrong client",
            "discoveredAt": T1,
            "discoveredRationale": "The recipient called the branch.",
            "classification": "cid",
            "priority": "medium",
        },
    ],
    breaches.BreachDiscoveredCorrection: [
        {"discoveredAt": T0, "reason": "The processor's first mail arrived earlier than noted."}
    ],
    breaches.ApproximateCount: [APPROX_350, {"min": 1, "max": 1, "estimate": False}],
    breaches.ProcessorReport: [{"name": "Managed print provider", "notifiedAt": T1}],
    breaches.BreachAssessmentContent: [
        BREACH_CONTENT,
        {"rationaleMd": "First notes: scope still unknown."},
        {
            **BREACH_CONTENT,
            "subjectInformationNeeded": "dispensed",
            "subjectInformationGround": "encrypted",
            "dataProtected": "encrypted_key_safe",
        },
    ],
    breaches.BreachAssessmentUpdate: [
        {"baseRevision": 1, "content": BREACH_CONTENT},
        {"baseRevision": 0, "content": {"rationaleMd": "First notes."}},
    ],
    breaches.BreachSignOff: [
        BREACH_SIGN_OFF,
        {
            "revision": 1,
            "sha256": SHA_ASSESSMENT,
            "status": "pending",
            "requestedBy": "nmeyer",
            "requestedAt": T2,
        },
    ],
    breaches.BreachAssessment: [BREACH_ASSESSMENT, _without(BREACH_ASSESSMENT, "signOff")],
    breaches.BreachSignOffRequest: [{"revision": 2, "sha256": SHA_ASSESSMENT}],
    breaches.BreachDecision: [
        {"decision": "approve", "sha256": SHA_ASSESSMENT},
        {"decision": "reject", "sha256": SHA_DRAFT, "note": "The counts are missing."},
    ],
    breaches.BreachDraftCreate: [
        {"regimeId": "fadp-art24", "ruleId": "report", "textMd": "Type: confidentiality."}
    ],
    breaches.BreachDraft: [
        BREACH_DRAFT,
        {**BREACH_DRAFT, "status": "approved", "decidedBy": "ebaumann", "decidedAt": T2},
    ],
    breaches.BreachNoticeSectionText: [{"section": "contact", "textMd": "Call the branch."}],
    breaches.BreachNoticeCreate: [
        {"templateId": "letter-default", "sections": NOTICE_SECTIONS},
        {"templateId": "letter-default", "sections": NOTICE_SECTIONS[:2]},
    ],
    breaches.BreachNoticeSent: [NOTICE_SENT],
    breaches.BreachNotice: [
        BREACH_NOTICE,
        {
            **_without(_without(BREACH_NOTICE, "sent"), "confirmedBy"),
            "status": "pending",
            "decidedBy": None,
            "decidedAt": None,
        },
    ],
    breaches.BreachDeadlineSummary: [
        {"ruleId": "notification", "kind": "statutory", "dueAt": T2, "metAt": T2},
        {
            "ruleId": "notification",
            "kind": "statutory",
            "dueAt": T1,
            "metAt": T2,
            "late": True,
            "delayReason": "The processor reported late.",
        },
        {
            "ruleId": "notification",
            "kind": "statutory",
            "dueAt": T1,
            "metAt": T2,
            "late": True,
            "delayReasonMissing": True,
        },
    ],
    breaches.BreachSubmissionSummary: [
        {"ruleId": "report", "submittedAt": T2, "authorityReference": "FDPIC-DB-2026-1107"}
    ],
    breaches.BreachObligationSummary: [
        BREACH_OBLIGATION,
        {"regimeId": "gdpr-art33", "status": "pending"},
    ],
    breaches.BreachRegisterExport: [BREACH_EXPORT],
    breaches.BreachRegisterEntry: [
        BREACH_ENTRY,
        {
            **BREACH_ENTRY,
            "state": "assessing",
            "closedAt": None,
            "riskRating": None,
            "signedOffBy": None,
            "signedOffAt": None,
            "documentationComplete": False,
            "missingParts": ["risk_rating", "measures"],
        },
    ],
    breaches.BreachRegisterQuery: [
        {},
        {"controllerId": "eu-subsidiary", "limit": 20},
        {
            "state": "notifying",
            "regimeId": "gdpr-art33",
            "deadline": "overdue",
            "discoveredFrom": "2026-01-01T00:00:00Z",
            "discoveredTo": "2027-01-01T00:00:00Z",
            "riskRating": "none",
            "reported": False,
        },
        {"deadline": "late", "riskRating": "high", "reported": True},
    ],
    breaches.BreachDiscoveryRequest: [
        BREACH_DISCOVERY_REQUEST,
        {
            **BREACH_DISCOVERY_REQUEST,
            "status": "pending",
            "decidedBy": None,
            "decidedAt": None,
            "note": "",
        },
    ],
    breaches.BreachDiscoveryCorrection: [
        BREACH_DISCOVERY_CORRECTION,
        {**BREACH_DISCOVERY_CORRECTION, "approvedBy": None},
    ],
    breaches.BreachDelayReasonCreate: [
        {
            "submissionId": UUID_C,
            "dueAt": T1,
            "reason": "The awareness was established earlier only after the processor's log.",
        }
    ],
    breaches.BreachDelayReason: [BREACH_DELAY_REASON, {**BREACH_DELAY_REASON, "correctedAt": None}],
    breaches.BreachLateSubmission: [
        BREACH_LATE_SUBMISSION,
        {**BREACH_LATE_SUBMISSION, "reasonMissing": True, "reasons": []},
        {**BREACH_LATE_SUBMISSION, "late": False},
    ],
    breaches.BreachDiscovery: [
        BREACH_DISCOVERY,
        {**BREACH_DISCOVERY, "corrections": [], "requests": [], "lateSubmissions": []},
    ],
    breaches.BreachRegisterExportQuery: [{}, {"format": "csv", "controllerId": "eu-subsidiary"}],
    breaches.BreachVocabularyEntry: [{"id": "phishing_follow_up", "label": "Follow-up phishing"}],
    breaches.BreachDataCategory: [
        {"id": "contact", "label": "Contact data"},
        {"id": "client_identifying", "label": "CID", "clientIdentifying": True},
    ],
    breaches.BreachSubjectCategoryEntry: [{"id": "clients", "label": "Clients"}],
    breaches.BreachRatingFloor: [BREACH_FLOOR, {**BREACH_FLOOR, "why": None}],
    breaches.BreachTemplateSection: [BREACH_SECTION],
    breaches.BreachNoticeTemplate: [BREACH_TEMPLATE],
    breaches.BreachVocabularies: [BREACH_VOCABULARIES],
}
INVALID |= {
    breaches.BreachController: [
        {"id": "elsewhere", "name": "Elsewhere", "jurisdiction": "other", "dpoTeamId": "dpo-x"}
    ],
    breaches.BreachCreate: [
        {
            "controllerId": "example-privatbank-ag",
            "title": "Statement mailed to the wrong client",
            "discoveredAt": T1,
            "discoveredRationale": "The recipient called.",
            "classification": "internal",
        },
        {
            "controllerId": "example-privatbank-ag",
            "parentId": "SEC-PDB-48301",
            "title": "A breach of a breach",
            "discoveredAt": T1,
            "discoveredRationale": "Never.",
        },
        {
            "controllerId": "example-privatbank-ag",
            "title": "Two\nlines",
            "discoveredAt": T1,
            "discoveredRationale": "Never.",
        },
    ],
    breaches.BreachDiscoveredCorrection: [{"discoveredAt": T0, "reason": "too short"}],
    breaches.ApproximateCount: [{"min": 5, "max": 1}, {"min": -1, "max": 1}],
    breaches.ProcessorReport: [{"name": "", "notifiedAt": T1}],
    breaches.BreachAssessmentContent: [
        {},
        {**BREACH_CONTENT, "subjectInformationNeeded": "dispensed"},
        {**BREACH_CONTENT, "subjectInformationGround": "encrypted"},
        {**BREACH_CONTENT, "occurredFrom": T2, "occurredTo": T0},
        {**BREACH_CONTENT, "breachTypes": ["confidentiality", "confidentiality"]},
        {**BREACH_CONTENT, "subjectJurisdictions": ["US"]},
        {**BREACH_CONTENT, "recipients": ["someone@privatbank.example"]},
    ],
    breaches.BreachAssessmentUpdate: [{"baseRevision": -1, "content": BREACH_CONTENT}],
    breaches.BreachSignOff: [
        {**BREACH_SIGN_OFF, "decidedBy": None},
        {**BREACH_SIGN_OFF, "decidedBy": "nmeyer"},
    ],
    breaches.BreachAssessment: [
        {**BREACH_ASSESSMENT, "ticketId": "SEC-INC-48213"},
        {**BREACH_ASSESSMENT, "revision": 0},
    ],
    breaches.BreachSignOffRequest: [{"revision": 2, "sha256": "x"}],
    breaches.BreachDecision: [{"decision": "approve"}],
    breaches.BreachDraftCreate: [{"regimeId": "fadp-art24", "ruleId": "report", "textMd": ""}],
    breaches.BreachDraft: [
        {**BREACH_DRAFT, "status": "approved", "decidedBy": "nmeyer", "decidedAt": T2},
        {**BREACH_DRAFT, "status": "approved"},
    ],
    breaches.BreachNoticeSectionText: [{"section": "greeting", "textMd": "Hello."}],
    breaches.BreachNoticeCreate: [
        {"templateId": "letter-default", "sections": [NOTICE_SECTIONS[0], NOTICE_SECTIONS[0]]},
        {"templateId": "letter-default", "sections": []},
    ],
    breaches.BreachNoticeSent: [
        {**NOTICE_SENT, "recipientCount": 0},
        {**NOTICE_SENT, "recipients": ["someone@privatbank.example"]},
    ],
    breaches.BreachNotice: [
        {**BREACH_NOTICE, "confirmedBy": None},
        {**BREACH_NOTICE, "status": "pending", "decidedBy": None, "decidedAt": None},
        {**BREACH_NOTICE, "decidedBy": "nmeyer"},
    ],
    breaches.BreachDeadlineSummary: [
        {"ruleId": "notification", "kind": "soon"},
        {"ruleId": "notification", "kind": "statutory", "delayReasonMissing": True},
    ],
    breaches.BreachSubmissionSummary: [
        {"ruleId": "report", "submittedAt": T2, "authorityReference": ""}
    ],
    breaches.BreachObligationSummary: [{"regimeId": "gdpr-art33", "status": "maybe"}],
    breaches.BreachRegisterExport: [
        {**BREACH_EXPORT, "signedOffBy": None},
        _without(BREACH_EXPORT, "documentationComplete"),
    ],
    breaches.BreachRegisterEntry: [
        {**BREACH_ENTRY, "missingParts": ["measures"]},
        {**BREACH_ENTRY, "documentationComplete": False},
    ],
    breaches.BreachRegisterQuery: [
        {"limit": 0},
        {"state": "in_progress"},
        {"deadline": "missed"},
        {"riskRating": "medium"},
        {"discoveredFrom": T2, "discoveredTo": T0},
        {"discoveredFrom": "2026-10-27T07:42:00"},
    ],
    breaches.BreachDiscoveryRequest: [
        {**BREACH_DISCOVERY_REQUEST, "discoveredAt": T1},
        {**BREACH_DISCOVERY_REQUEST, "decidedBy": "nmeyer"},
        {**BREACH_DISCOVERY_REQUEST, "status": "pending"},
        {**BREACH_DISCOVERY_REQUEST, "status": "rejected", "decidedBy": None},
    ],
    breaches.BreachDiscoveryCorrection: [
        {**BREACH_DISCOVERY_CORRECTION, "approvedBy": "nmeyer"},
        {**BREACH_DISCOVERY_CORRECTION, "reason": ""},
    ],
    breaches.BreachDelayReasonCreate: [
        {"submissionId": UUID_C, "dueAt": T1, "reason": "Too short."},
        {"submissionId": UUID_C, "dueAt": "2026-10-27T08:05:00", "reason": "x" * 30},
    ],
    breaches.BreachDelayReason: [
        {**BREACH_DELAY_REASON, "reason": ""},
        {**BREACH_DELAY_REASON, "sha256": "x"},
    ],
    breaches.BreachLateSubmission: [
        {**BREACH_LATE_SUBMISSION, "late": False, "reasonMissing": True},
    ],
    breaches.BreachDiscovery: [
        {**BREACH_DISCOVERY, "ticketId": "SEC-INC-48213"},
        _without(BREACH_DISCOVERY, "discoveredRationale"),
    ],
    breaches.BreachRegisterExportQuery: [{"format": "xlsx"}],
    breaches.BreachVocabularyEntry: [{"id": "Fraud", "label": "Fraud"}],
    breaches.BreachDataCategory: [{"id": "contact", "label": ""}],
    breaches.BreachSubjectCategoryEntry: [{"id": "neighbours", "label": "Neighbours"}],
    breaches.BreachRatingFloor: [{**BREACH_FLOOR, "categories": []}],
    breaches.BreachTemplateSection: [{"section": "greeting", "heading": "Hi", "guidance": "x"}],
    breaches.BreachNoticeTemplate: [{**BREACH_TEMPLATE, "name": ""}],
    breaches.BreachVocabularies: [
        {**BREACH_VOCABULARIES, "controllers": []},
        {**BREACH_VOCABULARIES, "retentionYears": 0},
    ],
}
OPERATION_RESPONSES |= {
    "createBreach": BREACH_TICKET,
    "correctBreachDiscoveredAt": {
        **BREACH_DISCOVERY,
        "discoveredAt": T0,
        "corrections": [],
        "requests": [
            {
                **BREACH_DISCOVERY_REQUEST,
                "status": "pending",
                "decidedBy": None,
                "decidedAt": None,
                "note": "",
            }
        ],
    },
    "exportBreachRegister": json.dumps(BREACH_EXPORT, separators=(",", ":")) + "\n",
}

VALID[breaches.BreachDiscovery].append(
    {
        **BREACH_DISCOVERY,
        "discoveredRationale": "[CID masked]",
        "corrections": [{**BREACH_DISCOVERY_CORRECTION, "reason": "[CID masked]"}],
        "requests": [{**BREACH_DISCOVERY_REQUEST, "reason": "[CID masked]"}],
        "lateSubmissions": [
            {
                **BREACH_LATE_SUBMISSION,
                "reasons": [{**BREACH_DELAY_REASON, "reason": "[CID masked]"}],
            }
        ],
        "maskedFields": [
            "discoveredRationale",
            "corrections.reason",
            "requests.reason",
            "lateSubmissions.reasons.reason",
        ],
    }
)
INVALID[breaches.BreachDiscovery] += [
    {
        **BREACH_DISCOVERY,
        "lateSubmissions": [{**BREACH_LATE_SUBMISSION, "reasons": []}],
        "maskedFields": ["lateSubmissions.reasons.reason"],
    },
    {**BREACH_DISCOVERY, "corrections": [], "maskedFields": ["corrections.reason"]},
    {**BREACH_DISCOVERY, "requests": [], "maskedFields": ["requests.reason"]},
    {**BREACH_DISCOVERY, "maskedFields": ["reason"]},
]
VALID[breaches.BreachAssessment].append(
    {
        **BREACH_ASSESSMENT,
        "content": {**BREACH_CONTENT, "rationaleMd": "[CID masked]"},
        "signOff": {**BREACH_SIGN_OFF, "note": "[CID masked]"},
        "maskedFields": ["content.rationaleMd", "signOff.note"],
    }
)
INVALID[breaches.BreachAssessment] += [
    {**_without(BREACH_ASSESSMENT, "signOff"), "maskedFields": ["signOff.note"]},
    {**BREACH_ASSESSMENT, "maskedFields": ["content.rationaleMd", "content.rationaleMd"]},
    {**BREACH_ASSESSMENT, "maskedFields": ["rationaleMd"]},
]
VALID[breaches.BreachDraft].append(
    {**BREACH_DRAFT, "textMd": "[CID masked]", "maskedFields": ["textMd"]}
)
INVALID[breaches.BreachDraft].append({**BREACH_DRAFT, "maskedFields": ["text"]})
VALID[breaches.BreachNotice].append(
    {
        **BREACH_NOTICE,
        "sections": [
            {"section": name, "textMd": "[CID masked]"}
            for name in ("breach_type", "consequences", "measures", "contact")
        ],
        "sent": {**NOTICE_SENT, "mailingReference": "[CID masked]"},
        "maskedFields": ["sections.textMd", "sent.mailingReference"],
    }
)
INVALID[breaches.BreachNotice] += [
    {
        **BREACH_NOTICE,
        "status": "pending",
        "decidedBy": None,
        "decidedAt": None,
        "sent": None,
        "confirmedBy": None,
        "maskedFields": ["sent.mailingReference"],
    },
    {**BREACH_NOTICE, "maskedFields": ["sections.0.textMd"]},
]
VALID[breaches.BreachRegisterEntry].append(
    {
        **BREACH_ENTRY,
        "classification": "cid",
        "title": "[CID masked]",
        "rationaleMd": None,
        "notices": [{**NOTICE_SENT, "mailingReference": "[CID masked]"}],
        "maskedFields": ["title", "rationaleMd", "notices.mailingReference"],
    }
)
INVALID[breaches.BreachRegisterEntry] += [
    {**BREACH_ENTRY, "maskedFields": ["rationaleMd"]},
    {**BREACH_ENTRY, "maskedFields": ["parentId"]},
]
VALID[compliance.ReportingObligation].append(
    {
        **OBLIGATION,
        "assessment": {
            "status": "applies",
            "criteriaMet": ["material"],
            "decidedBy": "rkeller",
            "decidedAt": T1,
            "rationale": "[CID masked]",
        },
        "maskedFields": ["assessment.rationale"],
    }
)
INVALID[compliance.ReportingObligation] += [
    {**OBLIGATION, "maskedFields": ["assessment.rationale", "assessment.rationale"]},
    {**OBLIGATION, "maskedFields": ["rationale"]},
]


INSIDER_TICKET: Json = {
    "id": "SEC-ITP-48401",
    "type": "insider_case",
    "title": "Insider risk case",
    "state": "investigating",
    "priority": "high",
    "classification": "cid",
    "assignmentGroupId": "insider-risk",
    "assigneeId": "pfrei",
    "createdBy": "pfrei",
    "createdAt": T1,
}
VALID[tickets.Ticket].append(INSIDER_TICKET)
INVALID[tickets.Ticket] += [
    _with(INSIDER_TICKET, state="contained"),
    _with(INSIDER_TICKET, title="Client list copied by Demo Employee C"),
    _with(INSIDER_TICKET, parentId="SEC-INC-48198"),
    _with(INSIDER_TICKET, classification="internal"),
    _with(INSIDER_TICKET, id="SEC-INC-48401"),
]
VALID |= INSIDER_VALID
INVALID |= INSIDER_INVALID
OPERATION_RESPONSES |= INSIDER_OPERATIONS


HOLD_BANNER: Json = {"id": "LH-1", "since": T1}
VALID[tickets.TicketLegalHold] = [HOLD_BANNER, {**HOLD_BANNER, "releaseRequested": True}]
INVALID[tickets.TicketLegalHold] = [
    {**HOLD_BANNER, "id": "LH-2026-019"},
    {**HOLD_BANNER, "since": "2026-11-17T10:00:00"},
    {**HOLD_BANNER, "reason": "Litigation expected over the client list."},
]
VALID[tickets.Ticket].append({**INCIDENT, "legalHolds": [HOLD_BANNER]})
INVALID[tickets.Ticket].append({**INCIDENT, "legalHolds": [HOLD_BANNER] * 21})

NO_NOTICE: Json = {
    "subjectInformation": "no",
    "revision": 2,
    "decidedBy": "ebaumann",
    "decidedAt": T1,
}
"""AN-059: a data-subject clock that needs no notice (status ``not_required``)."""
DISPENSED_NOTICE: Json = {**NO_NOTICE, "subjectInformation": "dispensed", "ground": "encrypted"}
VALID[compliance.DeadlineDispensation] = [NO_NOTICE, DISPENSED_NOTICE]
INVALID[compliance.DeadlineDispensation] = [
    {**NO_NOTICE, "subjectInformation": "yes"},
    {**NO_NOTICE, "ground": "encrypted"},
    {**DISPENSED_NOTICE, "ground": None},
    {**NO_NOTICE, "revision": 0},
]
SUBJECTS_NOT_REQUIRED: Json = {
    "ruleId": "subjects",
    "dueAt": T2,
    "kind": "target",
    "notRequired": DISPENSED_NOTICE,
}
VALID[compliance.ComputedDeadline].append(SUBJECTS_NOT_REQUIRED)
INVALID[compliance.ComputedDeadline].append({**SUBJECTS_NOT_REQUIRED, "metAt": T2})
VALID[compliance.DeadlineOverviewItem].append(
    {"ticketId": "SEC-PDB-48301", "regimeId": "fadp-art24", **SUBJECTS_NOT_REQUIRED}
)
INVALID[compliance.DeadlineOverviewItem].append(
    {
        "ticketId": "SEC-PDB-48301",
        "regimeId": "fadp-art24",
        **SUBJECTS_NOT_REQUIRED,
        "notRequired": {**NO_NOTICE, "subjectInformation": "yes"},
    }
)
VALID[breaches.BreachDeadlineSummary].append(
    {"ruleId": "subjects", "kind": "target", "dueAt": T2, "notRequired": NO_NOTICE}
)
INVALID[breaches.BreachDeadlineSummary] += [
    {"ruleId": "subjects", "kind": "target", "dueAt": T1, "late": True, "notRequired": NO_NOTICE},
    {"ruleId": "subjects", "kind": "target", "metAt": T1, "notRequired": NO_NOTICE},
]


MASKED_CID_INCIDENT: Json = {
    **CID_INCIDENT,
    "title": "[CID masked]",
    "descriptionMd": "[CID masked]",
    "maskedFields": ["title", "descriptionMd"],
}
VALID[tickets.Ticket] += [
    MASKED_CID_INCIDENT,
    {**CID_INCIDENT, "cidFields": ["dueAt", "assigneeId", "sla"]},
    {**CID_INCIDENT, "title": "[CID masked]", "maskedFields": []},
]
INVALID[tickets.Ticket] += [
    {**INCIDENT, "maskedFields": ["title"]},
    {**MASKED_CID_INCIDENT, "maskedFields": ["title", "title"]},
    {**MASKED_CID_INCIDENT, "maskedFields": ["id"]},
    {**MASKED_CID_INCIDENT, "maskedFields": ["descriptionHtml"]},
    {**CID_INCIDENT, "cidFields": ["classification"]},
    {**CID_INCIDENT, "cidFields": ["watching"]},
]
FILLED_CID_INCIDENT: Json = {
    **CID_INCIDENT,
    "assigneeId": "skaufmann",
    "requesterId": "rhuber",
    "createdBy": "aweber",
    "parentId": "SEC-INC-48213",
    "updatedAt": T0,
    "closedAt": T1,
    "dueAt": T2,
    "source": "mail-gateway",
    "serviceIds": ["AA-1042"],
    "slaPolicyId": "incident-high",
    "sla": [SLA_CLOCK],
    "tags": ["client-data", "testing"],
    "legalHolds": [HOLD_BANNER],
}
TICKET_TEXT_FIELDS = (tickets.TicketMaskedField.TITLE, tickets.TicketMaskedField.DESCRIPTION_MD)
WITHHELD_LISTS: dict[tickets.TicketMaskedField, JsonValue] = {
    tickets.TicketMaskedField.SERVICE_IDS: [],
    tickets.TicketMaskedField.SLA: [],
    tickets.TicketMaskedField.TAGS: ["testing"],
    tickets.TicketMaskedField.LEGAL_HOLDS: [],
}


def masked_for_field(name: tickets.TicketMaskedField) -> Json:
    """The filled ``cid`` ticket as an uncleared reader gets it with ``name`` in
    ``cidFields`` (AN-085): the free text holds the marker, every other field is withheld
    (``null``, ``[]``; a masked ``tags`` keeps the system tags)."""
    marked = {text.value: "[CID masked]" for text in TICKET_TEXT_FIELDS}
    named = [*TICKET_TEXT_FIELDS, *([] if name in TICKET_TEXT_FIELDS else [name])]
    withheld = {} if name in TICKET_TEXT_FIELDS else {name.value: WITHHELD_LISTS.get(name)}
    return {
        **FILLED_CID_INCIDENT,
        **marked,
        **withheld,
        "cidFields": [name.value],
        "maskedFields": [field.value for field in named],
    }


VALID[tickets.Ticket] += [masked_for_field(name) for name in tickets.TicketMaskedField]
INVALID[tickets.Ticket] += [
    {**masked_for_field(tickets.TicketMaskedField.PRIORITY), "priority": "[CID masked]"},
    {**masked_for_field(tickets.TicketMaskedField.ASSIGNEE_ID), "assigneeId": "[CID masked]"},
    {**masked_for_field(tickets.TicketMaskedField.TAGS), "tags": "[CID masked]"},
]
VALID[context.ContextSection].append(
    {**CONTEXT_SECTION, "message": "[CID masked]", "data": {}, "maskedFields": ["message", "data"]}
)
INVALID[context.ContextSection] += [
    {**CONTEXT_SECTION, "maskedFields": ["data"]},
    {**CONTEXT_SECTION, "data": {}, "maskedFields": ["message", "message"]},
    {**CONTEXT_SECTION, "data": {}, "maskedFields": ["source"]},
]


VALID |= LINT_VALID
INVALID |= LINT_INVALID
OPERATION_RESPONSES |= LINT_OPERATIONS


MASKED_HIT: Json = {
    "kind": "ticket",
    "id": "SEC-INC-48198",
    "title": "[CID masked]",
    "subtitle": "incident · in_progress",
    "maskedFields": ["title"],
}
UNMASKED_HIT_TITLED_LIKE_THE_MARKER: Json = {**MASKED_HIT, "maskedFields": []}
VALID[platform.SearchResult] += [
    MASKED_HIT,
    UNMASKED_HIT_TITLED_LIKE_THE_MARKER,
]
INVALID[platform.SearchResult] += [
    {"kind": "entity", "id": "device:laptop-zh-0412", "title": "x", "maskedFields": ["title"]},
    {**MASKED_HIT, "maskedFields": ["title", "title"]},
    {**MASKED_HIT, "maskedFields": ["subtitle"]},
]
MASKED_MY_REQUEST: Json = {
    **MY_REQUEST,
    "title": "[CID masked]",
    "outcome": "[CID masked]",
    "maskedFields": ["title", "outcome"],
}
VALID[portal.MyRequest].append(MASKED_MY_REQUEST)
INVALID[portal.MyRequest] += [
    {**MASKED_MY_REQUEST, "outcome": None},
    {**MASKED_MY_REQUEST, "maskedFields": ["title", "title"]},
    {**MASKED_MY_REQUEST, "maskedFields": ["reportOutcome"]},
]
MASKED_DATES_MY_REQUEST: Json = {
    **MASKED_MY_REQUEST,
    "updatedAt": None,
    "closedAt": None,
    "maskedFields": ["title", "outcome", "updatedAt", "closedAt"],
}
MASKED_CONFLICTS_MY_REQUEST: Json = {
    **MY_ACCESS_REQUEST,
    "title": "[CID masked]",
    "sodConflicts": [],
    "maskedFields": ["title", "sodConflicts"],
}
VALID[portal.MyRequest] += [MASKED_DATES_MY_REQUEST, MASKED_CONFLICTS_MY_REQUEST]
INVALID[portal.MyRequest] += [
    {**MASKED_DATES_MY_REQUEST, "updatedAt": T0},
    {**MASKED_DATES_MY_REQUEST, "closedAt": T0},
    {**MASKED_CONFLICTS_MY_REQUEST, "sodConflicts": [SOD_CONFLICT]},
    {**MASKED_DATES_MY_REQUEST, "maskedFields": ["createdAt"]},
]
MASKED_RISK_TICKET: Json = {**RISK_TICKET, "priority": None, "maskedFields": ["title", "priority"]}
VALID[ueba.RiskTicket].append(MASKED_RISK_TICKET)
INVALID[ueba.RiskTicket] += [
    {**MASKED_RISK_TICKET, "priority": "high"},
    {**MASKED_RISK_TICKET, "classification": "confidential"},
    {**MASKED_RISK_TICKET, "maskedFields": ["state"]},
]
MASKED_INBOX_ACCESS: Json = {
    **INBOX_ACCESS,
    "title": "[CID masked]",
    "requestedForId": None,
    "requestedForName": None,
    "riskClass": None,
    "entitlement": None,
    "sodConflicts": [],
    "maskedFields": ["title", "requestedForId", "entitlement", "sodConflicts"],
}
VALID[inbox.ApprovalInboxItem] += [
    MASKED_INBOX_ACCESS,
    {**INBOX_RUN, "title": "[CID masked]", "maskedFields": ["title"]},
]
INVALID[inbox.ApprovalInboxItem] += [
    {**MASKED_INBOX_ACCESS, "entitlement": INBOX_ENTITLEMENT},
    {**MASKED_INBOX_ACCESS, "requestedForName": "J. Meier"},
    {**MASKED_INBOX_ACCESS, "sodConflicts": [SOD_CONFLICT]},
    {**MASKED_INBOX_ACCESS, "title": None},
    {**INBOX_RUN, "maskedFields": ["firewallRule"]},
    {**MASKED_INBOX_ACCESS, "maskedFields": ["requesterName"]},
]


MASKED_ACTIVITY_SYSTEM: Json = {
    **ACTIVITY_SYSTEM,
    "textMd": "[CID masked]",
    "entityRef": None,
    "eventRef": None,
    "maskedFields": ["textMd", "entityRef", "eventRef"],
}
MASKED_ACTIVITY_COMMENT: Json = {
    **ACTIVITY_COMMENT,
    "textMd": "[CID masked]",
    "maskedFields": ["textMd", "attachments"],
}
VALID[activity.ActivityEntry] += [
    MASKED_ACTIVITY_SYSTEM,
    MASKED_ACTIVITY_COMMENT,
    {**ACTIVITY_COMMENT, "textMd": "[CID masked]", "maskedFields": []},
]
INVALID[activity.ActivityEntry] += [
    {**MASKED_ACTIVITY_SYSTEM, "entityRef": "user:jmeier"},
    {**MASKED_ACTIVITY_SYSTEM, "eventRef": "evt-0193"},
    {**MASKED_ACTIVITY_SYSTEM, "maskedFields": ["textMd", "attachments"]},
    {**ACTIVITY_COMMENT_WITH_FILES, "maskedFields": ["textMd", "attachments"]},
    {**MASKED_ACTIVITY_SYSTEM, "maskedFields": ["entityRef"]},
    {**MASKED_ACTIVITY_COMMENT, "maskedFields": ["textMd", "textMd"]},
    {**MASKED_ACTIVITY_COMMENT, "maskedFields": ["html"]},
]


DECIDED_WITHOUT_TIME: Json = {"step": 1, "label": "line_manager", "status": "approved"}
"""A decided step without ``decidedAt``: valid only where its item names the time withheld
(AN-105), so the step's own check moved to the item's (``check_steps``)."""
VALID[approvals.ApprovalProgressStep].append(DECIDED_WITHOUT_TIME)
WITHHELD_STEPS_MY_REQUEST: Json = {
    **MY_ACCESS_REQUEST,
    "approvalSteps": [
        DECIDED_WITHOUT_TIME,
        {"step": 2, "label": "service_owner", "status": "pending"},
    ],
    "maskedFields": ["approvalSteps.decidedAt"],
}
VALID[portal.MyRequest].append(WITHHELD_STEPS_MY_REQUEST)
INVALID[portal.MyRequest] += [
    {**WITHHELD_STEPS_MY_REQUEST, "maskedFields": []},
    {**MY_ACCESS_REQUEST, "maskedFields": ["approvalSteps.decidedAt"]},
    {
        **MY_ACCESS_REQUEST,
        "approvalSteps": [{"step": 1, "label": "line_manager", "status": "pending"}],
        "maskedFields": ["approvalSteps.decidedAt"],
    },
]
WITHHELD_INBOX_STEP: Json = {
    **INBOX_STEP_DONE,
    "decidedAt": None,
}
WITHHELD_STEPS_INBOX: Json = {
    **INBOX_ACCESS,
    "steps": [WITHHELD_INBOX_STEP, {"step": 2, "label": "service_owner", "status": "pending"}],
    "maskedFields": ["steps.decidedAt"],
}
VALID[inbox.ApprovalInboxStep].append(WITHHELD_INBOX_STEP)
VALID[inbox.ApprovalInboxItem].append(WITHHELD_STEPS_INBOX)
INVALID[inbox.ApprovalInboxStep].append({**WITHHELD_INBOX_STEP, "approverId": None})
INVALID[inbox.ApprovalInboxItem] += [
    {**WITHHELD_STEPS_INBOX, "maskedFields": []},
    {**INBOX_ACCESS, "maskedFields": ["steps.decidedAt"]},
    {**INBOX_FIREWALL, "maskedFields": ["steps.decidedAt"]},
    {**INBOX_RUN, "maskedFields": ["steps.decidedAt"]},
]
WITHHELD_TIMES_SYSTEM: Json = {
    **ACTIVITY_SYSTEM,
    "createdAt": None,
    "maskedFields": ["createdAt"],
}
WITHHELD_TIMES_COMMENT: Json = {
    **ACTIVITY_COMMENT_WITH_FILES,
    "createdAt": None,
    "editedAt": None,
    "version": 2,
    "attachments": [
        {**ATTACHMENT_IMAGE, "createdAt": None},
        {**ATTACHMENT_PDF, "createdAt": None},
    ],
    "maskedFields": ["createdAt", "editedAt", "attachments.createdAt"],
}
WITHHELD_TIMES_MASKED_SYSTEM: Json = {
    **MASKED_ACTIVITY_SYSTEM,
    "createdAt": None,
    "maskedFields": ["textMd", "entityRef", "eventRef", "createdAt"],
}
VALID[activity.ActivityEntry] += [
    WITHHELD_TIMES_SYSTEM,
    WITHHELD_TIMES_COMMENT,
    WITHHELD_TIMES_MASKED_SYSTEM,
]
INVALID[activity.ActivityEntry] += [
    {**ACTIVITY_SYSTEM, "createdAt": None},
    {**WITHHELD_TIMES_SYSTEM, "createdAt": T1},
    {**WITHHELD_TIMES_SYSTEM, "maskedFields": ["editedAt"]},
    {**ACTIVITY_SYSTEM, "createdAt": None, "maskedFields": ["textMd"]},
    {**WITHHELD_TIMES_COMMENT, "editedAt": T1},
    {**WITHHELD_TIMES_SYSTEM, "maskedFields": ["createdAt", "attachments.createdAt"]},
    {
        **WITHHELD_TIMES_COMMENT,
        "attachments": [ATTACHMENT_IMAGE, {**ATTACHMENT_PDF, "createdAt": None}],
    },
    {
        **ACTIVITY_COMMENT_WITH_FILES,
        "attachments": [{**ATTACHMENT_IMAGE, "createdAt": None}, ATTACHMENT_PDF],
    },
    {**WITHHELD_TIMES_COMMENT, "maskedFields": ["createdAt", "editedAt"]},
    {**WITHHELD_TIMES_SYSTEM, "maskedFields": ["createdAt", "createdAt"]},
]


WITHHELD_FIREWALL_CHANGE: Json = {
    **FIREWALL_CHANGE,
    "state": "closed",
    "reasonMd": "[CID masked]",
    "push": {**PUSH_RECORD, "pushedAt": None},
    "verification": {**VERIFICATION, "verifiedAt": None},
    "assessment": None,
    "maskedFields": ["reasonMd", "push.pushedAt", "verification.verifiedAt", "assessment"],
}
"""AN-107: a closed change whose ticket masks its dates for the reader, read by neither the
pusher nor the verifier."""
VALID[firewall.PushRecord].append({**PUSH_RECORD, "pushedAt": None})
VALID[firewall.Verification].append({**VERIFICATION, "verifiedAt": None})
VALID[firewall.FirewallChange].append(WITHHELD_FIREWALL_CHANGE)
INVALID[firewall.FirewallChange] += [
    {**WITHHELD_FIREWALL_CHANGE, "maskedFields": ["reasonMd", "verification.verifiedAt"]},
    {**WITHHELD_FIREWALL_CHANGE, "push": PUSH_RECORD},
    {**WITHHELD_FIREWALL_CHANGE, "verification": VERIFICATION},
    {**WITHHELD_FIREWALL_CHANGE, "assessment": DECISION_PENDING},
    {**FIREWALL_CHANGE, "maskedFields": ["push.pushedAt"]},
    {**FIREWALL_CHANGE, "maskedFields": ["verification.verifiedAt"]},
    {**FIREWALL_CHANGE, "maskedFields": ["reasonMd", "reasonMd"]},
]

WITHHELD_BRONZE_ITEM: Json = {**BRONZE_ITEM_META, "receivedAt": None, "occurredAt": None}
WITHHELD_BRONZE_RETAINED: Json = {
    **BRONZE_ITEM_REJECTED,
    "receivedAt": None,
    "occurredAt": None,
    "heldAt": None,
}
WITHHELD_LINEAGE: Json = {
    "ticketId": "SEC-INC-48213",
    "signals": [
        {
            **LINEAGE_SIGNAL,
            "receivedAt": None,
            "observedAt": None,
            "bronze": {"state": "sealed", "item": WITHHELD_BRONZE_ITEM},
            "rawViewable": False,
        },
        {**LINEAGE_SIGNAL_HISTORY, "receivedAt": None, "observedAt": None},
    ],
    "alerts": [
        {
            **LINEAGE_ALERT,
            "attachedAt": None,
            "bronze": {"state": "retained", "item": WITHHELD_BRONZE_RETAINED},
        }
    ],
    "decisions": [{**LINEAGE_DECISION, "decidedAt": None}],
    "context": [{**LINEAGE_CONTEXT, "fetchedAt": None}],
    "generatedAt": LY_T3,
    "maskedFields": [
        "signals.receivedAt",
        "signals.observedAt",
        "signals.bronze.item.receivedAt",
        "signals.bronze.item.occurredAt",
        "signals.bronze.retainedUntil",
        "alerts.attachedAt",
        "alerts.bronze.item.receivedAt",
        "alerts.bronze.item.occurredAt",
        "alerts.bronze.item.heldAt",
        "decisions.decidedAt",
        "context.fetchedAt",
    ],
}
"""AN-107: the lineage of a work item whose dates are masked for the reader: every time
withheld and named, the ids, states and order kept, no raw item to open."""
VALID[layers.BronzeItemMeta] += [WITHHELD_BRONZE_ITEM, WITHHELD_BRONZE_RETAINED]
VALID[layers.Lineage].append(WITHHELD_LINEAGE)
INVALID[layers.BronzeItemMeta].append({**BRONZE_ITEM_META, "heldAt": LY_T1})
INVALID[layers.Lineage] += [
    {**WITHHELD_LINEAGE, "maskedFields": []},
    {**LINEAGE, "maskedFields": ["signals.receivedAt"]},
    {**LINEAGE, "alerts": [{**LINEAGE_ALERT, "attachedAt": None}]},
    {**LINEAGE, "maskedFields": ["decisions.decidedAt"]},
    {**LINEAGE, "maskedFields": ["context.fetchedAt"]},
    {**LINEAGE, "maskedFields": ["signals.bronze.retainedUntil"]},
    {
        **WITHHELD_LINEAGE,
        "alerts": [
            {
                **LINEAGE_ALERT,
                "attachedAt": None,
                "bronze": {
                    "state": "retained",
                    "item": {**WITHHELD_BRONZE_RETAINED, "heldAt": LY_T1},
                },
            }
        ],
    },
    {
        **WITHHELD_LINEAGE,
        "signals": [
            {
                **LINEAGE_SIGNAL,
                "receivedAt": None,
                "observedAt": None,
                "bronze": {"state": "sealed", "item": WITHHELD_BRONZE_ITEM},
            }
        ],
    },
    {**WITHHELD_LINEAGE, "maskedFields": ["signals.receivedAt", "signals.receivedAt"]},
    {**LINEAGE, "signals": [], "maskedFields": ["signals.receivedAt"]},
]
INVALID[layers.BronzeRawItem] += [
    {**BRONZE_RAW_ITEM, "meta": WITHHELD_BRONZE_ITEM},
    {
        **BRONZE_RAW_ITEM,
        "meta": {**BRONZE_ITEM_REJECTED, "heldAt": None},
        "payload": None,
        "maskedFields": [],
    },
]

WITHHELD_NO_NOTICE: Json = {**NO_NOTICE, "decidedAt": None}
WITHHELD_BREACH_ENTRY: Json = {
    **BREACH_ENTRY,
    "classification": "cid",
    "title": "[CID masked]",
    "closedAt": None,
    "rationaleMd": None,
    "signedOffAt": None,
    "obligations": [
        {
            **BREACH_OBLIGATION,
            "deadlines": [
                {"ruleId": "subjects", "kind": "target", "notRequired": WITHHELD_NO_NOTICE}
            ],
        }
    ],
    "notices": [{**NOTICE_SENT, "mailingReference": "[CID masked]"}],
    "maskedFields": [
        "title",
        "rationaleMd",
        "notices.mailingReference",
        "closedAt",
        "signedOffAt",
        "obligations.deadlines.notRequired.decidedAt",
    ],
}
"""AN-107: a closed, signed-off ``cid`` breach whose dates are masked for the reader."""
VALID[compliance.DeadlineDispensation].append(WITHHELD_NO_NOTICE)
VALID[breaches.BreachRegisterExport].append(
    {**BREACH_EXPORT, "closedAt": None, "signedOffAt": None}
)
VALID[breaches.BreachRegisterEntry].append(WITHHELD_BREACH_ENTRY)
INVALID[breaches.BreachRegisterEntry] += [
    {**BREACH_ENTRY, "signedOffAt": None},
    {**WITHHELD_BREACH_ENTRY, "signedOffAt": T2},
    {**WITHHELD_BREACH_ENTRY, "closedAt": T2},
    {**BREACH_ENTRY, "maskedFields": ["signedOffAt"]},
    {**BREACH_ENTRY, "maskedFields": ["obligations.deadlines.notRequired.decidedAt"]},
    {
        **WITHHELD_BREACH_ENTRY,
        "obligations": [
            {
                **BREACH_OBLIGATION,
                "deadlines": [{"ruleId": "subjects", "kind": "target", "notRequired": NO_NOTICE}],
            }
        ],
    },
]
WITHHELD_SUBJECTS: Json = {**SUBJECTS_NOT_REQUIRED, "notRequired": WITHHELD_NO_NOTICE}
"""AN-110: a deadline of an obligation whose breach masks its dates for the reader; the
obligation names the withheld time."""
VALID[compliance.ComputedDeadline].append(WITHHELD_SUBJECTS)
PRIVACY_OBLIGATION: Json = {
    **OBLIGATION,
    "ticketId": "SEC-PDB-48301",
    "regimeId": "fadp-art24",
    "deadlines": [SUBJECTS_NOT_REQUIRED],
    "submissions": [],
}
VALID[compliance.ReportingObligation] += [
    PRIVACY_OBLIGATION,
    {
        **PRIVACY_OBLIGATION,
        "deadlines": [WITHHELD_SUBJECTS],
        "maskedFields": ["deadlines.notRequired.decidedAt"],
    },
]
INVALID[compliance.ReportingObligation] += [
    {**PRIVACY_OBLIGATION, "deadlines": [WITHHELD_SUBJECTS]},
    {**PRIVACY_OBLIGATION, "maskedFields": ["deadlines.notRequired.decidedAt"]},
    {**OBLIGATION, "maskedFields": ["deadlines.notRequired.decidedAt"]},
]
OVERVIEW_NOT_REQUIRED: Json = {
    "ticketId": "SEC-PDB-48301",
    "regimeId": "fadp-art24",
    **SUBJECTS_NOT_REQUIRED,
    "maskedFields": [],
}
VALID[compliance.DeadlineOverviewItem] += [
    OVERVIEW_NOT_REQUIRED,
    {
        **OVERVIEW_NOT_REQUIRED,
        "notRequired": WITHHELD_NO_NOTICE,
        "maskedFields": ["notRequired.decidedAt"],
    },
]
INVALID[compliance.DeadlineOverviewItem] += [
    {**OVERVIEW_NOT_REQUIRED, "notRequired": WITHHELD_NO_NOTICE},
    {**OVERVIEW_NOT_REQUIRED, "maskedFields": ["notRequired.decidedAt"]},
    {
        **_without(OVERVIEW_NOT_REQUIRED, "notRequired"),
        "maskedFields": ["notRequired.decidedAt"],
    },
    {**OVERVIEW_NOT_REQUIRED, "maskedFields": ["notRequired.decidedAt", "notRequired.decidedAt"]},
]

WITHHELD_SIGN_OFF: Json = {**BREACH_SIGN_OFF, "decidedAt": None}
VALID[breaches.BreachSignOff].append(WITHHELD_SIGN_OFF)
VALID[breaches.BreachAssessment] += [
    {**BREACH_ASSESSMENT, "signOff": WITHHELD_SIGN_OFF, "maskedFields": ["signOff.decidedAt"]},
    {
        **BREACH_ASSESSMENT,
        "assessedAt": None,
        "signOff": WITHHELD_SIGN_OFF,
        "maskedFields": ["assessedAt", "signOff.decidedAt"],
    },
]
INVALID[breaches.BreachSignOff].append({**BREACH_SIGN_OFF, "status": "pending", "decidedBy": None})
INVALID[breaches.BreachAssessment] += [
    {**BREACH_ASSESSMENT, "signOff": WITHHELD_SIGN_OFF},
    {**BREACH_ASSESSMENT, "maskedFields": ["signOff.decidedAt"]},
    {**BREACH_ASSESSMENT, "assessedAt": None},
    {**BREACH_ASSESSMENT, "maskedFields": ["assessedAt"]},
]

WITHHELD_DISCOVERY_REQUEST: Json = {**BREACH_DISCOVERY_REQUEST, "decidedAt": None}
WITHHELD_DISCOVERY_CORRECTION: Json = {**BREACH_DISCOVERY_CORRECTION, "appliedAt": None}
WITHHELD_DISCOVERY: Json = {
    **BREACH_DISCOVERY,
    "corrections": [WITHHELD_DISCOVERY_CORRECTION],
    "requests": [WITHHELD_DISCOVERY_REQUEST],
    "maskedFields": ["requests.decidedAt", "corrections.appliedAt"],
}
VALID[breaches.BreachDiscoveryRequest].append(WITHHELD_DISCOVERY_REQUEST)
VALID[breaches.BreachDiscoveryCorrection].append(WITHHELD_DISCOVERY_CORRECTION)
VALID[breaches.BreachDiscovery].append(WITHHELD_DISCOVERY)
INVALID[breaches.BreachDiscoveryRequest].append(
    {**BREACH_DISCOVERY_REQUEST, "status": "pending", "decidedBy": None}
)
INVALID[breaches.BreachDiscovery] += [
    {**WITHHELD_DISCOVERY, "maskedFields": []},
    {**BREACH_DISCOVERY, "maskedFields": ["requests.decidedAt"]},
    {**BREACH_DISCOVERY, "maskedFields": ["corrections.appliedAt"]},
]

MASKED_APPROVAL_NOTE: Json = {
    **APPROVAL_DONE,
    "note": "[CID masked]",
    "maskedFields": ["note"],
}
"""AN-107: a decided step of a ``cid`` ticket read by a decider without need to know."""
VALID[approvals.Approval].append(MASKED_APPROVAL_NOTE)
INVALID[approvals.Approval] += [
    {**APPROVAL_DONE, "note": "", "maskedFields": ["note"]},
    {**MASKED_APPROVAL_NOTE, "maskedFields": ["note", "note"]},
    {**APPROVAL_DONE, "maskedFields": ["decidedAt"]},
]

WITHHELD_DECIDED_DRAFT: Json = {
    **BREACH_DRAFT,
    "status": "approved",
    "decidedBy": "ebaumann",
    "decidedAt": None,
    "maskedFields": ["decidedAt"],
}
WITHHELD_DECIDED_NOTICE: Json = {**BREACH_NOTICE, "decidedAt": None, "maskedFields": ["decidedAt"]}
VALID[breaches.BreachDraft].append(WITHHELD_DECIDED_DRAFT)
VALID[breaches.BreachNotice].append(WITHHELD_DECIDED_NOTICE)
INVALID[breaches.BreachDraft] += [
    {**WITHHELD_DECIDED_DRAFT, "maskedFields": []},
    {**BREACH_DRAFT, "maskedFields": ["decidedAt"]},
    {**WITHHELD_DECIDED_DRAFT, "decidedAt": T2},
]
INVALID[breaches.BreachNotice] += [
    {**WITHHELD_DECIDED_NOTICE, "maskedFields": []},
    {**BREACH_NOTICE, "maskedFields": ["decidedAt"]},
    {**BREACH_NOTICE, "status": "pending", "decidedBy": None, "sent": None, "confirmedBy": None},
]

MASKED_CHANGE_RECORD: Json = {
    "id": "firewall_rule:fw-zh-01-88~fw-chg-48231",
    "kind": "firewall_rule",
    "displayName": "Rule #88 change FW-CHG-48231",
    "attributes": {
        "record": "firewall_change",
        "classification": "cid",
        "ticketId": "FW-CHG-48231",
        "ruleId": "firewall_rule:fw-zh-01-88",
        "reasonMd": "[CID masked]",
        "push": {"status": "succeeded", "pushedBy": "msteiner", "pushedAt": None},
        "verification": {"status": "passed", "verifiedBy": "msteiner", "verifiedAt": None},
        "assessment": None,
    },
    "sources": [],
    "maskedFields": [
        "attributes.reasonMd",
        "attributes.push.pushedAt",
        "attributes.verification.verifiedAt",
        "attributes.assessment",
    ],
}
"""AN-109: a change record read by a reader for whom its ``cid`` change masks its dates."""
WITHHELD_RECERTIFICATION_RECORD: Json = {
    "id": "firewall_rule:fw-zh-01-12~fw-rct-41207",
    "kind": "firewall_rule",
    "displayName": "Rule #12 recertification FW-RCT-41207",
    "attributes": {
        "record": "rule_recertification",
        "ticketId": "FW-RCT-41207",
        "appliedAt": None,
    },
    "maskedFields": ["attributes.appliedAt"],
}
MASKED_PROVENANCE: Json = {
    **VALID[entities.Provenance][0],
    "reason": "[CID masked]",
    "approvals": [],
    "nextReviewAt": None,
    "maskedFields": ["reason", "nextReviewAt"],
}
VALID[entities.Entity] += [MASKED_CHANGE_RECORD, WITHHELD_RECERTIFICATION_RECORD]
VALID[entities.Provenance].append(MASKED_PROVENANCE)
INVALID[entities.Entity] += [
    {**MASKED_CHANGE_RECORD, "maskedFields": ["attributes.reasonMd", "attributes.reasonMd"]},
    {**RULE, "maskedFields": ["attributes.assessment"], "attributes": {"assessment": {}}},
    {**DEVICE, "maskedFields": ["attributes.appliedAt"]},
    {
        **WITHHELD_RECERTIFICATION_RECORD,
        "attributes": {"appliedAt": "2026-10-30T10:47:00Z"},
    },
    {
        **MASKED_CHANGE_RECORD,
        "attributes": {"reasonMd": ""},
        "maskedFields": ["attributes.reasonMd"],
    },
    {**RULE, "maskedFields": ["attributes.hits90d"]},
]
INVALID[entities.Provenance] += [
    {**MASKED_PROVENANCE, "reason": ""},
    {**MASKED_PROVENANCE, "nextReviewAt": "2026-12-31T00:00:00Z"},
    {**MASKED_PROVENANCE, "maskedFields": ["reason", "reason"]},
    {**MASKED_PROVENANCE, "maskedFields": ["approvals"]},
]

MASKED_RULE_PROVENANCE: Json = {
    **RULE_PROVENANCE,
    "reason": "[CID masked]",
    "nextReviewAt": None,
    "maskedFields": ["reason", "nextReviewAt"],
}
VALID[firewall.RuleProvenance] += [
    MASKED_RULE_PROVENANCE,
    {**RULE_PROVENANCE, "nextReviewAt": None, "maskedFields": ["nextReviewAt"]},
    {**RULE_PROVENANCE, "nextReviewAt": None, "maskedFields": []},
]
VALID[firewall.FirewallRule].append({**FIREWALL_RULE, "provenance": MASKED_RULE_PROVENANCE})
VALID[firewall.TouchedRule].append({**TOUCHED_RULE, "provenance": MASKED_RULE_PROVENANCE})
INVALID[firewall.RuleProvenance] += [
    {**MASKED_RULE_PROVENANCE, "reason": "Finance staff need SMB to Srv-Finance."},
    {**MASKED_RULE_PROVENANCE, "nextReviewAt": "2026-12-31T00:00:00Z"},
    {**MASKED_RULE_PROVENANCE, "maskedFields": ["reason", "reason"]},
    {**MASKED_RULE_PROVENANCE, "maskedFields": ["businessOwnerId"]},
]

MASKED_MEMBERSHIP: Json = {
    **MEMBERSHIP,
    "state": "active",
    "provenance": MASKED_PROVENANCE,
    "temporaryRemoval": {
        **TEMPORARY_REMOVAL,
        "reason": MASK_MARKER,
        "restoredAt": None,
    },
    "updatedAt": None,
    "maskedFields": ["updatedAt", "temporaryRemoval.reason", "temporaryRemoval.restoredAt"],
}
"""AN-112: a membership read by a reader for whom its request and its incident mask their
dates and texts."""
VALID[identity.Membership].append(MASKED_MEMBERSHIP)
INVALID[identity.Membership] += [
    {**MASKED_MEMBERSHIP, "updatedAt": T0},
    {**MASKED_MEMBERSHIP, "maskedFields": ["temporaryRemoval.reason"]},
    {**MEMBERSHIP, "maskedFields": ["temporaryRemoval.restoredAt"], "updatedAt": T0},
    {
        **MASKED_MEMBERSHIP,
        "temporaryRemoval": {**TEMPORARY_REMOVAL, "reason": "", "restoredAt": None},
    },
    {
        **MASKED_MEMBERSHIP,
        "temporaryRemoval": {**TEMPORARY_REMOVAL, "restoredAt": None},
    },
    {
        **MASKED_MEMBERSHIP,
        "temporaryRemoval": {**TEMPORARY_REMOVAL, "reason": MASK_MARKER, "restoredAt": T1},
    },
    {**MASKED_MEMBERSHIP, "maskedFields": ["updatedAt", "updatedAt"]},
    {**MASKED_MEMBERSHIP, "maskedFields": ["updatedAt", "provenance.reason"]},
]
