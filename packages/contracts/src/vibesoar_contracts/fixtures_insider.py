"""Valid and invalid examples of the insider case and legal hold models (ADR 0029, AN-020),
merged into ``fixtures.VALID`` and ``fixtures.INVALID``.

Fictional and coherent with the DLP story ``SEC-INC-48198``: the case ``SEC-ITP-48401``
opens from it (trigger ``dlp_incident``), Insider Risk's P. Frei (``pfrei``) asks for a
reveal, HR's H. Baer (``hbaer``) and Legal's Y. Lang (``ylang``) approve it, and Legal's hold
``LH-1`` carries Legal's reference ``LH-2026-019``. The subject is ``user:u10227``, seen
only in :class:`~vibesoar_contracts.insider.CaseSubject`; everywhere else it is
``Subject A``.
"""

from vibesoar_contracts import insider, legal_holds
from vibesoar_contracts.base import ContractModel, JsonValue

type Json = dict[str, JsonValue]

CASE_ID = "SEC-ITP-48401"
TRIGGER_ID = "SEC-INC-48198"
T_OPEN = "2026-10-28T09:00:00Z"
T_REVIEW = "2026-11-27T09:00:00Z"
T_REVEAL_REQ = "2026-10-28T10:00:00Z"
T_REVEAL_OK = "2026-10-28T14:00:00Z"
T_REVEAL_END = "2026-11-11T14:00:00Z"
REVEAL_ID = "6f1d2c3b-4a5e-4f60-8b7a-9c0d1e2f3a41"
COLLECTION_ID = "7a2e3d4c-5b6f-4071-9c8b-0d1e2f3a4b52"
EXTENSION_ID = "8b3f4e5d-6c70-4182-8d9c-1e2f3a4b5c63"
TASK_ID = "9c405f6e-7d81-4293-9eaf-2f3a4b5c6d74"
RELEASE_ID = "0d516a7f-8e92-43a4-8fb0-3a4b5c6d7e85"
REASON = "The DLP alert shows a client list copied to USB during the notice period."

PSEUDONYM: Json = {"id": "psn-3f9a1c7e5b2d4068", "label": "Subject A"}
TRIGGER: Json = {
    "kind": "dlp_incident",
    "reference": TRIGGER_ID,
    "summary": "Subject A copied a client list to a USB stick, per the DLP alert of the incident.",
}
CASE_CREATE: Json = {
    "trigger": TRIGGER,
    "subjectEntityId": "user:u10227",
    "assignmentGroupId": "insider-risk",
    "classification": "cid",
}
OUTCOME_HR: Json = {
    "kind": "referred_hr",
    "reference": "HR-ER-2026-0117",
    "recordedBy": "pfrei",
    "recordedAt": "2026-11-05T09:00:00Z",
}
OUTCOME_NONE: Json = {
    "kind": "no_finding",
    "rationale": "The copy was the approved hand-over list agreed with the line manager.",
    "recordedBy": "pfrei",
    "recordedAt": "2026-11-05T09:00:00Z",
}
REVEAL_GRANT: Json = {
    "revealId": REVEAL_ID,
    "expiresAt": T_REVEAL_END,
    "approvedBy": ["hbaer", "ylang"],
}
CASE: Json = {
    "ticketId": CASE_ID,
    "pseudonym": PSEUDONYM,
    "state": "investigating",
    "classification": "cid",
    "assignmentGroupId": "insider-risk",
    "assigneeId": "pfrei",
    "descriptionMd": "Subject A copied a client list to a USB stick on Subject A's device 1.",
    "descriptionHtml": "<p>Subject A copied a client list to a USB stick on Subject A's "
    "device 1.</p>",
    "trigger": TRIGGER,
    "legalEntityId": "example-privatbank-ag",
    "openedBy": "pfrei",
    "openedAt": T_OPEN,
    "reviewAt": T_REVIEW,
    "reviewOverdue": False,
    "earlierCases": [],
    "legalHoldIds": ["LH-1"],
    "reveal": REVEAL_GRANT,
}
RAISE_ID = "2e3f4051-6b7c-4d8e-9fa0-1b2c3d4e5f62"
INVESTIGATOR_RAISE_ID = "3f405162-7c8d-4e9f-8a01-2c3d4e5f6a73"
T_RAISE = "2026-10-29T08:30:00Z"
RAISE_NOTE = "HR's referral now quotes the client list Subject A copied, so the case is cid."
RAISE_CREATE: Json = {"classification": "cid", "note": RAISE_NOTE}
TRIGGER_RAISE: Json = {
    "id": RAISE_ID,
    "ticketId": CASE_ID,
    "source": "trigger",
    "fromClassification": "confidential",
    "toClassification": "cid",
    "triggerTicketId": TRIGGER_ID,
    "raisedAt": T_RAISE,
}
INVESTIGATOR_RAISE: Json = {
    "id": INVESTIGATOR_RAISE_ID,
    "ticketId": CASE_ID,
    "source": "investigator",
    "fromClassification": "confidential",
    "toClassification": "cid",
    "raisedBy": "esutter",
    "raisedAt": T_RAISE,
    "note": RAISE_NOTE,
}
RAISED_CASE: Json = {**CASE, "classificationRaises": [TRIGGER_RAISE]}
MASKED_SUMMARY = "[CID masked] Readable with the case's clearance only."
MASKED_TRIGGER: Json = {**TRIGGER, "summary": MASKED_SUMMARY, "masked": True}
MASKED_CASE: Json = {
    **CASE,
    "descriptionMd": "[CID masked]",
    "descriptionHtml": "<p>[CID masked]</p>",
    "trigger": MASKED_TRIGGER,
    "reveal": None,
    "masked": True,
}
"""AN-063: the case as a reader not cleared for its classification reads it."""
STUB: Json = {
    "id": CASE_ID,
    "type": "insider_case",
    "state": "investigating",
    "assignmentGroupId": "insider-risk",
    "createdAt": T_OPEN,
    "reviewAt": T_REVIEW,
    "title": "Insider risk case",
}
SUBJECT: Json = {
    "ticketId": CASE_ID,
    "pseudonym": PSEUDONYM,
    "userEntityId": "user:u10227",
    "displayName": "Demo Employee C",
    "legalEntityId": "example-privatbank-ag",
    "revealId": REVEAL_ID,
    "revealExpiresAt": T_REVEAL_END,
}
REVEAL_CREATE: Json = {"reason": REASON, "readers": [], "durationDays": 14}
REVEAL: Json = {
    "id": REVEAL_ID,
    "ticketId": CASE_ID,
    "requestedBy": "pfrei",
    "requestedAt": T_REVEAL_REQ,
    "reason": REASON,
    "readers": [],
    "durationDays": 14,
    "status": "approved",
    "approvedBy": ["hbaer", "ylang"],
    "approvedAt": T_REVEAL_OK,
    "expiresAt": T_REVEAL_END,
}
FILE_READ: Json = {
    "attachmentId": "2f738c91-a0b4-45c6-81d2-5c6d7e8f90a7",
    "fileName": "usb-Subject A.png",
    "sha256": "9f2c" * 16,
    "readBy": "pfrei",
    "readAt": "2026-10-29T08:30:00Z",
}
REVEAL_PENDING: Json = {
    **REVEAL,
    "status": "requested",
    "approvedBy": ["hbaer"],
    "approvedAt": None,
    "expiresAt": None,
}
COLLECTION_CREATE: Json = {
    "sources": ["exchange-mailbox"],
    "windowStart": "2026-08-01T00:00:00Z",
    "windowEnd": "2026-10-27T00:00:00Z",
    "reason": "Review whether the client list was also mailed out before the USB copy.",
}
COLLECTION: Json = {
    **COLLECTION_CREATE,
    "id": COLLECTION_ID,
    "ticketId": CASE_ID,
    "requestedBy": "pfrei",
    "requestedAt": T_REVEAL_REQ,
    "status": "approved",
    "decidedBy": "ylang",
    "decidedAt": T_REVEAL_OK,
}
EXTENSION_CREATE: Json = {
    "days": 30,
    "reason": "HR's interview with Subject A is scheduled after the review date.",
}
EXTENSION: Json = {
    **EXTENSION_CREATE,
    "id": EXTENSION_ID,
    "ticketId": CASE_ID,
    "requestedBy": "pfrei",
    "requestedAt": "2026-11-20T09:00:00Z",
    "status": "approved",
    "decidedBy": "ylang",
    "decidedAt": "2026-11-21T09:00:00Z",
    "reviewAt": "2026-12-27T09:00:00Z",
}
CASE_REQUESTS: Json = {
    **CASE,
    "reveals": [REVEAL, {**REVEAL_PENDING, "id": "9c4a5f6e-7d81-4293-9eab-2f3a4b5c6d74"}],
    "collections": [COLLECTION],
    "extensions": [EXTENSION],
}
"""A case with its reveal, collection and extension requests (AN-025)."""
START_ID = "1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e51"
START_PENDING: Json = {
    "id": START_ID,
    "ticketId": "SEC-ITP-48201",
    "requestedBy": "pfrei",
    "requestedAt": T_OPEN,
    "status": "requested",
    "decidedBy": None,
    "decidedAt": None,
    "note": None,
}
START_APPROVED: Json = {
    **START_PENDING,
    "status": "approved",
    "decidedBy": "ylang",
    "decidedAt": T_REVEAL_OK,
    "note": "The report names a concrete act; an investigation is proportionate.",
}
START_DECISION: Json = {"decision": "approve", "note": START_APPROVED["note"]}
WHISTLEBLOWING_CASE: Json = {
    **CASE,
    "ticketId": "SEC-ITP-48201",
    "state": "open",
    "trigger": {
        "kind": "whistleblowing_report",
        "reference": "WB-2026-0007",
        "summary": "A whistleblowing report names Subject A; the report stays there.",
    },
    "reveal": None,
    "legalHoldIds": [],
    "startApprovals": [
        START_APPROVED,
        {
            **START_PENDING,
            "id": "2e3f4051-6b7c-4d8e-9fa0-1b2c3d4e5f62",
            "status": "rejected",
            "decidedBy": "mkessler",
            "decidedAt": T_REVEAL_REQ,
            "note": "The report needs the reporter's follow-up answer first.",
        },
    ],
}
"""A whistleblowing case with Legal's rejection and a later approval of its start (AN-044)."""
DECISION: Json = {"decision": "approve", "note": ""}
ENTRY_ID = "1e627b80-9fa3-44b5-90c1-4b5c6d7e8f96"
ATTACHMENT: Json = {
    "id": "2f738c91-a0b4-45c6-81d2-5c6d7e8f90a7",
    "entryId": ENTRY_ID,
    "fileName": "usb-Subject A.png",
    "mediaType": "image/png",
    "kind": "image",
    "sizeBytes": 2048,
    "scanStatus": "not_needed",
    "createdBy": "pfrei",
    "createdAt": T_OPEN,
}
ACTIVITY: Json = {
    "id": ENTRY_ID,
    "ticketId": CASE_ID,
    "kind": "comment",
    "actorId": "pfrei",
    "textMd": "Subject A mounted the stick on Subject A's device 1.",
    "html": "<p>Subject A mounted the stick on Subject A's device 1.</p>",
    "entityRef": "psn-3f9a1c7e5b2d4068",
    "createdAt": T_OPEN,
}
ACTIVITY_SYSTEM: Json = {
    "id": "3a849da2-b1c5-46d7-92e3-6d7e8f90a1b8",
    "ticketId": CASE_ID,
    "kind": "system",
    "actorId": None,
    "textMd": "P. Frei opened this insider risk case",
    "entityRef": "psn-3f9a1c7e5b2d4068/device-1",
    "createdAt": T_OPEN,
}
EVIDENCE_SIGNAL: Json = {
    "id": "4b95aeb3-c2d6-47e8-a3f4-7e8f90a1b2c9",
    "sourceId": "dlp-gateway",
    "kind": "alert",
    "severity": "high",
    "title": "DLP logged: client data copied by Subject A",
    "observedAt": T_OPEN,
    "entityRefs": ["psn-3f9a1c7e5b2d4068", "psn-3f9a1c7e5b2d4068/device-1"],
}
EVIDENCE: Json = {
    "ticketId": CASE_ID,
    "attachments": [ATTACHMENT],
    "signals": [EVIDENCE_SIGNAL],
    "contextSections": [
        {
            "kind": "identity_risk",
            "status": "ok",
            "source": "entra-id",
            "fetchedAt": T_OPEN,
            "data": {"user": "Subject A", "riskLevel": "medium"},
        }
    ],
    "bronzeRows": 3,
}

HOLD_CREATE: Json = {
    "legalReference": "LH-2026-019",
    "reason": "Legal ordered the evidence of the DLP incident and the case to be kept.",
    "ticketIds": [TRIGGER_ID, CASE_ID],
}
TASK: Json = {
    "id": TASK_ID,
    "product": "exchange",
    "objectRef": "Litigation hold on Subject A's mailbox",
    "createdBy": "ylang",
    "createdAt": T_OPEN,
    "confirmedBy": "ylang",
    "confirmedAt": T_REVEAL_OK,
    "productReference": "EXO-HOLD-2026-0042",
}
RELEASE: Json = {
    "id": RELEASE_ID,
    "requestedBy": "ylang",
    "requestedAt": "2027-03-01T09:00:00Z",
    "reason": "The labour court case was settled; Legal no longer needs the evidence.",
}
HOLD: Json = {
    "id": "LH-1",
    "legalReference": "LH-2026-019",
    "reason": HOLD_CREATE["reason"],
    "status": "active",
    "orderedBy": "ylang",
    "orderedAt": T_OPEN,
    "ticketIds": [TRIGGER_ID, CASE_ID],
    "objectCounts": {"ticket": 2, "signal": 3, "bronze_row": 3, "attachment": 1},
    "tasks": [TASK],
}
RELEASE_APPROVED: Json = {
    **RELEASE,
    "decision": "approve",
    "decidedBy": "mkessler",
    "decidedAt": "2027-03-02T09:00:00Z",
}
HOLD_RELEASED: Json = {
    **HOLD,
    "status": "released",
    "release": RELEASE_APPROVED,
    "releasedAt": "2027-03-02T09:00:00Z",
}

INSIDER_VALID: dict[type[ContractModel], list[Json]] = {
    insider.InsiderTrigger: [
        TRIGGER,
        {
            "kind": "hr_referral",
            "reference": "HR-ER-2026-0099",
            "summary": "HR referred Subject A in writing; the text stays with HR.",
        },
    ],
    insider.InsiderCaseTrigger: [TRIGGER, MASKED_TRIGGER, {**TRIGGER, "masked": False}],
    insider.SubjectPseudonym: [PSEUDONYM, {"id": "psn-0000000000000abc", "label": "Subject AB"}],
    insider.CaseSubject: [SUBJECT],
    insider.InsiderReferral: [{"outcome": "referred_hr", "reference": "HR-ER-2026-0117"}],
    insider.InsiderClosure: [
        {"rationale": OUTCOME_NONE["rationale"]},
        {"receivingReference": "HR-ER-2026-0117-D", "receivingRecordedOn": "2026-12-01"},
    ],
    insider.InsiderOutcome: [
        OUTCOME_HR,
        OUTCOME_NONE,
        {
            **OUTCOME_HR,
            "receivingReference": "HR-ER-2026-0117-D",
            "receivingRecordedOn": "2026-12-01",
        },
    ],
    insider.InsiderCaseCreate: [CASE_CREATE],
    insider.RevealGrant: [REVEAL_GRANT],
    insider.InsiderCase: [
        CASE,
        {**CASE, "outcome": OUTCOME_HR, "reveal": None},
        CASE_REQUESTS,
        WHISTLEBLOWING_CASE,
        RAISED_CASE,
        MASKED_CASE,
        {**MASKED_CASE, "trigger": TRIGGER},
    ],
    insider.InsiderCaseRaiseCreate: [
        RAISE_CREATE,
        {"classification": "confidential", "note": RAISE_NOTE},
    ],
    insider.InsiderClassificationRaise: [
        TRIGGER_RAISE,
        INVESTIGATOR_RAISE,
        {**INVESTIGATOR_RAISE, "note": None},
    ],
    insider.TicketStub: [STUB, {k: v for k, v in STUB.items() if k != "title"}],
    insider.RevealRequestCreate: [REVEAL_CREATE, {"reason": REASON, "readers": ["hbaer"]}],
    insider.RevealRequest: [REVEAL, REVEAL_PENDING, {**REVEAL, "fileReads": [FILE_READ]}],
    insider.RevealFileRead: [FILE_READ],
    insider.RevealDecision: [DECISION, {"decision": "reject", "note": "Not proportionate yet."}],
    insider.CaseDecision: [DECISION],
    insider.CollectionRequestCreate: [COLLECTION_CREATE],
    insider.CollectionRequest: [
        COLLECTION,
        {**COLLECTION, "status": "requested", "decidedBy": None, "decidedAt": None},
    ],
    insider.InsiderExtensionCreate: [EXTENSION_CREATE],
    insider.InsiderExtension: [EXTENSION],
    insider.StartApproval: [START_PENDING, START_APPROVED],
    insider.StartApprovalDecision: [
        START_DECISION,
        {"decision": "reject", "note": "Not enough to investigate."},
    ],
    insider.InsiderAttachment: [ATTACHMENT, {**ATTACHMENT, "createdBy": None}],
    insider.InsiderActivityEntry: [
        ACTIVITY,
        ACTIVITY_SYSTEM,
        {**ACTIVITY, "entityRef": "device:laptop-zh-0412", "attachments": [ATTACHMENT]},
    ],
    insider.InsiderActivityQuery: [{}, {"cursor": "abc", "limit": 10}],
    insider.InsiderCommentCreate: [{"textMd": "Subject A's badge log matches the USB copy."}],
    insider.InsiderEvidenceSignal: [EVIDENCE_SIGNAL, {**EVIDENCE_SIGNAL, "entityRefs": []}],
    insider.InsiderEvidenceSection: [{"kind": "endpoint", "status": "degraded"}],
    insider.InsiderCaseEvidence: [EVIDENCE, {"ticketId": CASE_ID}],
    legal_holds.LegalHoldCreate: [HOLD_CREATE],
    legal_holds.LegalHoldTaskCreate: [{"product": "onedrive", "objectRef": "Subject A's OneDrive"}],
    legal_holds.LegalHoldTaskConfirm: [{"productReference": "EXO-HOLD-2026-0042"}],
    legal_holds.LegalHoldTask: [
        TASK,
        {**TASK, "confirmedBy": None, "confirmedAt": None, "productReference": None},
    ],
    legal_holds.LegalHoldReleaseRequest: [{"reason": RELEASE["reason"]}],
    legal_holds.LegalHoldReleaseDecision: [DECISION],
    legal_holds.LegalHoldRelease: [RELEASE],
    legal_holds.LegalHold: [
        HOLD,
        HOLD_RELEASED,
        {**HOLD, "status": "release_requested", "release": RELEASE},
    ],
    legal_holds.LegalHoldQuery: [{"ticketId": CASE_ID, "status": ["active"]}],
}
FILE_READS_OUTSIDE_A_RUNNING_REVEAL: list[Json] = [
    {**REVEAL, "fileReads": [{**FILE_READ, "readBy": "hbaer"}]},
    {**REVEAL, "fileReads": [{**FILE_READ, "readAt": T_REVEAL_END}]},
    {**REVEAL, "fileReads": [{**FILE_READ, "readAt": T_REVEAL_REQ}]},
    {**REVEAL_PENDING, "fileReads": [FILE_READ]},
]
"""AN-061: a case file is downloaded only by a holder, and only while the reveal runs."""

INSIDER_INVALID: dict[type[ContractModel], list[Json]] = {
    insider.InsiderTrigger: [
        {**TRIGGER, "kind": "ueba_score"},
        {**TRIGGER, "reference": "HR-ER-2026-0099"},
        {**TRIGGER, "reference": "SEC-PDB-48301"},
        {**TRIGGER, "kind": "legal_request", "reference": TRIGGER_ID},
        {**TRIGGER, "summary": "short"},
    ],
    insider.InsiderCaseTrigger: [
        {**MASKED_TRIGGER, "kind": "ueba_score"},
        {**MASKED_TRIGGER, "masked": None},
        {**TRIGGER, "summary": "short", "masked": True},
    ],
    insider.SubjectPseudonym: [
        {"id": "psn-XYZ", "label": "Subject A"},
        {**PSEUDONYM, "label": "A"},
    ],
    insider.CaseSubject: [{**SUBJECT, "userEntityId": "device:laptop-zh-0412"}],
    insider.InsiderReferral: [{"outcome": "no_finding", "reference": "x"}],
    insider.InsiderClosure: [
        {},
        {"rationale": OUTCOME_NONE["rationale"], "receivingReference": "HR-1"},
        {"receivingReference": "HR-ER-2026-0117-D"},
    ],
    insider.InsiderOutcome: [
        {**OUTCOME_HR, "reference": None},
        {**OUTCOME_NONE, "rationale": None},
        {**OUTCOME_NONE, "reference": "HR-1"},
        {**OUTCOME_HR, "receivingReference": "HR-1"},
    ],
    insider.InsiderCaseCreate: [
        {**CASE_CREATE, "subjectEntityId": "device:laptop-zh-0412"},
        {**CASE_CREATE, "classification": "internal"},
    ],
    insider.RevealGrant: [{**REVEAL_GRANT, "approvedBy": ["hbaer"]}],
    insider.InsiderCase: [
        {**CASE, "ticketId": TRIGGER_ID},
        {**CASE, "earlierCases": [CASE_ID]},
        {**CASE, "reviewAt": T_OPEN},
        {**CASE, "subjectEntityId": "user:u10227"},
        {**CASE, "classification": "internal"},
        {k: v for k, v in CASE.items() if k != "state"},
        {**CASE, "reveals": [{**REVEAL, "ticketId": "SEC-ITP-48402"}]},
        {**CASE, "collections": [COLLECTION] * 51},
        {**CASE, "startApprovals": [{**START_PENDING, "ticketId": "SEC-ITP-48402"}]},
        {**CASE, "classificationRaises": [{**TRIGGER_RAISE, "ticketId": "SEC-ITP-48402"}]},
        {**CASE, "trigger": MASKED_TRIGGER},
        {**CASE, "reveals": [{**REVEAL, "masked": True}]},
    ],
    insider.InsiderCaseRaiseCreate: [
        {"classification": "cid", "note": "short"},
        {"classification": "cid", "note": "two lines\nof a note that is long enough"},
        {"classification": "cid"},
    ],
    insider.InsiderClassificationRaise: [
        {**TRIGGER_RAISE, "toClassification": "confidential"},
        {**TRIGGER_RAISE, "fromClassification": "cid"},
        {**TRIGGER_RAISE, "triggerTicketId": None},
        {**TRIGGER_RAISE, "triggerTicketId": "HR-ER-2026-0099"},
        {**TRIGGER_RAISE, "triggerTicketId": "FW-REQ-31402"},
        {**TRIGGER_RAISE, "raisedBy": "rkeller"},
        {**TRIGGER_RAISE, "note": RAISE_NOTE},
        {**INVESTIGATOR_RAISE, "raisedBy": None},
        {**INVESTIGATOR_RAISE, "triggerTicketId": TRIGGER_ID},
        {**INVESTIGATOR_RAISE, "ticketId": TRIGGER_ID},
    ],
    insider.InsiderAttachment: [{**ATTACHMENT, "fileName": ""}, {**ATTACHMENT, "sizeBytes": -1}],
    insider.InsiderActivityEntry: [
        {**ACTIVITY, "ticketId": TRIGGER_ID},
        {**ACTIVITY, "entityRef": "Demo Employee C"},
        {**ACTIVITY, "entityRef": "psn-3f9a1c7e5b2d4068/device-0"},
    ],
    insider.InsiderActivityQuery: [{"limit": 0}, {"limit": 201}],
    insider.InsiderCommentCreate: [{"textMd": ""}, {}],
    insider.InsiderEvidenceSignal: [
        {**EVIDENCE_SIGNAL, "entityRefs": ["u10227"]},
        {**EVIDENCE_SIGNAL, "title": ""},
    ],
    insider.InsiderEvidenceSection: [{"kind": "hr", "status": "ok"}],
    insider.InsiderCaseEvidence: [
        {**EVIDENCE, "ticketId": TRIGGER_ID},
        {**EVIDENCE, "bronzeRows": -1},
    ],
    insider.TicketStub: [
        {**STUB, "title": "Client list copied by Demo Employee C"},
        {**STUB, "type": "incident"},
        {**STUB, "priority": "high"},
    ],
    insider.RevealRequestCreate: [
        {**REVEAL_CREATE, "durationDays": 31},
        {**REVEAL_CREATE, "readers": ["a1", "a2", "a3", "a4", "a5"]},
        {**REVEAL_CREATE, "readers": ["hbaer", "hbaer"]},
    ],
    insider.RevealRequest: [
        {**REVEAL, "approvedBy": ["hbaer", "hbaer"]},
        {**REVEAL, "approvedBy": ["pfrei", "ylang"]},
        {**REVEAL, "readers": ["hbaer"]},
        {**REVEAL, "readers": ["pfrei"]},
        {**REVEAL, "approvedAt": None},
        {**REVEAL, "expiresAt": T_REVEAL_REQ},
        {**REVEAL_PENDING, "approvedAt": T_REVEAL_OK, "expiresAt": T_REVEAL_END},
        *FILE_READS_OUTSIDE_A_RUNNING_REVEAL,
    ],
    insider.RevealFileRead: [
        {**FILE_READ, "sha256": "not-a-hash"},
        {**FILE_READ, "fileName": ""},
    ],
    insider.RevealDecision: [{"decision": "maybe"}],
    insider.CaseDecision: [{"decision": "approve", "note": "line\nbreak"}],
    insider.CollectionRequestCreate: [
        {**COLLECTION_CREATE, "windowEnd": COLLECTION_CREATE["windowStart"]},
        {**COLLECTION_CREATE, "sources": []},
    ],
    insider.CollectionRequest: [
        {**COLLECTION, "decidedBy": "pfrei"},
        {**COLLECTION, "windowEnd": "2026-12-01T00:00:00Z"},
        {**COLLECTION, "decidedAt": None},
    ],
    insider.InsiderExtensionCreate: [{**EXTENSION_CREATE, "days": 91}],
    insider.InsiderExtension: [
        {**EXTENSION, "reviewAt": None},
        {**EXTENSION, "decidedBy": "pfrei"},
    ],
    insider.StartApproval: [
        {**START_APPROVED, "decidedBy": "pfrei"},
        {**START_APPROVED, "note": None},
        {**START_PENDING, "note": "Decided?"},
        {**START_APPROVED, "decidedAt": None},
    ],
    insider.StartApprovalDecision: [
        {"decision": "approve", "note": ""},
        {"decision": "approve"},
        {"decision": "approve", "note": "line\nbreak"},
    ],
    legal_holds.LegalHoldCreate: [
        {**HOLD_CREATE, "ticketIds": []},
        {**HOLD_CREATE, "ticketIds": [CASE_ID, CASE_ID]},
    ],
    legal_holds.LegalHoldTaskCreate: [{"product": "Exchange Online", "objectRef": "mailbox"}],
    legal_holds.LegalHoldTaskConfirm: [{"productReference": ""}],
    legal_holds.LegalHoldTask: [{**TASK, "confirmedAt": None}],
    legal_holds.LegalHoldReleaseRequest: [{"reason": "short"}],
    legal_holds.LegalHoldReleaseDecision: [{"decision": "release"}],
    legal_holds.LegalHoldRelease: [
        {**RELEASE, "decision": "approve", "decidedBy": "ylang", "decidedAt": T_REVEAL_OK},
        {**RELEASE, "decision": "approve"},
    ],
    legal_holds.LegalHold: [
        {**HOLD, "id": "LH-2026-019"},
        {**HOLD, "status": "released"},
        {**HOLD_RELEASED, "releasedAt": None},
        {**HOLD, "status": "release_requested"},
        {**HOLD_RELEASED, "release": {**RELEASE_APPROVED, "decidedBy": "ylang"}},
        {**HOLD, "objectCounts": {"ticket": -1}},
    ],
    legal_holds.LegalHoldQuery: [{"status": ["open"]}],
}
"""The last invalid hold has its release decided by its requester (and orderer)."""

INSIDER_OPERATIONS: dict[str, JsonValue] = {
    "openInsiderCase": CASE,
    "getInsiderCase": CASE_REQUESTS,
    "getInsiderCaseStub": STUB,
    "requestSubjectReveal": REVEAL_PENDING,
    "decideSubjectReveal": REVEAL,
    "startInsiderCaseInvestigation": CASE,
    "listInsiderCaseActivity": {"items": [ACTIVITY_SYSTEM, ACTIVITY], "nextCursor": None},
    "addInsiderCaseComment": ACTIVITY,
    "getInsiderCaseEvidence": EVIDENCE,
    "listLegalHolds": {"items": [HOLD], "nextCursor": None},
}
