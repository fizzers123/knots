"""Valid and invalid examples of the content lint models (AN-071), merged into
``fixtures.VALID`` and ``fixtures.INVALID``.

Fictional: a secret-like literal (KL-12) in cell 2 of the Bronze intake notebook of the mock
TAXII source, waived by a second platform admin for 30 days; a ``time.sleep`` warning
(KL-18) beside it. No finding quotes a value of the content.
"""

from vibesoar_contracts import lint, lint_gate
from vibesoar_contracts.base import ContractModel, JsonValue

type Json = dict[str, JsonValue]

SHA_CONTENT = "c" * 64
SHA_RULES = "d" * 64
WAIVER_ID = "6e8a0c2e-4b6d-4f8a-9c0e-2b4d6f8a0c11"
REQUESTED_AT = "2026-11-24T09:00:00Z"
DECIDED_AT = "2026-11-24T10:30:00Z"
EXPIRES_AT = "2026-12-24T09:00:00Z"
REASON = "The vendor's documented sandbox token format, not a credential; CHG-48530."
NOTE = "Reviewed: the literal is the vendor's published placeholder, no secret."

FINDING: Json = {
    "contentKind": "notebook",
    "contentSha256": SHA_CONTENT,
    "contentPath": "capabilities/detection/bronze/bronze-taxii-cti.ipynb",
    "ruleId": "KL-12",
    "severity": "blocking",
    "title": "A secret-like literal",
    "location": "cell2:line4",
    "cell": 2,
    "line": 4,
    "message": "a literal looks like a token, a password or a key",
    "fix": "read the secret through the secrets provider (NFR-08), never write it in the code",
    "example": "capabilities/detection/bronze/bronze-defender-endpoint.ipynb",
    "alias": None,
    "waivable": True,
    "waiverId": WAIVER_ID,
}
WARNING: Json = {
    **FINDING,
    "ruleId": "KL-18",
    "severity": "warning",
    "title": "time.sleep",
    "location": "cell3:line1",
    "cell": 3,
    "line": 1,
    "message": "the step waits with time.sleep",
    "fix": "let the schedule run the step again instead of waiting in it",
    "waiverId": None,
}
REQUESTED: Json = {
    "id": WAIVER_ID,
    "subjectKind": "notebook",
    "subjectId": "detection/bronze-taxii-cti",
    "version": 2,
    "contentSha256": SHA_CONTENT,
    "ruleId": "KL-12",
    "location": "cell2:line4",
    "status": "requested",
    "requestedBy": "admin3",
    "requestedAt": REQUESTED_AT,
    "expiresAt": EXPIRES_AT,
    "reason": REASON,
    "reasonHtml": "<p>The vendor&#39;s documented sandbox token format.</p>",
    "decidedBy": None,
    "decidedAt": None,
    "decisionNote": "",
    "decisionNoteHtml": "",
    "binding": True,
}
APPROVED: Json = {
    **REQUESTED,
    "status": "approved",
    "decidedBy": "admin2",
    "decidedAt": DECIDED_AT,
    "decisionNote": NOTE,
    "decisionNoteHtml": f"<p>{NOTE}</p>",
}
REPORT: Json = {
    "subjectKind": "notebook",
    "subjectId": "detection/bronze-taxii-cti",
    "version": 2,
    "rulesSha256": SHA_RULES,
    "available": True,
    "note": None,
    "ruffRan": False,
    "blocking": 0,
    "warnings": 1,
    "findings": [FINDING, WARNING],
    "waivers": [APPROVED],
    "canWaive": True,
}
EVIDENCE: Json = {"blocking": 0, "warnings": 1, "waived": 1, "waiverIds": [WAIVER_ID]}

LINT_VALID: dict[type[ContractModel], list[Json]] = {
    lint.LintFinding: [FINDING, WARNING, {**FINDING, "ruleId": "BL-1", "cell": None}],
    lint.LintWaiverRequest: [
        {
            "contentSha256": SHA_CONTENT,
            "ruleId": "KL-12",
            "location": "cell2:line4",
            "reason": REASON,
            "expiresAt": EXPIRES_AT,
        }
    ],
    lint.LintWaiverDecision: [
        {"decision": "approve", "note": NOTE},
        {"decision": "reject", "note": "The literal is a real token; move it to the provider."},
    ],
    lint.LintWaiver: [REQUESTED, APPROVED, {**APPROVED, "binding": False}],
    lint.LintReport: [
        REPORT,
        {
            **REPORT,
            "available": False,
            "note": "bank_rules_unavailable",
            "rulesSha256": None,
            "blocking": 0,
            "warnings": 0,
            "findings": [],
            "canWaive": False,
        },
    ],
    lint_gate.LintCheckEvidence: [EVIDENCE, {"blocking": 2, "warnings": 0}],
}

LINT_INVALID: dict[type[ContractModel], list[Json]] = {
    lint.LintFinding: [
        {**FINDING, "ruleId": "E501"},
        {**FINDING, "severity": "error"},
        {**FINDING, "location": "cell2\nline4"},
        {**FINDING, "contentPath": "../etc/passwd x"},
        {**FINDING, "line": 0},
    ],
    lint.LintWaiverRequest: [
        {**LINT_VALID[lint.LintWaiverRequest][0], "reason": "Too short."},
        {**LINT_VALID[lint.LintWaiverRequest][0], "expiresAt": "2026-12-24T09:00:00"},
        {**LINT_VALID[lint.LintWaiverRequest][0], "ruleId": "KL-0"},
    ],
    lint.LintWaiverDecision: [{"decision": "waive", "note": NOTE}, {"decision": "approve"}],
    lint.LintWaiver: [
        {**REQUESTED, "decidedBy": "admin2"},
        {**APPROVED, "decidedBy": "admin3"},
        {**REQUESTED, "expiresAt": REQUESTED_AT},
    ],
    lint.LintReport: [{**REPORT, "blocking": -1}, {**REPORT, "subjectKind": "playbook"}],
    lint_gate.LintCheckEvidence: [{"blocking": -1, "warnings": 0}, {"warnings": 0}],
}

LINT_OPERATIONS: dict[str, JsonValue] = {
    "getNotebookLint": REPORT,
    "requestNotebookLintWaiver": REQUESTED,
    "decideNotebookLintWaiver": APPROVED,
}
