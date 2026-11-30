import type { FeatureMessages } from "../i18n";

/**
 * Strings of the finding panel (KN-026) and of the pieces shared by the KN-026 views
 * (`findings.shared.*`). Terms as in docs/glossary.md: finding, remediation owner,
 * due date, evidence, work item.
 */
export const messages = {
  en: {
    "findings.shared.clock.left": "{time} left",
    "findings.shared.clock.overdue": "Overdue by {time}",
    "findings.shared.clock.now": "Due now",
    "findings.shared.duration.dh": "{days} d {hours} h",
    "findings.shared.duration.hm": "{hours} h {minutes} min",
    "findings.shared.duration.m": "{minutes} min",
    "findings.shared.forbidden": "You are not allowed to change this work item.",
    "findings.shared.failed": "The change could not be saved. Try again.",
    "findings.shared.nothingChanged": "Nothing changed.",
    "findings.shared.saved": "Saved.",
    "findings.shared.cancel": "Cancel",
    "findings.shared.remove": "Remove",
    "findings.shared.saving": "Saving…",

    "findings.panel.title": "Finding",
    "findings.panel.loadError": "The finding details could not be loaded.",
    "findings.panel.missing": "No finding details have been recorded for this work item yet.",
    "findings.field.source": "Source",
    "findings.field.authority": "Authority",
    "findings.field.reference": "Reference",
    "findings.field.remediationOwner": "Remediation owner",
    "findings.field.dueAt": "Remediation due date",
    "findings.field.evidence": "Evidence",
    "findings.evidence.none": "No evidence linked yet.",
    "findings.source.internal_audit": "Internal audit",
    "findings.source.external_audit": "External audit",
    "findings.source.pentest": "Penetration test",
    "findings.source.regulator": "Regulator",
    "findings.clock.verified": "Remediation verified",
    "findings.clock.closed": "Closed",
    "findings.clock.riskAccepted":
      "Risk accepted by an exception; the due date still applies to the remediation.",

    "findings.edit.open": "Edit finding",
    "findings.edit.title": "Edit finding",
    "findings.edit.save": "Save finding",
    "findings.edit.ownerHint": "User ID of an active user, for example avogel.",
    "findings.edit.sourceFixed":
      "Source and authority are recorded with the finding and cannot change.",
    "findings.edit.evidenceLabel": "Label",
    "findings.edit.evidenceRef": "Work item, entity or event ID",
    "findings.edit.evidenceRow": "Evidence {number}",
    "findings.edit.addEvidence": "Add evidence",
    "findings.edit.closedHint": "A verified or closed finding can no longer be edited.",
    "findings.invalid.reference": "Enter a reference of at most 100 characters.",
    "findings.invalid.owner": "Enter a valid user ID.",
    "findings.invalid.dueAt": "Enter a valid date and time.",
    "findings.invalid.evidence": "Every evidence link needs a label and an ID.",
    "findings.error.closed":
      "The finding is verified or closed, so its details can no longer change.",
    "findings.error.detailsMissing": "The finding details have not been recorded yet.",
    "findings.error.invalid":
      "KNOTS rejected the change. Check that the remediation owner is an active user.",
  },
} satisfies FeatureMessages;
