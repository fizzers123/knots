import type { FeatureMessages } from "../i18n";

/**
 * Strings of the exception panel (KN-026). Terms as in docs/glossary.md: exception (a
 * time-limited risk acceptance), risk owner, compensating control, work item.
 */
export const messages = {
  en: {
    "exceptions.panel.title": "Exception",
    "exceptions.panel.intro":
      "A time-limited risk acceptance: at most 12 months after approval, with a reminder 30 days before it expires.",
    "exceptions.panel.loadError": "The exception details could not be loaded.",
    "exceptions.panel.missing": "The accepted risk has not been recorded for this exception yet.",
    "exceptions.field.riskOwner": "Risk owner",
    "exceptions.field.riskStatement": "Risk statement",
    "exceptions.field.controls": "Compensating controls",
    "exceptions.field.requestedAt": "Requested",
    "exceptions.field.approvedAt": "Approved",
    "exceptions.field.expiresAt": "Expires",
    "exceptions.field.reminderAt": "Reminder",
    "exceptions.field.covered": "Covered work items",
    "exceptions.field.controlDescription": "Description",
    "exceptions.field.controlId": "Framework control ID (optional)",
    "exceptions.notApproved": "Not approved yet",
    "exceptions.covered.none": "No work items covered.",
    "exceptions.reminder.hint": "30 days before expiry, the risk owner is reminded.",
    "exceptions.reminder.due": "Expires within 30 days",
    "exceptions.clock.expired": "Expired",
    "exceptions.clock.revoked": "Revoked",
    "exceptions.clock.rejected": "Rejected",

    "exceptions.edit.open": "Edit exception",
    "exceptions.edit.record": "Record the accepted risk",
    "exceptions.edit.title": "Edit exception",
    "exceptions.edit.recordTitle": "Record the accepted risk",
    "exceptions.edit.save": "Save exception",
    "exceptions.edit.ownerHint": "User ID of the person who accepts the risk, for example rhuber.",
    "exceptions.edit.expiryHint": "At the latest {max}.",
    "exceptions.edit.lockedExpiryHint": "May only move earlier than {current}.",
    "exceptions.edit.locked":
      "The accepted risk is fixed once the exception is approved: only the risk owner may change, the expiry may only move earlier and covered work items may only be removed. A longer or wider acceptance needs a new exception.",
    "exceptions.edit.finalHint": "A rejected, expired or revoked exception can no longer change.",
    "exceptions.edit.controlRow": "Compensating control {number}",
    "exceptions.edit.addControl": "Add compensating control",
    "exceptions.edit.addCovered": "Work item to cover",
    "exceptions.edit.addCoveredButton": "Add work item",
    "exceptions.edit.coveredHint": "A vulnerability or finding ID, for example SEC-VUL-50170.",
    "exceptions.edit.removeCovered": "Remove {ticketId}",

    "exceptions.invalid.owner": "Enter a valid user ID.",
    "exceptions.invalid.statement": "Describe the accepted risk in at most 2000 characters.",
    "exceptions.invalid.controls":
      "Name at least one compensating control; control IDs use lower case letters, digits, - and _.",
    "exceptions.invalid.expiry": "Enter a future expiry at most 12 months after {anchor}.",
    "exceptions.invalid.expiryLater": "Once approved, the expiry may only move earlier.",
    "exceptions.invalid.covered": "Enter a work item ID such as SEC-VUL-50170.",

    "exceptions.error.locked":
      "The exception is approved, so these fields are fixed: {fields}. A longer or wider acceptance needs a new exception.",
    "exceptions.error.closed":
      "The exception is rejected, expired or revoked and can no longer change.",
    "exceptions.error.detailsMissing":
      "Record the risk owner, risk statement, compensating controls and expiry together first.",
    "exceptions.error.invalid":
      "KNOTS rejected the change. The expiry must lie in the future and at most 12 months after approval, and covered work items must be vulnerabilities or findings you can read.",
    "exceptions.anchor.approval": "approval",
    "exceptions.anchor.request": "the request",
  },
} satisfies FeatureMessages;
