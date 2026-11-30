import type { FeatureMessages } from "../i18n";

/**
 * Strings of the auditor's audit trail. Terms follow docs/glossary.md: work item, audit
 * trail, chain. Times are Zurich time, the bank's zone.
 */
export const messages = {
  en: {
    "audit.page.title": "Audit trail",
    "audit.page.intro":
      "Every change and every read of sensitive data, in a hash chain that shows any later change. Read only. Your searches are recorded in the audit trail too.",
    "audit.noAccess": "Only auditors read the audit trail.",

    "audit.chain.title": "Hash chain",
    "audit.chain.checking": "Checking…",
    "audit.chain.ok": "Intact",
    "audit.chain.okDetail": "{checked} records checked, up to record #{head}.",
    "audit.chain.broken": "Broken",
    "audit.chain.brokenAt": "First broken link at record #{seq}: {reason}",
    "audit.chain.brokenUnknown": "The check failed without naming a record.",
    "audit.chain.again": "Check again",
    "audit.chain.reason.seq_gap": "a record is missing or out of order.",
    "audit.chain.reason.prev_hash_mismatch":
      "the record does not point to the hash of the record before it.",
    "audit.chain.reason.hash_mismatch": "the stored hash does not match the record's content.",
    "audit.chain.reason.malformed": "the record cannot be read.",

    "audit.filter.title": "Filter",
    "audit.filter.actor": "Person (user ID)",
    "audit.filter.actorHint": "For example rkeller.",
    "audit.filter.action": "Action",
    "audit.filter.actionHint": "Exact, for example ticket.transitioned.",
    "audit.filter.resource": "Resource",
    "audit.filter.resourceHint":
      "Exact, for example ticket:FW-REQ-31402. End with * for every resource that starts with it, for example ticket:*.",
    "audit.filter.outcome": "Outcome",
    "audit.filter.anyOutcome": "Any outcome",
    "audit.filter.from": "From (Zurich day)",
    "audit.filter.to": "To (Zurich day, inclusive)",
    "audit.filter.apply": "Apply filters",
    "audit.filter.clear": "Clear filters",
    "audit.filter.error.range": "The last day is before the first day.",
    "audit.filter.error.invalid": "A filter is too long or not valid.",

    "audit.records.title": "Records",
    "audit.records.note": "newest first · Zurich time",
    "audit.records.caption": "Audit records, newest first. Times in Zurich time.",
    "audit.records.count.one": "1 record shown, newest first.",
    "audit.records.count.other": "{count} records shown, newest first.",
    "audit.records.none": "The audit trail has no records yet.",
    "audit.records.noneFiltered": "No record matches these filters.",
    "audit.records.older": "Show older records",
    "audit.records.end": "No older records.",

    "audit.column.seq": "#",
    "audit.column.time": "Time (Zurich)",
    "audit.column.actor": "Person",
    "audit.column.action": "Action",
    "audit.column.resource": "Resource",
    "audit.column.outcome": "Outcome",
    "audit.column.details": "Details",

    "audit.actor.system": "System",
    "audit.actor.named": "{name} ({id})",
    "audit.outcome.success": "Success",
    "audit.outcome.denied": "Denied",
    "audit.outcome.failure": "Failed",
    "audit.details.none": "None",
    "audit.details.sourceIp": "Source IP",
    "audit.details.masked": "(masked: client data or a secret)",

    "audit.export.title": "Export records #{first} to #{last}",
    "audit.export.hint":
      "The whole chain segment, in sequence order, so it can be verified offline with vs-audit. At most 10,000 records per file.",
    "audit.export.jsonl": "Download as JSON lines",
    "audit.export.syslog": "Download as syslog",

    "audit.slot.title": "Audit trail",
    "audit.slot.intro":
      "The audit records of this work item, newest first, in Zurich time. Client data stays masked. Your reading is recorded too.",
    "audit.slot.caption": "Audit records of {ticketId}, newest first",
    "audit.slot.none": "No audit records for this work item yet.",
    "audit.slot.open": "Open {ticketId} in the audit trail",

    "audit.error.forbidden": "Only auditors read the audit trail.",
    "audit.error.invalid": "The audit service answered in an unexpected format.",
    "audit.error.failed": "The audit trail could not be loaded.",
  },
} satisfies FeatureMessages;
