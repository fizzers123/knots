import type { FeatureMessages } from "../i18n";

/**
 * Strings of the security report triage view (KN-026). Terms as in docs/glossary.md:
 * security report, triage, case, incident, requester, team, internal note.
 */
export const messages = {
  en: {
    "reports.panel.title": "Triage",
    "reports.panel.intro":
      "A security report raised by an employee. Triage turns it into a case or closes it with a reason; the requester reads only the reply, never the internal note.",
    "reports.state.new": "New",
    "reports.state.triage": "Triage",
    "reports.state.converted": "Converted",
    "reports.state.closed": "Closed",
    "reports.status.new":
      "New report: convert it into an incident or close it with a reason right here. KNOTS first assigns it to you if nobody has it and, to convert, moves it to Triage.",
    "reports.status.triage": "In triage: convert it into an incident or close it with a reason.",
    "reports.status.converted": "Converted into a case:",
    "reports.status.convertedNoParent": "Converted into a case.",
    "reports.status.closed": "Closed with a reason. The requester has been told the outcome.",
    "reports.prepare.convert":
      "On submit, KNOTS assigns the report to you if nobody has it, moves it to Triage and converts it. Each step is recorded; the first refusal stops the rest.",
    "reports.prepare.assign":
      "On submit, KNOTS first assigns the report to you, since nobody has it. Each step is recorded; a refusal stops the rest.",
    "reports.prepare.step.assign": "Assigning the report to you…",
    "reports.prepare.step.triage": "Moving the report to Triage…",
    "reports.prepare.failed.assign":
      "The report could not be assigned to you, so nothing else was done.",
    "reports.prepare.failed.triage":
      "The report could not be moved to Triage, so it was not converted.",
    "reports.readOnly": "Only the team working this security report can triage it.",

    "reports.convert.open": "Convert to incident",
    "reports.convert.title": "Convert to incident",
    "reports.convert.mode": "Case",
    "reports.convert.modeNew": "Open a new incident",
    "reports.convert.modeJoin": "Join an existing incident",
    "reports.convert.incidentTitle": "Incident title",
    "reports.convert.priority": "Priority",
    "reports.convert.classification": "Classification",
    "reports.convert.classificationHint": "At least the classification of the report.",
    "reports.convert.team": "Team",
    "reports.convert.incidentId": "Incident ID",
    "reports.convert.incidentIdHint": "An open incident, for example SEC-INC-48240.",
    "reports.convert.submit": "Convert to incident",
    "reports.convert.submitting": "Converting…",
    "reports.convert.defaultOutcome":
      "Thank you for your report. We confirmed a security issue and opened a case; we may contact you for details.",
    "reports.convert.created": "The report was converted into the new incident",
    "reports.convert.joined": "The report joined the incident",
    "reports.convert.signals": "Signals moved: {count}.",

    "reports.close.open": "Close with reason",
    "reports.close.title": "Close with reason",
    "reports.close.reason": "Reason",
    "reports.close.submit": "Close security report",
    "reports.close.submitting": "Closing…",
    "reports.close.outcomeHint": "Optional. Leave empty to send the standard reply for the reason.",
    "reports.close.done": "The security report was closed.",
    "reports.reason.no_threat": "No threat found",
    "reports.reason.duplicate": "Duplicate of another report",
    "reports.reason.already_handled": "Already handled",
    "reports.reason.marketing_or_spam": "Marketing or spam",
    "reports.reason.other": "Other",

    "reports.field.note": "Internal note",
    "reports.field.noteHint": "Markdown. Seen by the security team only, never by the requester.",
    "reports.field.outcome": "Reply to the requester",
    "reports.field.outcomeHint":
      "Plain language, at most 500 characters. The requester reads it in the staff portal.",

    "reports.invalid.title": "Enter a title of at most 300 characters.",
    "reports.invalid.incidentId": "Enter an incident ID such as SEC-INC-48240.",
    "reports.invalid.outcome": "Write a reply of 1 to 500 characters.",
    "reports.invalid.outcomeLong": "The reply may have at most 500 characters.",
    "reports.invalid.note": "The internal note may have at most 20000 characters.",
    "reports.invalid.reason": "Choose a reason.",

    "reports.error.invalidTransition":
      "The security report is no longer in a state that allows this. It was reloaded.",
    "reports.error.allowedNext": "Allowed next states: {states}.",
    "reports.error.noNext": "No further state change is possible.",
    "reports.error.incidentClosed": "That incident is resolved. Choose an open incident.",
    "reports.error.invalid": "KNOTS rejected the conversion. Check the incident ID and the team.",
    "reports.error.notFound": "The security report or the incident was not found.",
  },
} satisfies FeatureMessages;
