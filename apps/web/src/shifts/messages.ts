import type { FeatureMessages } from "../i18n";

/**
 * Strings of the shift handover page (KN-026). Terms as in docs/glossary.md: shift
 * handover, team, case, work item, watch item, decision.
 *
 * The form's window title is "New handover", not "Write handover": the window controls
 * ("Collapse …") carry the title, and the e2e operators find the "Write handover" button
 * by a substring match.
 */
export const messages = {
  en: {
    "shifts.page.title": "Shift handovers",
    "shifts.page.intro":
      "The SOC's notes at the end of a shift: open cases, watch items and decisions. The next shift acknowledges the handover.",
    "shifts.page.team": "Team",
    "shifts.page.noTeams": "You are in no team with shift handovers.",
    "shifts.page.forbidden": "Your role has no access to shift handovers.",
    "shifts.page.loadError": "The shift handovers could not be loaded.",
    "shifts.page.empty": "No shift handovers for this team yet.",
    "shifts.page.older": "Load older handovers",
    "shifts.page.loadingOlder": "Loading…",
    "shifts.page.list": "Past handovers",

    "shifts.card.shift": "Shift {start} to {end}",
    "shifts.card.author": "Written by",
    "shifts.card.createdAt": "Written",
    "shifts.card.notes": "Notes",
    "shifts.card.noNotes": "No notes.",
    "shifts.card.acknowledged": "Acknowledged by",
    "shifts.card.acknowledgedAt": "at",
    "shifts.card.notAcknowledged": "Not acknowledged yet",
    "shifts.card.acknowledge": "Acknowledge handover",
    "shifts.card.acknowledging": "Acknowledging…",
    "shifts.card.acknowledgedNow": "Handover acknowledged.",
    "shifts.card.ownHandover":
      "You wrote this handover; someone from the next shift acknowledges it.",
    "shifts.items.open_case": "Open cases",
    "shifts.items.watch_item": "Watch items",
    "shifts.items.decision": "Decisions",
    "shifts.kind.watch_item": "Watch item",
    "shifts.kind.decision": "Decision",
    "shifts.items.none": "No open items.",
    "shifts.items.autoHint":
      "Open cases are picked automatically: the team's high or critical work items and those with an SLA at risk.",

    "shifts.write.open": "Write handover",
    "shifts.write.title": "New handover",
    "shifts.write.shift": "Shift",
    "shifts.write.start": "Shift start",
    "shifts.write.end": "Shift end",
    "shifts.write.shiftHint": "The shift has started and lasts at most 24 hours.",
    "shifts.write.autoPicked":
      "When you publish, KNOTS adds the team's open cases automatically: high or critical work items and those with an SLA at risk within 4 hours after the shift.",
    "shifts.write.items": "Watch items and decisions",
    "shifts.write.itemRow": "Item {number}",
    "shifts.write.itemTicket": "Work item ID",
    "shifts.write.itemKind": "Kind",
    "shifts.write.itemNote": "Note (optional)",
    "shifts.write.addItem": "Add watch item or decision",
    "shifts.write.notes": "Handover notes",
    "shifts.write.publish": "Publish handover",
    "shifts.write.cancel": "Close the form",
    "shifts.write.published.one":
      "Handover published. KNOTS added {count} open case automatically.",
    "shifts.write.published.other":
      "Handover published. KNOTS added {count} open cases automatically.",
    "shifts.write.publishedItems": "Open cases picked automatically",

    "shifts.notes.write": "Write",
    "shifts.notes.preview": "Preview",
    "shifts.notes.placeholder": "What the next shift needs to know. Markdown is supported.",
    "shifts.notes.hint": "Markdown supported; the preview is what the next shift will read.",
    "shifts.notes.previewEmpty": "Nothing to preview yet.",
    "shifts.notes.previewError": "The preview is unavailable right now.",
    "shifts.notes.tooLong": "The notes may have at most {max} characters.",
    "shifts.invalid.notes": "Write the handover notes.",

    "shifts.invalid.shift":
      "Check the shift: it must have started, end after its start and last at most 24 hours.",
    "shifts.invalid.items": "Every item needs a work item ID such as SEC-INC-48240.",
    "shifts.error.invalid":
      "KNOTS rejected the handover. Check the shift times and that you can read every work item.",
    "shifts.error.forbidden": "You may not write or acknowledge handovers for this team.",
    "shifts.error.ownHandover": "You cannot acknowledge your own handover.",
    "shifts.error.alreadyAcknowledged":
      "Someone has already acknowledged this handover. The list was reloaded.",
    "shifts.error.failed": "The handover could not be saved. Try again.",
  },
} satisfies FeatureMessages;
