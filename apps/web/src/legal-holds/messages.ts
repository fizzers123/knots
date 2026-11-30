import type { FeatureMessages } from "../i18n";

/**
 * Strings of the legal hold pages (AN-025, ADR 0029 IR7). Terms: legal hold, Legal's
 * reference, held work items, hold task (an external hold done in the product, Q8 A),
 * release (four-eyes).
 */
export const messages = {
  en: {
    "legal-holds.title": "Legal holds",
    "legal-holds.banner.title": "Under legal hold",
    "legal-holds.banner.text":
      "Legal holds the evidence of this work item: nothing of it may be deleted until a second person releases the hold.",
    "legal-holds.banner.since": "since",
    "legal-holds.banner.releasePending": "a release waits for its second person",
    "legal-holds.disclaimer":
      "Decision support, not legal advice. Legal orders and releases a hold; KNOTS records it and makes its own delete paths obey it. External holds are done in the product and confirmed here.",
    "legal-holds.loading": "Loading the legal holds…",
    "legal-holds.loadError": "The legal holds could not be loaded.",
    "legal-holds.none": "No legal hold matches.",
    "legal-holds.notForYou": "Only Legal and internal audit see legal holds.",
    "legal-holds.saving": "Saving…",
    "legal-holds.cancel": "Cancel",
    "legal-holds.saved": "Saved.",

    "legal-holds.hold": "Legal hold {id}",
    "legal-holds.status.active": "Active",
    "legal-holds.status.release_requested": "Release requested",
    "legal-holds.status.released": "Released",
    "legal-holds.field.reference": "Legal's reference",
    "legal-holds.field.reason": "Reason",
    "legal-holds.field.ordered": "Ordered",
    "legal-holds.field.orderedBy": "Ordered by",
    "legal-holds.field.tickets": "Held work items",
    "legal-holds.field.objects": "What it holds",
    "legal-holds.field.released": "Released",
    "legal-holds.object.ticket": "Work items: {count}",
    "legal-holds.object.attachment": "Files: {count}",
    "legal-holds.object.signal": "Signals: {count}",
    "legal-holds.object.bronze_row": "Raw rows: {count}",
    "legal-holds.object.enrichment_snapshot": "Enrichment snapshots: {count}",
    "legal-holds.object.action_run_result": "Action results: {count}",

    "legal-holds.tasks.title": "External holds",
    "legal-holds.tasks.none": "No external hold recorded.",
    "legal-holds.tasks.open": "Not confirmed yet",
    "legal-holds.tasks.confirmed": "Confirmed by {userId}, product reference {reference}",
    "legal-holds.tasks.add": "Add an external hold",
    "legal-holds.tasks.product": "Product (id)",
    "legal-holds.tasks.productHint": "For example exchange, onedrive or defender.",
    "legal-holds.tasks.object": "What to hold (with the case's pseudonyms)",
    "legal-holds.tasks.invalid": "Give a product id (lowercase) and one line of what to hold.",
    "legal-holds.tasks.confirm": "Confirm",
    "legal-holds.tasks.productReference": "The product's reference",
    "legal-holds.tasks.confirmInvalid": "Give the product's reference (one line).",

    "legal-holds.release.title": "Release",
    "legal-holds.release.request": "Request the release",
    "legal-holds.release.reason": "Reason",
    "legal-holds.release.reasonInvalid":
      "Write 20 to 2000 characters of plain text, without line breaks.",
    "legal-holds.release.requestedBy": "Requested by {userId}",
    "legal-holds.release.waits":
      "Waits for a second person: never the requester of the release, never the person who ordered the hold.",
    "legal-holds.release.decide": "Decide the release",
    "legal-holds.release.note": "Note (one line)",
    "legal-holds.release.approve": "Release the hold",
    "legal-holds.release.reject": "Keep the hold",
    "legal-holds.release.decided.approve": "Released by {userId}",
    "legal-holds.release.decided.reject": "Kept by {userId}",

    "legal-holds.page.intro":
      "Every legal hold with its held work items, external holds and release. Legal orders a hold here.",
    "legal-holds.page.filter": "Status",
    "legal-holds.page.filter.open": "Active and release requested",
    "legal-holds.page.filter.released": "Released",
    "legal-holds.order.button": "Order a legal hold",
    "legal-holds.order.title": "Order a legal hold",
    "legal-holds.order.reference": "Legal's reference",
    "legal-holds.order.reason": "Reason",
    "legal-holds.order.tickets": "Work items (ids, comma separated)",
    "legal-holds.order.ticketsHint":
      "For example SEC-INC-48198, SEC-ITP-48401. At most 50, with their children and links.",
    "legal-holds.order.children": "Include their child work items",
    "legal-holds.order.links": "Include their links (the trigger of an insider case, ...)",
    "legal-holds.order.submit": "Order the hold",
    "legal-holds.order.invalid":
      "Give Legal's reference (one line), a reason of 20 to 2000 characters and 1 to 50 work item ids, each once.",
    "legal-holds.order.done": "Legal hold ordered:",

    "legal-holds.error.hold_released": "Not possible: the hold is released.",
    "legal-holds.error.release_pending": "A release waits already.",
    "legal-holds.error.no_open_release": "No release waits for a decision.",
    "legal-holds.error.task_confirmed": "This external hold is confirmed already.",
    "legal-holds.error.hold_too_large":
      "Refused: a hold covers at most 50 work items with their children and links.",
    "legal-holds.error.release_requester":
      "You asked for this release, so another person decides it.",
    "legal-holds.error.hold_orderer":
      "You ordered this hold, so another person decides its release.",
    "legal-holds.error.self_approval": "Another person decides this.",
    "legal-holds.error.not_eligible_approver": "This decision is not yours to take.",
    "legal-holds.error.insider_config_unavailable":
      "Not available right now: this hold covers an insider case and the insider configuration cannot be loaded.",
    "legal-holds.error.insider_steps_missing": "The release step is not configured.",
    "legal-holds.error.no_rule": "Not permitted for your role.",
    "legal-holds.error.out_of_scope": "Not permitted for you.",
    "legal-holds.error.not_found": "Not found, or not yours to see.",
    "legal-holds.error.forbidden": "Not permitted.",
    "legal-holds.error.invalid": "The request is not valid.",
    "legal-holds.error.unavailable": "Not available right now. Try again later.",
    "legal-holds.error.other": "That did not work. Try again.",
  },
} satisfies FeatureMessages;
