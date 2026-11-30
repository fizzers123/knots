import type { FeatureMessages } from "../i18n";

/**
 * Strings of the layers (LY-021, NFR-14). Keys start with "layers.". Glossary (ADR 0019):
 * Bronze (what connectors fetched), Silver (what KNOTS made of it), Gold (what people work
 * on and what KNOTS decided); Bronze item, evidence copy, seal, source ceiling, raw view,
 * recorded shadow, reprocessing, layer backend, conformance suite, shipping, gap.
 *
 * In order: the names every layer view shares (LY-021), the justification (BD-001), Admin →
 * Layers, and from `layers.sources.*` on the counts under the layer they count (BD-007).
 */
export const messages = {
  en: {
    "layers.nav.title": "Layers",
    "layers.layer.bronze": "Bronze",
    "layers.layer.silver": "Silver",
    "layers.layer.gold": "Gold",
    "layers.layer.unknown": "Layer not reported",
    "layers.layer.bronze.hint": "What the connectors fetched, as the product sent it.",
    "layers.layer.silver.hint": "What KNOTS made of it: signals, entities, the inventory.",
    "layers.layer.gold.hint":
      "What people work on and what KNOTS decided: work items, decisions, context, actions.",
    "layers.classification.internal": "Internal",
    "layers.classification.confidential": "Confidential",
    "layers.classification.cid": "Client data (CID)",
    "layers.capability.bronze_copy": "Bronze copy",
    "layers.capability.bronze_read": "Bronze read",
    "layers.capability.silver_history": "Silver history",
    "layers.none": "None",
    "layers.notCounted": "Not counted yet",
    "layers.audited": "Kept in the audit trail.",
    "layers.seconds.one": "{count} second",
    "layers.seconds.other": "{count} seconds",
    "layers.days.one": "{count} day",
    "layers.days.other": "{count} days",
    "layers.years.one": "{count} year",
    "layers.years.other": "{count} years",

    "layers.justification.label": "Justification (required)",
    "layers.justification.labelOptional": "Justification (optional)",
    "layers.justification.hint":
      "Why this step is taken, in one paragraph of plain text ({min} to {max} characters). Name the bank's change reference here; change management is outside KNOTS. Kept in the audit trail, never shown as formatted text.",
    "layers.justification.count": "{count} of {max} characters",
    "layers.justification.problem.missing": "A justification is required.",
    "layers.justification.problem.short": "Write at least {min} characters.",
    "layers.justification.problem.long": "The justification is too long.",
    "layers.justification.problem.control":
      "Use one paragraph: no line breaks, tabs or other control characters.",

    "layers.page.title": "Pipeline",
    "layers.page.intro":
      "The platform view of Bronze, Silver and Gold: the backend, the seals, retention and evidence. Counts, ids and hashes only, no business data. Every source opens its capability page, where its notebooks live.",
    "layers.page.capabilities": "Open Platform › Capabilities",
    "layers.grid.title": "Items per source and UTC day",
    "layers.grid.intro":
      "Sources down, under their capability; the last UTC days across, today so far; ▲ where the byte budget dropped payloads (every item is kept with its hash, its payload is not).",
    "layers.grid.caption": "Items per source and UTC day, the last {days} days",
    "layers.grid.total": "{days} days",
    "layers.grid.noCapability": "Not in a capability (KNOTS' own)",
    "layers.grid.dropped": "the byte budget dropped payloads",
    "layers.page.noAccess":
      "Only platform admins, the SOC lead and auditors see the layers. Ask a platform admin if you need this view.",
    "layers.page.readOnly": "Read only: only platform admins can switch a layer backend off.",
    "layers.page.bronzeOff":
      "Bronze recording is switched off in this deployment (emergency off). New items are not kept; signals are stored as before.",
    "layers.page.window": "Counts of the window",

    "layers.backends.title": "Backend in use",
    "layers.backends.intro":
      "The built-in backend keeps Bronze in PostgreSQL and is always active. An external backend keeps a copy only, never client data, and every flow still runs in KNOTS.",
    "layers.backends.caption": "Layer backends",
    "layers.backends.backend": "Backend",
    "layers.backends.state": "State",
    "layers.backends.capabilities": "Keeps",
    "layers.backends.cap": "Highest classification",
    "layers.backends.version": "Version and configuration",
    "layers.backends.shipping": "Shipping",
    "layers.backends.builtin": "(built in)",
    "layers.backends.external": "(external)",
    "layers.backends.active": "Active",
    "layers.backends.inactive": "Inactive",
    "layers.backends.local": "Local, nothing is shipped",
    "layers.backends.lag": "Lag {lag}, {unshipped} items not shipped yet",

    "layers.retention.title": "Retention",
    "layers.retention.intro":
      "How long Bronze items are kept. Set in the deployment; a longer retention needs the owner's approval.",
    "layers.retention.unlinked": "Items not linked to a work item",
    "layers.retention.linked": "Items of linked signals",
    "layers.retention.linkedValue": "As long as the work item",
    "layers.retention.testing": "Canary items",
    "layers.retention.seals": "Seals",
    "layers.retention.budget": "Budget per source and day",

    "layers.sources.empty": "No source delivered items in the window.",
    "layers.sources.source": "Source",
    "layers.sources.ceiling": "Classification (ceiling)",
    "layers.sources.bronze": "Bronze items",
    "layers.sources.size": "Size",
    "layers.sources.dropped": "Payloads dropped (budget)",
    "layers.sources.notRecorded": "Not recorded in Bronze (KNOTS itself is the source)",
    "layers.bronze.title": "Bronze items per source",
    "layers.bronze.intro":
      "What the intake kept of each source in the window, its size and the payloads the budget dropped.",
    "layers.bronze.caption": "Bronze items per source in the window",
    "layers.silver.intro":
      "What the Silver flow made of each source's Bronze items in the window: signals, and the items it ignored, rejected or found duplicate.",
    "layers.silver.caption": "Silver per source in the window",
    "layers.silver.signals": "Signals",
    "layers.silver.ignored": "Ignored",
    "layers.silver.rejected": "Rejected",
    "layers.silver.duplicates": "Duplicates",
    "layers.gold.intro": "The work items each source's signals opened or joined in the window.",
    "layers.gold.caption": "Gold per source in the window",
    "layers.gold.opened": "Work items opened",
    "layers.gold.joined": "Signals joined",

    "layers.seals.title": "Seals and integrity",
    "layers.seals.intro":
      "Every hour, each source's Bronze items are sealed with a count and a root hash in the audit chain. Every read checks the hash again.",
    "layers.seals.sealed": "Hours sealed",
    "layers.seals.verified": "Hours verified",
    "layers.seals.failed": "Hours that failed the check",
    "layers.seals.last": "Last seal",
    "layers.integrity.failures": "Reads stopped by a hash mismatch",
    "layers.integrity.failedNote":
      "A check failed. The items were not shown or replayed, and each failure is in the audit trail.",
    "layers.integrity.okNote": "No check failed in the window.",
    "layers.evidence.items": "Evidence copies kept with work items",

    "layers.gaps.title": "Gaps",
    "layers.gaps.intro":
      "Bronze items purged locally before an external backend received them. Only an external backend can have gaps.",
    "layers.gaps.none": "No gaps.",
    "layers.gaps.caption": "Gaps per backend, source and day",
    "layers.gaps.day": "Day (UTC)",
    "layers.gaps.count": "Items",

    "layers.daily.title": "Bronze per source and day",
    "layers.daily.intro":
      "Bronze volume per source and UTC day. Canary items count nowhere. Beyond the budget, items keep their metadata and hash only.",
    "layers.daily.caption": "Bronze per source and day, last {days} days",
    "layers.daily.empty": "No Bronze items in these days.",
    "layers.daily.items": "Items",
    "layers.daily.outcomes": "Outcome of the Silver step",
    "layers.daily.outcomeValue":
      "{emitted} emitted, {ignored} ignored, {rejected} rejected, {duplicate} duplicates",
    "layers.daily.awaiting": ", {awaiting} awaiting their outcome",

    "layers.external.heading": "External backend",
    "layers.external.intro":
      "A backend outside PostgreSQL is activated with a passing conformance report, the owner's approval and a second platform admin. Any platform admin can switch it off at once.",
    "layers.external.none":
      "No external backend. Bronze and Silver stay in this deployment's PostgreSQL.",
    "layers.external.title": "Backend {backend}",

    "layers.shipping.title": "Shipping",
    "layers.shipping.none": "Nothing shipped yet.",
    "layers.shipping.caption": "Shipping to {backend} per source",
    "layers.shipping.lastShipped": "Last shipped",
    "layers.shipping.lastReconciled": "Last reconciled",
    "layers.shipping.lag": "Lag",
    "layers.shipping.unshipped": "Not shipped yet",
    "layers.shipping.mismatched": "Hours that differ",
    "layers.shipping.gaps": "Gaps",

    "layers.reports.title": "Conformance reports",
    "layers.reports.none": "No conformance report uploaded.",
    "layers.reports.passed": "Passed",
    "layers.reports.failed": "Failed",
    "layers.reports.summary": "Adapter {version}, {environment}: {passed} of {total} cases passed",
    "layers.reports.environment.ci": "CI run",
    "layers.reports.environment.deployment": "run in this deployment",
    "layers.reports.facts": "Uploaded by {user}, signed with key {key}, ran",
    "layers.reports.config": "configuration",
    "layers.reports.sha": "report",
    "layers.reports.signatureVerified": "signature verified",
    "layers.reports.signatureUnverified": "signature not verified: it activates nothing",
    "layers.reports.cases": "Cases",
    "layers.reports.casePassed": "{case}: passed",
    "layers.reports.caseFailed": "{case}: failed",
    "layers.case.ship_idempotent": "Shipping twice stores once",
    "layers.case.read_back_hash": "Read back with the same hash",
    "layers.case.classification_cap": "Nothing above the classification cap",
    "layers.case.field_allowlist": "Only allowed fields",
    "layers.case.purge_effective": "Purge removes the items",
    "layers.case.linked_not_shipped_twice": "Linked items not shipped twice",
    "layers.case.outage_bounded": "An outage stays bounded",
    "layers.case.testing_marked": "Canary items marked",
    "layers.case.no_values_in_logs": "No values in logs",
    "layers.case.egress_only_instance": "Egress through its instance only",

    "layers.activations.title": "Activation history",
    "layers.activations.none": "Never activated.",
    "layers.activations.caption": "Activations and deactivations of {backend}, newest first",
    "layers.activations.at": "When",
    "layers.activations.kind": "Step",
    "layers.activations.kind.activate": "Activated",
    "layers.activations.kind.deactivate": "Deactivated",
    "layers.activations.people": "Who",
    "layers.activations.why": "Justification and reason",
    "layers.activations.activatedBy":
      "{actor} activated it; {requester} uploaded the report; {owner} approved for the owner",
    "layers.activations.deactivatedBy": "{actor} deactivated it",

    "layers.deactivate.action": "Deactivate {backend}",
    "layers.deactivate.title": "Deactivate the backend {backend}",
    "layers.deactivate.body":
      "Shipping stops within seconds; Bronze stays in this deployment as before. Nothing is deleted at the backend by this step.",
    "layers.deactivate.submit": "Deactivate now",
    "layers.deactivate.reason": "Reason (required)",
    "layers.deactivate.done": "{backend} is deactivated.",
    "layers.deactivate.adminsOnly": "A platform admin can deactivate this backend at once.",

    "layers.error.failed": "The request failed. Try again.",
    "layers.error.invalid": "The request was not valid. Check the fields.",
    "layers.error.invalidResponse": "The server sent an answer KNOTS could not read.",
    "layers.error.forbidden": "Your role may not do this.",
    "layers.error.notFound": "This does not exist or is not visible to you.",
    "layers.error.conflict": "This changed in the meantime. Reload and check again.",
    "layers.error.rateLimited": "Too many requests. Wait a moment and try again.",
    "layers.refusal.not_active": "The backend is not active any more.",
    "layers.refusal.builtin_backend": "The built-in backend is always active.",
    "layers.refusal.no_rule": "Your role may not do this.",
    "layers.refusal.justification_missing": "A justification of 20 to 2000 characters is required.",
  },
} satisfies FeatureMessages;
