import type { FeatureMessages } from "../i18n";

/**
 * Strings of the UI kit (RD-004): window controls, page header, badges, tabs. Callers pass
 * their own titles and labels already translated; only the kit's own words live here.
 *
 * - Window controls (ADR 0020 U2) take the window title as a parameter, so every control
 *   has a unique accessible name on a page with several windows.
 * - Badges say status in words; it never depends on colour alone (ADR 0020 U1).
 * - The SLA clock has its visible mono text (`ui.sla.*`), then the sentence a screen
 *   reader hears (`ui.sla.said.*`).
 */
export const messages = {
  en: {
    "ui.window.collapse": "Collapse {title}",
    "ui.window.expand": "Expand {title}",
    "ui.window.open": "Open {title} over the page",
    "ui.window.restore": "Restore {title}",
    "ui.window.hide": "Hide {title} from Home",

    "ui.breadcrumbs.label": "Breadcrumb",
    "ui.browse.label": "Browse the list",
    "ui.browse.back": "← {list}",
    "ui.browse.position": "{position} of {total}",
    "ui.browse.previous": "Previous",
    "ui.browse.next": "Next",

    "ui.severity.critical": "Critical",
    "ui.severity.high": "High",
    "ui.severity.medium": "Medium",
    "ui.severity.low": "Low",
    "ui.classification.internal": "Internal",
    "ui.classification.confidential": "Confidential",
    "ui.classification.cid": "Client data",
    "ui.layer.bronze": "Bronze",
    "ui.layer.silver": "Silver",
    "ui.layer.gold": "Gold",
    "ui.warning.prefix": "Warning:",

    "ui.sla.met": "met",
    "ui.sla.none": "none",
    "ui.sla.hoursMinutes": "{hours} h {minutes}",
    "ui.sla.days": "{days} d",
    "ui.sla.overdue": "−{time}",
    "ui.sla.said.met": "SLA met",
    "ui.sla.said.none": "No SLA",
    "ui.sla.said.running": "SLA due in {time}",
    "ui.sla.said.atRisk": "SLA at risk, due in {time}",
    "ui.sla.said.breached": "SLA breached {time} ago",

    "ui.tabs.count.one": "{count} item",
    "ui.tabs.count.other": "{count} items",
  },
} as const satisfies FeatureMessages;
