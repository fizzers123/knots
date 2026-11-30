import type { FeatureMessages } from "../i18n";

/**
 * Strings of the advisory view (KN-026). Terms as in docs/glossary.md: advisory,
 * applicability, service, host, threat hunt, vulnerability, team.
 */
export const messages = {
  en: {
    "advisories.panel.title": "Applicability",
    "advisories.panel.intro":
      "KNOTS checks the advisory's criteria against the inventory. The check does not change the advisory: set it to Applicable or Not applicable with the state control.",
    "advisories.panel.loadError": "The applicability result could not be loaded.",
    "advisories.panel.notChecked": "This advisory has not been checked against the inventory yet.",
    "advisories.status.applicable": "Applicable",
    "advisories.status.not_applicable": "Not applicable",
    "advisories.status.unknown": "Unknown",
    "advisories.field.status": "Result",
    "advisories.field.checkedAt": "Checked",
    "advisories.field.criteria": "Criteria",
    "advisories.field.services": "Matched services",
    "advisories.field.hosts": "Matched hosts",
    "advisories.field.message": "Note",
    "advisories.none": "None",
    "advisories.unknownHint":
      "No inventory data was available, so nothing could be concluded. Run the check again later.",

    "advisories.check.run": "Run check",
    "advisories.check.running": "Checking…",
    "advisories.check.done": "Check finished.",
    "advisories.error.closed": "The advisory is closed and can no longer be checked.",
    "advisories.error.noCriteria":
      "The advisory names no criteria (CVE, service, tag or product) to check.",
    "advisories.error.unavailable":
      "The inventory is unavailable right now. Try the check again later.",

    "advisories.children.title": "Hunts and vulnerabilities",
    "advisories.children.notApplicable":
      "Threat hunts and vulnerabilities can be created once the advisory is Applicable.",
    "advisories.children.open": "Create hunts and vulnerabilities",
    "advisories.children.formTitle": "Create hunts and vulnerabilities",
    "advisories.children.intro":
      "Each work item becomes a child of this advisory, with its classification and the affected services.",
    "advisories.children.row": "Work item {number}",
    "advisories.children.type": "Type",
    "advisories.children.type.threat_hunt": "Threat hunt",
    "advisories.children.type.vulnerability": "Vulnerability",
    "advisories.children.itemTitle": "Title",
    "advisories.children.priority": "Priority",
    "advisories.children.team": "Team",
    "advisories.children.dueAt": "Due date (optional)",
    "advisories.children.services": "Affected services",
    "advisories.children.noServices": "No matched services.",
    "advisories.children.addHunt": "Add threat hunt",
    "advisories.children.addVulnerability": "Add vulnerability",
    "advisories.children.huntTitle": "Hunt: {title}",
    "advisories.children.vulnerabilityTitle": "Remediate: {title}",
    "advisories.children.submit": "Create work items",
    "advisories.children.submitting": "Creating…",
    "advisories.children.created": "Created:",
    "advisories.children.empty": "Add at least one threat hunt or vulnerability.",
    "advisories.invalid.title": "Every work item needs a title of at most 300 characters.",
    "advisories.invalid.dueAt": "Enter a valid due date or leave it empty.",
    "advisories.error.notApplicable":
      "The advisory is not Applicable, so no children can be created. It was reloaded.",
    "advisories.error.invalid": "KNOTS rejected the work items. Check the teams and services.",
  },
} satisfies FeatureMessages;
