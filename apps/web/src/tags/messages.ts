import type { FeatureMessages } from "../i18n";

/**
 * Strings of the tags (LV-021). Glossary: "Tag", system tag, team tag, "testing".
 */
export const messages = {
  en: {
    "tags.loading": "Loading…",
    "tags.nav.catalog": "Tag catalog",

    "tags.system.testing": "Test item",
    "tags.system.migrated-history": "Migrated history",

    "tags.chip.system": "(system tag)",
    "tags.chip.systemHint": "System tag: set by KNOTS only. Nobody can add or remove it.",
    "tags.chip.inactiveHint": "Retired tag: it stays on work items but cannot be added again.",
    "tags.chip.remove": "Remove tag {name}",
    "tags.chip.removeIcon": "×",

    "tags.header.label": "Tags",
    "tags.header.none": "None",
    "tags.header.listLabel": "Tags of {id}",

    "tags.picker.add": "Add tag",
    "tags.picker.addPrefix": "Add the tag",
    "tags.picker.empty": "Every active team tag is already on this work item.",
    "tags.picker.failed": "The tag catalog could not be loaded.",
    "tags.picker.full": "This work item already carries 20 tags, the most allowed.",

    "tags.banner.label": "Test item",
    "tags.banner.title": "Test item: not a real incident",
    "tags.banner.body":
      "KNOTS created this work item for a canary, a scenario run or a rehearsal (system tag “testing”). It counts in no SLA, metric, reporting duty or notification, automations only run as a dry run for it, and it is closed automatically.",

    "tags.filter.any": "Tags: any of",
    "tags.filter.none": "Tags: none of",
    "tags.filter.showTesting": "Show test items",
    "tags.filter.showTestingHint":
      "Test items (tag “testing”: canaries, scenario runs, rehearsals) are hidden by default.",

    "tags.color.neutral": "Grey",
    "tags.color.accent": "Teal",
    "tags.color.success": "Green",
    "tags.color.warning": "Amber",
    "tags.color.danger": "Red",

    "tags.catalog.title": "Tag catalog",
    "tags.catalog.intro":
      "Tags label work items across queues, for example a campaign or a third party. Tags are chosen from this catalog, never typed freely, so no client data ends up in a tag.",
    "tags.catalog.forbidden": "The tag catalog is for the SOC. Your role has no access to it.",
    "tags.catalog.readOnly": "Read only: the SOC leads keep this catalog.",
    "tags.catalog.team": "Team tags",
    "tags.catalog.teamIntro":
      "Analysts add and remove these on the work items they work on. Each change is in the activity feed and the audit trail.",
    "tags.catalog.system": "System tags",
    "tags.catalog.systemIntro":
      "Set by KNOTS only, never by a person, not even an admin. So nobody can hide a real incident by marking it as a test.",
    "tags.catalog.teamNote": "active first",
    "tags.catalog.teamTable": "Team tags, active first",
    "tags.catalog.systemNote": "set by KNOTS only",
    "tags.catalog.systemTable": "System tags, set by KNOTS only",
    "tags.catalog.empty": "No team tags yet.",
    "tags.catalog.tag": "Tag",
    "tags.catalog.id": "ID",
    "tags.catalog.idHint":
      "Lower case letters, digits and hyphens, e.g. third-party. Cannot change later.",
    "tags.catalog.label": "Label",
    "tags.catalog.description": "Description",
    "tags.catalog.color": "Colour",
    "tags.catalog.status": "Status",
    "tags.catalog.active": "Active",
    "tags.catalog.inactive": "Retired",
    "tags.catalog.changed": "Last change",
    "tags.catalog.actions": "Actions",
    "tags.catalog.edit": "Edit",
    "tags.catalog.editFor": "Edit {name}",
    "tags.catalog.editTitle": "Edit the tag {name}",
    "tags.catalog.editBody": "The ID {id} stays the same. The change is kept in the audit trail.",
    "tags.catalog.save": "Save",
    "tags.catalog.saving": "Saving…",
    "tags.catalog.activeLabel": "Active: analysts can add it",
    "tags.catalog.activeHint":
      "A retired tag stays on the work items that carry it and can still be removed, but no longer added.",
    "tags.catalog.new": "New team tag",
    "tags.catalog.newIntro": "Available to analysts as soon as it is saved.",
    "tags.catalog.create": "Add to catalog",
    "tags.catalog.created": "{name} added to the catalog.",
    "tags.catalog.exists": "A tag with this ID already exists.",

    "tags.error.failed": "The request failed. Try again.",
    "tags.error.invalidResponse": "The server sent an answer KNOTS could not read.",
    "tags.error.forbidden": "You may not change the tags of this work item.",
    "tags.error.notFound": "This work item or tag does not exist.",
    "tags.error.conflict": "The tags changed in the meantime. Reload and check again.",
    "tags.error.invalid": "The request was not valid.",
    "tags.error.rateLimited": "Too many tag changes. Wait a moment and try again.",
    "tags.error.systemTag": "System tags are set by KNOTS only. Nobody can add or remove them.",
    "tags.error.unknown": "This tag is not in the catalog.",
    "tags.error.inactive": "This tag is retired and can no longer be added.",
    "tags.error.tooMany": "A work item carries at most 20 tags.",
  },
} satisfies FeatureMessages;
