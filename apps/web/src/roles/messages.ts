import type { FeatureMessages } from "../i18n";

/**
 * Strings of role activation (LV-041): the top bar's "Working as" switcher, the activation
 * dialog, "My role activations" and the environment banner. Terms follow docs/glossary.md.
 */
export const messages = {
  en: {
    "roles.role.employee": "Employee",
    "roles.role.analyst_l1": "SOC L1",
    "roles.role.analyst_l2": "SOC L2",
    "roles.role.incident_responder": "Incident responder",
    "roles.role.approver": "Approver",
    "roles.role.soc_lead": "SOC lead",
    "roles.role.auditor": "Auditor",
    "roles.role.platform_admin": "Platform admin",
    "roles.role.hr_case_officer": "HR case officer",
    "roles.role.legal_counsel": "Legal counsel",

    "roles.switcher.workingAs": "Working as:",
    "roles.switcher.more": "+{count}",
    "roles.switcher.noRole": "no role",
    "roles.switcher.activateToWork": "Activate a role to work",
    "roles.switcher.noRoleIntro":
      "No role is active: you see at most what an employee sees. Activate one of your roles to work.",
    "roles.switcher.label": "Working as",
    "roles.switcher.current": "{roles}. Opens your roles to switch.",
    "roles.switcher.currentLeft": "{roles}, {left}. Opens your roles to switch.",
    "roles.switcher.title": "Your roles",
    "roles.switcher.intro":
      "You work only in the roles you switch on. Each one runs for a time box and ends by itself.",
    "roles.switcher.active": "Active",
    "roles.switcher.available": "You can switch on",
    "roles.switcher.always": "Always on",
    "roles.switcher.endsAt": "Ends at {time}",
    "roles.switcher.activate": "Activate…",
    "roles.switcher.activateLabel": "Activate {role}",
    "roles.switcher.deactivate": "Deactivate",
    "roles.switcher.deactivateLabel": "Deactivate {role}",
    "roles.switcher.stepUpHint": "Needs a fresh sign-in with MFA.",
    "roles.switcher.myActivations": "My role activations",
    "roles.switcher.close": "Close",
    "roles.switcher.deactivated": "{role} is no longer active.",
    "roles.switcher.activated": "You now also work as {role}.",
    "roles.switcher.expired": "{roles} ended: the time box ran out.",
    "roles.switcher.dropped": "{roles} is no longer active.",

    "roles.conflict.auditor_alone": "{role} works alone. Deactivate {conflicts} first.",
    "roles.conflict.case_role_alone": "{role} works alone. Deactivate {conflicts} first.",
    "roles.conflict.platform_admin_separate":
      "{role} is never active together with a business role. Deactivate {conflicts} first.",
    "roles.conflict.other": "{role} cannot be active with {conflicts}. Deactivate it first.",

    "roles.left.hours": "{hours} h left",
    "roles.left.hoursMinutes": "{hours} h {minutes} min left",
    "roles.left.minutes": "{minutes} min left",
    "roles.left.underMinute": "under 1 min left",
    "roles.left.ended": "ended",

    "roles.duration.minutes": "{minutes} min",
    "roles.duration.hours.one": "{count} hour",
    "roles.duration.hours.other": "{count} hours",
    "roles.duration.hoursMinutes": "{hours} h {minutes} min",

    "roles.dialog.title": "Activate a role",
    "roles.dialog.description":
      "The role is active for the time you choose, then it ends by itself. Your justification and the work item go into the audit trail.",
    "roles.dialog.role": "Role",
    "roles.dialog.duration": "For how long",
    "roles.dialog.durationHint": "At most {max}. It also ends when you sign out.",
    "roles.dialog.durationDefault": "{label} (default)",
    "roles.dialog.justification": "Justification",
    "roles.dialog.justificationHint":
      "Why you need the role now, in one line (at most 200 characters). No client data.",
    "roles.dialog.ticket": "Work item (optional)",
    "roles.dialog.ticketHint": "For example SEC-INC-1234. It gets a note that you took the role.",
    "roles.dialog.stepUpNote":
      "{role} needs a fresh sign-in with MFA. KNOTS asks for it when you activate.",
    "roles.dialog.submit": "Activate",
    "roles.dialog.pending": "Activating…",
    "roles.dialog.cancel": "Cancel",
    "roles.dialog.resuming": "You confirmed your sign-in. Activating {role}…",
    "roles.dialog.error.justificationShort": "Write at least 3 characters.",
    "roles.dialog.error.ticketFormat": "Use a work item number such as SEC-INC-1234.",
    "roles.dialog.noRoles": "Every role you hold is already active.",

    "roles.stepUp.title": "Confirm your sign-in",
    "roles.stepUp.body":
      "{role} is a privileged role. Sign in again with your one-time code; KNOTS then activates the role with what you entered here.",
    "roles.stepUp.action": "Confirm sign-in",

    "roles.error.generic": "The role could not be changed. Try again.",
    "roles.error.stepUp": "This role needs a fresh sign-in with MFA.",
    "roles.error.notEligible":
      "You are not eligible for this role. Your identity provider decides that.",
    "roles.error.conflict":
      "{role} cannot be active together with {conflicts}, which is active in one of your sessions. End it there first.",
    "roles.error.alreadyActive": "This role is already active.",
    "roles.error.alwaysActive": "This role is always active.",
    "roles.error.notActive": "This role is not active any more.",
    "roles.error.durationTooLong": "That is too long for this role. At most {max}.",
    "roles.error.durationTooShort": "The time box is at least 15 minutes.",
    "roles.error.clientData":
      "The justification looks like it contains client data (an account, card or AHV number). Leave it out.",
    "roles.error.tooLong": "The justification is too long: at most 200 characters.",
    "roles.error.empty": "Write a justification.",
    "roles.error.ticketUnknown": "There is no such work item, or you cannot read it.",
    "roles.error.rateLimited": "Too many role changes in a short time. Wait a few minutes.",
    "roles.error.signedOut": "Your session has ended. Sign in again.",
    "roles.error.forbidden": "You may not change this role.",

    "roles.page.title": "My role activations",
    "roles.page.titleAll": "Role activations",
    "roles.page.intro":
      "Every time a role of yours was switched on, why, and how it ended. The audit trail holds the same.",
    "roles.page.introAuditor":
      "As auditor you see everyone's activations. Each time you open this list, the read is recorded in the audit trail.",
    "roles.page.window": "Activations",
    "roles.page.note": "newest first",
    "roles.page.loading": "Loading role activations…",
    "roles.page.error": "The role activations could not be loaded.",
    "roles.page.empty": "No role activations yet.",
    "roles.page.caption": "Role activations, newest first",
    "roles.page.col.person": "Person",
    "roles.page.col.role": "Role",
    "roles.page.col.started": "Started",
    "roles.page.col.ends": "Ends or ended",
    "roles.page.col.status": "Status",
    "roles.page.col.justification": "Justification",
    "roles.page.col.ticket": "Work item",
    "roles.page.status.active": "Active",
    "roles.page.status.deactivated": "Deactivated",
    "roles.page.status.expired": "Expired",
    "roles.page.status.session_ended": "Signed out",
    "roles.page.status.ineligible": "Removed in the identity provider",
    "roles.page.status.lapsed": "Ended",
    "roles.page.reason.default": "Default at sign-in",
    "roles.page.none": "None",
    "roles.page.more": "Showing the newest {count}.",

    "roles.banner.label": "Environment",
    "roles.banner.demo": "DEMO",
    "roles.banner.demoTitle": "A demo with a fictional bank. Not for production.",
    "roles.banner.test": "TEST",
    "roles.banner.testTitle": "A test environment. Not for production.",
    "roles.banner.noMfa": "Demo: no MFA",
    "roles.banner.noMfaTitle":
      "This demo stack accepts a password alone, without a one-time code, for sign-in and step-up. A real stack never does.",
  },
} satisfies FeatureMessages;
