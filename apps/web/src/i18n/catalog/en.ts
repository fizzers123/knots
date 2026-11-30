/**
 * Core English catalog: shell and shared strings. Feature strings live in
 * src/<feature>/messages.ts and are merged in by the registry (see README).
 * Plural forms use `<key>.<Intl.PluralRules category>`, selected by the `count` param.
 */
export const en = {
  /** The product name (docs/history/knots/KNOTS_BACKLOG.md D1, ADR 0010). Always in capitals. */
  "app.name": "KNOTS",
  "app.tagline": "One platform. Every security process. Connected.",

  "common.retry": "Try again",
  "common.loading": "Loading…",

  "capability.detection": "Detection",
  "capability.orchestration": "Orchestration",
  "capability.firewall_policy": "Firewall policy",
  "capability.identity": "Identity management",
  "capability.ueba": "UEBA",
  "capability.sandbox": "Sandbox",
  "capability.ticketing": "Ticketing",
  "capability.other": "Other",

  /**
   * The step provider `builtin` of each capability (SIMPLE S1). Tracking is always KNOTS;
   * where a connector does the step, the UI names the product instead.
   */
  "capability.simple.detection": "KNOTS Simple Detection",
  "capability.simple.orchestration": "KNOTS Simple Orchestration",
  "capability.simple.firewall_policy": "KNOTS Simple Firewall Rule Management",
  "capability.simple.identity": "KNOTS Simple Identity Governance",
  "capability.simple.ueba": "KNOTS Simple UEBA",
  "capability.simple.sandbox": "KNOTS Simple Sandbox",
  "capability.simple.ticketing": "KNOTS",

  "entityKind.user": "User",
  "entityKind.device": "Device",
  "entityKind.ip": "IP address",
  "entityKind.domain": "Domain",
  "entityKind.file": "File",
  "entityKind.process": "Process",
  "entityKind.mail": "Mail",
  "entityKind.firewall_rule": "Firewall rule",
  "entityKind.zone": "Zone",
  "entityKind.vulnerability": "Vulnerability",
  "entityKind.share": "Share",
  "entityKind.group": "Group",
  "entityKind.application": "Application",
  "entityKind.service": "Service",
  "entityKind.service_instance": "Service instance",
  "entityKind.unknown": "Entity",

  "shell.skipToContent": "Skip to main content",
  "shell.home": "KNOTS home",
  "shell.menu.open": "Open navigation",
  "shell.menu.close": "Close navigation",
  "shell.user.signedInAs": "Signed in as {name}",
  "shell.user.signOut": "Sign out",
  /** The user menu (RD-003): the initials open the theme, the shortcuts and sign-out. */
  "shell.user.menu": "Account and settings",
  "shell.user.menuOf": "Account and settings of {name}",

  /** The signed-out page (GP-003): what the page may promise about the IdP's SSO session. */
  "shell.signedOut.title": "You are signed out of KNOTS",
  "shell.signedOut.ended":
    "Your single sign-on session has ended too. The next sign-in asks for your password again.",
  "shell.signedOut.ssoOpen":
    "KNOTS could not end your single sign-on session at the identity provider. It may still be open, so anyone at this browser could sign in again without your password. Close all browser windows to end it.",
  "shell.signedOut.signIn": "Sign in again",
  "shell.signedOut.failed.title": "Sign-out not confirmed",
  "shell.signedOut.failed.body":
    "KNOTS could not be reached, so your session may still be active. Try again, or close all browser windows.",
  "shell.signedOut.failed.retry": "Sign out again",
  /** FT-094: a sign-in came back that KNOTS refused (too old, or not this browser's). */
  "shell.signedOut.loginExpired.title": "Sign-in not completed",
  "shell.signedOut.loginExpired.body":
    "The sign-in page was open too long, or the sign-in was started again in another tab, so KNOTS did not accept it. You are not signed in. Sign in again.",

  "shell.shortcuts.open": "Keyboard shortcuts",
  "shell.shortcuts.buttonText": "?",
  "shell.shortcuts.title": "Keyboard shortcuts",
  "shell.shortcuts.close": "Close",
  "shell.shortcuts.then": "then",
  "shell.shortcuts.note":
    "Shortcuts do nothing while you type in a field or a dialog is open. Approving, running actions and changing a state always need a button.",
  "shell.shortcuts.group.global": "Everywhere",
  "shell.shortcuts.group.list": "Work item lists",
  "shell.shortcuts.group.ticket": "Work item page",
  "shell.shortcuts.help": "Show this help",
  "shell.shortcuts.search": "Search work items, devices, users",
  "shell.shortcuts.goAssigned": "Go to Assigned to me",
  "shell.shortcuts.goTeam": "Go to my team's queue",
  "shell.shortcuts.goApprovals": "Go to Approvals",
  "shell.shortcuts.list.next": "Next work item",
  "shell.shortcuts.list.previous": "Previous work item",
  "shell.shortcuts.list.open": "Open the selected work item",
  "shell.shortcuts.ticket.tabs": "Open the context tabs in order",
  "shell.shortcuts.ticket.comment": "Write a comment",
  "shell.shortcuts.ticket.assign": "Assign to me (asks first)",

  "shell.theme.label": "Theme",
  "shell.theme.system": "System",
  "shell.theme.light": "Light",
  "shell.theme.dark": "Dark",

  "shell.nav.label": "Main navigation",
  "shell.nav.myWork": "My work",
  "shell.nav.compliance": "Compliance",
  "shell.nav.complianceFrameworks": "Control frameworks",
  /**
   * One control framework: "NIS2 measures" (its name's first word); two or more: the
   * general "Control frameworks" above (docs/history/redesign/REDESIGN_BACKLOG.md section 2).
   */
  "shell.nav.frameworkMeasures": "{framework} measures",
  "shell.nav.complianceReporting": "Reporting deadlines",
  "shell.nav.ownerReview": "Owner review",
  "shell.nav.portal": "Portal",
  "shell.nav.portalStart": "Start",
  /** Today's "Admin" (ADR 0020 U3); its Layers page is the Pipeline. */
  "shell.nav.platform": "Platform",
  "shell.nav.pipeline": "Pipeline",
  "shell.nav.readOnly": "read only",
  "shell.nav.groupTotal.one": "{count} work item in this group",
  "shell.nav.groupTotal.other": "{count} work items in this group",
  "shell.nav.approvals": "Approvals",
  "shell.nav.auditTrail": "Audit trail",
  "shell.nav.count": "{count}",
  "shell.nav.waitingCount.one": "{count} waiting for your decision",
  "shell.nav.waitingCount.other": "{count} waiting for your decision",
  "shell.rule.title": "Firewall rule #{number}",
  "shell.rule.loading": "Looking up firewall rule #{number}…",
  "shell.rule.notFound": "No firewall rule #{number} is visible to you.",
  "shell.rule.choose": "Rule #{number} exists on several firewalls. Choose one:",
  "shell.rule.error": "Firewall rules could not be loaded.",
  "shell.nav.queuesLoading": "Loading queues…",
  "shell.nav.queuesError": "Queues could not be loaded.",
  "shell.nav.queuesEmpty": "No queues available.",
  "shell.nav.queueCount.one": "{count} work item",
  "shell.nav.queueCount.other": "{count} work items",

  /** The topics of the teams (ADR 0020 U3, U4): one sidebar group per topic. */
  "shell.topic.detection_response": "Detection and response",
  "shell.topic.network_firewall": "Network and firewall",
  "shell.topic.identity": "Identity",
  "shell.topic.exposure": "Exposure",
  "shell.topic.data_protection": "Data protection",
  /** AN-063: HR Employee Relations and Legal, who decide the steps of an insider case. */
  "shell.topic.hr_legal": "HR and Legal",

  /** New ▾ in the top bar: the work item types the role creates by hand (creatableTypes). */
  "shell.new.button": "New",
  "shell.new.all": "All work item types…",

  /** The command palette slot (RD-010 fills it): the search field opens it, as Ctrl K does. */
  "shell.palette.open": "Search or jump to",
  "shell.palette.placeholder": "Search work items, devices, rules, pages…",
  "shell.palette.key": "Ctrl K",

  "shell.search.label": "Search work items, devices, users and more",
  "shell.search.placeholder": "Search work items, devices, users…",
  "shell.search.hint": "Type at least {min} characters. Press / or Ctrl+K to search from anywhere.",
  "shell.search.results": "Search results",
  "shell.search.groupTickets": "Work items",
  "shell.search.groupEntities": "Devices, users and more",
  "shell.search.searching": "Searching…",
  "shell.search.empty": "No results for “{query}”.",
  "shell.search.error": "Search is unavailable. Try again later.",
  "shell.search.count.one": "{count} result",
  "shell.search.count.other": "{count} results",

  "shell.home.title": "Home",

  "shell.notFound.title": "Page not found",
  "shell.notFound.body": "This page does not exist or is not available yet.",
  "shell.notFound.back": "Back to Home",

  "shell.error.title": "Something went wrong",
  "shell.error.body": "This view could not be shown. Reload the page or try again later.",
} as const;

export type CoreMessageKey = keyof typeof en;
