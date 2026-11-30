import { adminRoutePaths } from "../admin/paths";
import { breachRoutePaths } from "../breaches/paths";
import { readsConnectors } from "../connectors/permissions";
import { creatableTypes } from "../create/creatable";
import { ctiRoutePaths } from "../cti/paths";
import { layersRoutePaths } from "../layers/paths";
import { legalHoldRoutePaths } from "../legal-holds/paths";
import { groupQueues, type CapabilityKey } from "../shell/groupQueues";
import { routePaths } from "../shell/paths";
import { suppressionsMenuLinks } from "../suppressions/menu";
import type { Queue } from "../shell/queries";
import { tagRoutePaths } from "../tags/paths";
import { allows, hasBusinessRole, knownRoles } from "./policy";

export type SectionId =
  "myWork" | "involved" | "create" | "teams" | "compliance" | "automations" | "admin" | "portal";

export interface PageLink {
  kind: "page";
  /** Stable id for tests and React keys. */
  id: string;
  to: string;
  params?: Readonly<Record<string, string>>;
  labelKey: string;
  /** A count shown next to the label ("Approvals 3"); left out when unknown. */
  count?: number;
}

export interface QueueLink {
  kind: "queue";
  queue: Queue;
}

export type MenuLink = PageLink | QueueLink;

/** A titled group inside a section ("My teams", or one capability under "Teams"). */
export interface MenuGroup {
  id: string;
  labelKey: string;
  links: MenuLink[];
}

export interface MenuSection {
  id: SectionId;
  headingKey: string;
  links: MenuLink[];
  groups: MenuGroup[];
  /** This section shows the queues' loading, error and empty state. */
  queueStatus: boolean;
}

export interface MenuInput {
  roles: readonly string[];
  groupIds: readonly string[];
  /** `undefined` while the queues load or after they failed. */
  queues: readonly Queue[] | undefined;
  /** What the approvals inbox lists for the caller (`listApprovalInbox`); unknown if left out. */
  approvalsCount?: number | undefined;
}

export const SECTION_HEADINGS: Readonly<Record<SectionId, string>> = {
  myWork: "shell.nav.myWork",
  involved: "home.nav.involved",
  create: "home.nav.create",
  teams: "home.nav.teams",
  compliance: "shell.nav.compliance",
  automations: "home.nav.automations",
  admin: "home.nav.admin",
  portal: "home.nav.portal",
};

const page = (
  id: string,
  to: string,
  labelKey: string,
  params?: Readonly<Record<string, string>>,
  count?: number,
): PageLink => ({
  kind: "page",
  id,
  to,
  labelKey,
  ...(params === undefined ? {} : { params }),
  ...(count === undefined ? {} : { count }),
});

const queueLinks = (queues: readonly Queue[]): QueueLink[] =>
  queues.map((queue) => ({ kind: "queue", queue }));

/** True if the role set reads work items, so the API lists queues for it. */
export function readsQueues(roles: readonly string[]): boolean {
  return allows(roles, "ticket.read");
}

/**
 * One "Approvals" entry replaces the queue "Waiting for my approval" and the page "Pending
 * approvals" (UX WP3). It is offered to roles that decide action runs or access sessions,
 * and to anyone the API lists the approvals queue for: an `employee` who is a line manager
 * or service owner with a routed step.
 */
export function showsApprovals(roles: readonly string[], queues: readonly Queue[] | undefined) {
  const known = knownRoles(roles);
  return (
    allows(known, "action_run.decide") ||
    allows(known, "access_session.decide") ||
    (queues ?? []).some((queue) => queue.kind === "approvals")
  );
}

/** The count of the "Approvals" entry: the inbox, else the approvals queue, else unknown. */
export function approvalsCount(
  queues: readonly Queue[] | undefined,
  inbox: number | undefined,
): number | undefined {
  return inbox ?? queues?.find((queue) => queue.kind === "approvals")?.count;
}

/** Internal audit reads the audit trail (`/audit`, WP4); nobody else gets the entry. */
export function readsAuditTrail(roles: readonly string[]): boolean {
  return knownRoles(roles).includes("auditor");
}

/**
 * The analyst run's pages (AN-041) start here. Each entry is shown only to a reader the
 * page's API serves (deny by default, NFR-04), from the session's roles and teams, as the
 * entries above. The rules are those of the analyst `rbac` version (`config/rbac/next/`,
 * ADR 0028 PD4 and PD7, ADR 0029 IR3 and IR7); before it is in PROD the case roles cannot be
 * activated, and the API answers 404 or 403 to the others, which each page explains.
 * `menu.test.ts` reads that version and fails when these mirrors and the content disagree.
 * The API decides every request anyway.
 *
 * `groupBoundApprovers` (`config/rbac/next/approvals.yaml`): the DPO teams. An `approver`
 * works `data_breach` (and so reads the register) only as a member of one of them: the
 * floor `PolicySet.work_scope` (AN-015, AN-040).
 */
export const DPO_TEAMS: readonly string[] = ["dpo-ch", "dpo-eu"];

/** `needToKnow.insider` (`config/rbac/next/attributes.yaml`): the owning team of the cases. */
export const INSIDER_TEAMS: readonly string[] = ["insider-risk"];
/** `needToKnow.insider.roles`: the SOC roles that work a case of the owning team. */
export const INSIDER_INVESTIGATORS: readonly string[] = [
  "analyst_l2",
  "incident_responder",
  "soc_lead",
];
/** The case roles (ADR 0029 IR3): `insider.case_read` while named on a case or a step pending. */
export const CASE_ROLES: readonly string[] = ["hr_case_officer", "legal_counsel"];

/**
 * The insider cases page: the cases `listTicketStubs` lists for the caller (AN-023), each
 * linked to its case page. Registered by `src/insider/routes.tsx` (AN-041 contract diff 1).
 */
export const INSIDER_CASES_PATH = "/insider-cases";

/**
 * The breach register (AN-014, `listBreachRegister`): `auditor`, and an `approver` of a DPO
 * team.
 */
export function readsBreachRegister(roles: readonly string[], groupIds: readonly string[]) {
  const known = knownRoles(roles);
  return (
    known.includes("auditor") ||
    (known.includes("approver") && groupIds.some((id) => DPO_TEAMS.includes(id)))
  );
}

/** The legal holds (AN-025, `listLegalHolds`, `legal_hold.read`): Legal and internal audit. */
export function readsLegalHolds(roles: readonly string[]): boolean {
  const known = knownRoles(roles);
  return known.includes("legal_counsel") || known.includes("auditor");
}

/**
 * The insider case work: HR and Legal (`insider.case_read` on the cases they are named on or
 * have a step pending), and an investigating role of the owning team. Internal audit reads
 * the cases pseudonymised but works none: it finds their stubs in the team queues.
 */
export function worksInsiderCases(roles: readonly string[], groupIds: readonly string[]) {
  const known = knownRoles(roles);
  return (
    known.some((role) => CASE_ROLES.includes(role)) ||
    (known.some((role) => INSIDER_INVESTIGATORS.includes(role)) &&
      groupIds.some((id) => INSIDER_TEAMS.includes(id)))
  );
}

/** The CTI sources (`getCtiInstances`, `connector.read`): the page's own readers. */
export function readsCtiInstances(roles: readonly string[]): boolean {
  return readsConnectors(knownRoles(roles));
}

/**
 * The menu per role (KN-021). A pure function of the caller's roles and teams (`GET /me`)
 * and the queues the API lists for them (`GET /queues`), so it can be tested per role.
 * Each section appears only for roles the policy lets use it (see ./policy.ts); queues
 * come from the server, which applies the same policy to them.
 */
export function buildMenu({
  roles,
  groupIds,
  queues,
  approvalsCount: inboxCount,
}: MenuInput): MenuSection[] {
  const known = knownRoles(roles);
  const grouped = groupQueues(queues ?? [], groupIds);
  const sections: MenuSection[] = [];
  const add = (id: SectionId, links: MenuLink[], groups: MenuGroup[] = [], queueStatus = false) => {
    if (links.length > 0 || groups.length > 0 || queueStatus) {
      sections.push({ id, headingKey: SECTION_HEADINGS[id], links, groups, queueStatus });
    }
  };

  const portalLinks: MenuLink[] = allows(known, "portal.create")
    ? [
        page("portal-report", routePaths.portalReport, "home.nav.portalReport"),
        page("portal-access", routePaths.portalAccess, "home.nav.portalAccess"),
        page("portal-firewall", routePaths.portalFirewall, "home.nav.portalFirewall"),
        page("portal-requests", routePaths.portalRequests, "home.nav.portalRequests"),
      ]
    : [];
  /** Staff without a business role use KNOTS through the portal: it comes first for them. */
  const portalFirst = !hasBusinessRole(known);
  if (portalFirst) add("portal", portalLinks);

  /** The approvals queue is not listed itself: the one "Approvals" entry stands for it. */
  const myWork: MenuLink[] = queueLinks(
    grouped.personal.filter((queue) => queue.kind !== "approvals"),
  );
  if (showsApprovals(known, queues)) {
    myWork.push(
      page(
        "approvals",
        routePaths.approvals,
        "shell.nav.approvals",
        undefined,
        approvalsCount(queues, inboxCount),
      ),
    );
  }
  if (allows(known, "shift_handover.read")) {
    myWork.push(page("shift-handovers", routePaths.shiftHandovers, "home.nav.shiftHandovers"));
  }
  myWork.push(...suppressionsMenuLinks((action) => allows(known, action)));
  if (worksInsiderCases(known, groupIds)) {
    myWork.push(page("insider-cases", INSIDER_CASES_PATH, "insider.stub.rows"));
  }
  const myTeams: MenuGroup[] =
    grouped.myTeams.length === 0
      ? []
      : [{ id: "my-teams", labelKey: "home.nav.myTeams", links: queueLinks(grouped.myTeams) }];
  add("myWork", myWork, myTeams, readsQueues(known));

  add("involved", queueLinks(grouped.involved));

  add(
    "create",
    creatableTypes(known).map((type) =>
      page(`create-${type}`, routePaths.createTicket, `create.type.${type}`, {
        ticketType: type,
      }),
    ),
  );

  add(
    "teams",
    [],
    grouped.byCapability.map((group: { capability: CapabilityKey; queues: Queue[] }) => ({
      id: `capability-${group.capability}`,
      labelKey: `capability.${group.capability}`,
      links: queueLinks(group.queues),
    })),
  );

  /**
   * Platform › Capabilities (NB-070, ADR 0021 section 8): one page per capability, with
   * its notebooks. Sources, Connectors and Flows merged into it; their URLs redirect
   * there. Which logic decides in PROD is audit evidence, so internal audit reads it
   * (`flow.read`, the same roles as `capability.read`) next to the audit trail; operators
   * find it under "Admin" below. The sidebar shows both under Platform (RD-003).
   */
  const capabilities = page(
    "admin-capabilities",
    adminRoutePaths.capabilities,
    "admin.nav.capabilities",
  );
  /** The topology (GP-011): the live star, read only, for the same three roles. */
  const topology = page("admin-topology", adminRoutePaths.topology, "admin.nav.topology");
  /**
   * Access configuration (CF-030): the versioned access rules. Readers by the pipeline's
   * rules in code (G17): platform admins and SOC leads under "Admin"; auditors, and the
   * approvers who approve wider changes as the owner team, next to the audit trail. Whether
   * an approver is in the owner team is a deployment setting: the API decides, the page
   * explains a refusal.
   */
  const accessConfig = page(
    "admin-access-config",
    adminRoutePaths.accessConfig,
    "admin.nav.accessConfig",
  );
  const runsPipeline = known.includes("platform_admin") || known.includes("soc_lead");
  const reviewsAccess = !runsPipeline && (known.includes("auditor") || known.includes("approver"));
  /**
   * Platform › Pipeline (LY-021, today's Layers page): `layers.read`, granted to the same
   * three roles as `flow.read`.
   */
  const layers = page("admin-layers", layersRoutePaths.page, "layers.nav.title");
  const auditsCapabilities =
    allows(known, "flow.read") &&
    !allows(
      known.filter((role) => role !== "auditor"),
      "flow.read",
    );
  /**
   * AN-036's CTI sources, the connector page of taxii-cti: Platform for whoever reads
   * connectors; internal audit finds it beside the capability page, read only.
   */
  const ctiInstances = page("cti-instances", ctiRoutePaths.instances, "cti.instances.title");
  const operatesCti = readsCtiInstances(known.filter((role) => role !== "auditor"));
  const auditsCti = readsCtiInstances(known) && !operatesCti;
  if (hasBusinessRole(known)) {
    add("compliance", [
      ...(readsAuditTrail(known)
        ? [page("audit-trail", routePaths.audit, "shell.nav.auditTrail")]
        : []),
      ...(readsBreachRegister(known, groupIds)
        ? [page("breach-register", breachRoutePaths.register, "breaches.register.title")]
        : []),
      ...(readsLegalHolds(known)
        ? [page("legal-holds", legalHoldRoutePaths.holds, "legal-holds.title")]
        : []),
      ...(auditsCapabilities ? [capabilities, layers, topology] : []),
      ...(auditsCti ? [ctiInstances] : []),
      ...(reviewsAccess ? [accessConfig] : []),
      page(
        "compliance-frameworks",
        routePaths.complianceFrameworks,
        "shell.nav.complianceFrameworks",
      ),
      page("compliance-reporting", routePaths.complianceReporting, "shell.nav.complianceReporting"),
    ]);
  }

  /**
   * Auditors may read rules and flows through the API (audit evidence, RULES), but the
   * admin views are for the people who run the pipeline (KN-023, KN-025): not auditors.
   */
  const operators = known.filter((role) => role !== "auditor");
  if (allows(operators, "automation.read")) {
    add("automations", [
      page("automation-rules", routePaths.adminAutomations, "home.nav.automationRules"),
    ]);
  }

  /**
   * NB-070: Admin is the platform's pages in the order of ADR 0021 section 8; the layer
   * groups of BD-007 are gone, because the capability page holds Bronze, Silver and Gold.
   */
  const readsFlows = allows(operators, "flow.read");
  /** The tag catalog (LV-021): SOC leads keep it (`tag.manage`). */
  const keepsTagCatalog = known.includes("soc_lead");
  add("admin", [
    ...(readsFlows ? [capabilities, layers, topology] : []),
    ...(operatesCti ? [ctiInstances] : []),
    ...(runsPipeline ? [accessConfig] : []),
    ...(keepsTagCatalog ? [page("admin-tags", tagRoutePaths.catalog, "tags.nav.catalog")] : []),
  ]);

  if (!portalFirst) add("portal", portalLinks);
  return sections;
}

/** Catalog key of a personal queue's name; team queues show their own name. */
export function personalQueueKey(queue: Queue): string | undefined {
  return queue.kind === "group" ? undefined : `home.nav.queue.${queue.kind}`;
}
