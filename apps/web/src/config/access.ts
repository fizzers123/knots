import { knownRoles, type RoleName } from "../home/policy";

/**
 * Who sees and does what on Admin → Access configuration, mirrored from the pipeline's
 * own rules in code (G17: `vibesoar_api.config.rules`, `access_simulation.rules`,
 * `config_evidence.rules`). The UI only hides and explains what the API would refuse
 * anyway; the API decides every request (NFR-04, NFR-05). Whether an approver belongs to
 * the owner team (`VIBESOAR_CONFIG_OWNER_GROUP`) is a deployment setting the browser does
 * not know: the API answers 403 to anyone else, and the page says so.
 */
function has(roles: readonly string[], role: RoleName): boolean {
  return knownRoles(roles).includes(role);
}

/**
 * - `manage`: `platform_admin` (sync, run the suites, deploy, promote, roll back);
 * - `read`: `soc_lead` and `auditor`;
 * - `owner`: an `approver`, who reads and approves only as a member of the owner team;
 * - `none`: everyone else (deny by default).
 */
export type ConfigAccess = "manage" | "read" | "owner" | "none";

export function configAccess(roles: readonly string[]): ConfigAccess {
  if (has(roles, "platform_admin")) return "manage";
  if (has(roles, "soc_lead") || has(roles, "auditor")) return "read";
  if (has(roles, "approver")) return "owner";
  return "none";
}

/** `config.mark_degraded`: platform admins and SOC leads. */
export function mayMarkDegraded(roles: readonly string[]): boolean {
  return has(roles, "platform_admin") || has(roles, "soc_lead");
}

/** `config.approve_owner`: an `approver` (and the API checks the owner team). */
export function mayApproveOwner(roles: readonly string[]): boolean {
  return has(roles, "approver");
}

/** `config.evidence_read` and the version in force at a time: auditors and platform admins. */
export function mayReadEvidence(roles: readonly string[]): boolean {
  return has(roles, "auditor") || has(roles, "platform_admin");
}

/** "Could this person do this on that work item then": auditors only (C13). */
export function mayAskAccessAsOf(roles: readonly string[]): boolean {
  return has(roles, "auditor");
}

/** `config.simulate`: platform admins, auditors, the owner team and SOC leads (own teams). */
export function maySimulate(roles: readonly string[]): boolean {
  return configAccess(roles) !== "none";
}

/** A platform admin's simulation is counts only and never probes a work item (G6). */
export function simulatesCountsOnly(roles: readonly string[]): boolean {
  return has(roles, "platform_admin");
}

/**
 * Where the sidebar lists Access configuration (ADR 0020 U3, RD-003), decided with the
 * menu's own role checks (`buildMenu` in src/home/menu.ts, over `knownRoles` of
 * src/home/policy.ts), so the breadcrumb follows the sidebar:
 * - `platform`: the people who change it (platform admins, SOC leads);
 * - `ownerReview`: the people who approve or audit it (approvers, auditors), under
 *   Compliance › Owner review;
 * - `undefined`: nobody else has it in the menu.
 */
export type ConfigPlace = "platform" | "ownerReview";

export function configPlace(roles: readonly string[]): ConfigPlace | undefined {
  const known = knownRoles(roles);
  if (known.includes("platform_admin") || known.includes("soc_lead")) return "platform";
  if (known.includes("auditor") || known.includes("approver")) return "ownerReview";
  return undefined;
}
