import { knownRoles } from "../home/policy";
import type { CanaryHealth } from "./canaryApi";

/**
 * `canary.read` in the admin views: platform admins and SOC leads. Auditors read canary
 * runs through the API and the audit trail, not the operator views (as in the menu).
 *
 * Who sees the canaries and who rolls back, mirrored from vibesoar_policy (`canary.read`,
 * `flow.rollback`, `rollback_allowed`). The UI only hides and explains; the API decides.
 */
export function maySeeCanaries(roles: readonly string[] | undefined): boolean {
  const known = knownRoles(roles ?? []);
  return known.includes("platform_admin") || known.includes("soc_lead");
}

/** `flow.rollback`: any platform admin, one click, no second person (LIVE L10). */
export function mayRollback(roles: readonly string[] | undefined): boolean {
  return knownRoles(roles ?? []).includes("platform_admin");
}

export type CanaryState = "degraded" | "failing" | "unknown" | "passing";

export function canaryState(item: CanaryHealth): CanaryState {
  if (item.degraded === true) return "degraded";
  return item.status;
}

const ORDER: readonly CanaryState[] = ["degraded", "failing", "unknown", "passing"];

/** Degraded first, then failing, unknown and passing; flows before automations; by name. */
export function byCanaryAttention(a: CanaryHealth, b: CanaryHealth): number {
  return (
    ORDER.indexOf(canaryState(a)) - ORDER.indexOf(canaryState(b)) ||
    (a.subject === b.subject ? 0 : a.subject === "flow" ? -1 : 1) ||
    a.name.localeCompare(b.name)
  );
}

/** A rollback is offered for a degraded flow with a version to return to. */
export function offersRollback(item: CanaryHealth): boolean {
  return (
    item.subject === "flow" &&
    item.degraded === true &&
    item.flowId != null &&
    item.version != null &&
    item.rollbackVersion != null
  );
}

export function needsCanaryAttention(item: CanaryHealth): boolean {
  return canaryState(item) !== "passing";
}
