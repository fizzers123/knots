import type { RiskClass } from "@vibesoar/contracts-ts";

import { allows, knownRoles } from "../home/policy";

/**
 * Auditors may read rules through the API (audit evidence), but the admin views are for
 * the people who run the pipeline, as in the menu (KN-021): not for auditors.
 *
 * Who sees the admin views, and the four-eyes rule of enabling an automation, mirrored
 * from vibesoar_policy (`RULES`, `_enable_automation`). The UI only hides and explains
 * what the API would refuse anyway; the API decides every request (NFR-04, NFR-05).
 */
function operators(roles: readonly string[]): string[] {
  return knownRoles(roles).filter((role) => role !== "auditor");
}

/** `platform_admin` and `soc_lead`: `source_stats.read`. */
export function maySeeSources(roles: readonly string[]): boolean {
  return allows(operators(roles), "source_stats.read");
}

/** `soc_lead` (manage) and `platform_admin` (read only): `automation.read`. */
export function maySeeAutomations(roles: readonly string[]): boolean {
  return allows(operators(roles), "automation.read");
}

/** Only `soc_lead` holds `automation.enable` and `automation.disable`. */
export function mayManageAutomations(roles: readonly string[]): boolean {
  return knownRoles(roles).includes("soc_lead");
}

/** The fields of an `AutomationRule` the four-eyes rule reads. */
export interface EnableFacts {
  enabled: boolean;
  requiresApproval: boolean;
  maxRiskClass?: RiskClass | null | undefined;
  enableRequestedBy?: string | null | undefined;
}

/** `FOUR_EYES_RISK` in vibesoar_contracts.automations. */
const FOUR_EYES_RISK: ReadonlySet<RiskClass> = new Set(["medium", "high", "critical"]);

/** Enabling needs a second person: the playbook runs actions of risk medium or higher. */
export function needsFourEyes(rule: EnableFacts): boolean {
  return (
    rule.requiresApproval || (rule.maxRiskClass != null && FOUR_EYES_RISK.has(rule.maxRiskClass))
  );
}

/**
 * What the enable button of a rule does for the caller:
 * - `on`: the rule is enabled; only disabling is possible;
 * - `enable`: one person switches it on;
 * - `request`: the first of two SOC leads records the request;
 * - `approve`: a second SOC lead switches on what another one requested;
 * - `own_request`: the caller requested it and cannot approve it themselves.
 */
export type EnableStep = "on" | "enable" | "request" | "approve" | "own_request";

export function enableStep(rule: EnableFacts, userId: string | undefined): EnableStep {
  if (rule.enabled) return "on";
  if (!needsFourEyes(rule)) return "enable";
  const requester = rule.enableRequestedBy ?? null;
  if (requester === null) return "request";
  return requester === userId ? "own_request" : "approve";
}

/**
 * The capability page (SM-021): platform admins and SOC leads, and auditors read only
 * (`flow.read` and `canary.read`: which logic decides in PROD is audit evidence, S6).
 */
export function maySeeCapabilities(roles: readonly string[]): boolean {
  return allows(roles, "flow.read");
}

/**
 * The topology page (GP-011): platform admins, SOC leads and auditors. The API requires
 * `flow.read` and `canary.read`, which the policy grants to exactly these three roles
 * (`canary.read` is not mirrored in the menu policy). Read only, counts and ids.
 */
export function maySeeTopology(roles: readonly string[]): boolean {
  return allows(roles, "flow.read");
}

/** Only auditors may run `verifyAuditChain` (the API refuses everyone else). */
export function mayVerifyAudit(roles: readonly string[]): boolean {
  return knownRoles(roles).includes("auditor");
}
