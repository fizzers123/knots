import { knownRoles } from "../home/policy";

/**
 * Who gets links into the flows views from a decision or a capability (SIMPLE S6, SM-021),
 * mirrored from vibesoar_policy: platform admins manage flows; everyone else reads the
 * producer as plain text. The API decides every request.
 */
export function mayOpenFlows(roles: readonly string[] | undefined): boolean {
  return knownRoles(roles ?? []).includes("platform_admin");
}
