import { knownRoles } from "../home/policy";

/** `layers.read`: counts per layer and source, the backends, the reprocess runs. */
const LAYER_READERS: ReadonlySet<string> = new Set(["platform_admin", "soc_lead", "auditor"]);

/**
 * Who sees and does what with the layers (ADR 0019 section 10), mirrored from the policy's
 * role table (`packages/policy/src/vibesoar_policy/config/baseline/rbac/roles.yaml`) and
 * `vibesoar_policy.layers`. The UI only hides and explains what the API refuses anyway; the
 * API decides every request (deny by default, NFR-04; four-eyes, NFR-05).
 */
export function maySeeLayers(roles: readonly string[] | undefined): boolean {
  return roles !== undefined && knownRoles(roles).some((role) => LAYER_READERS.has(role));
}

/** `layers.backend_deactivate`: any platform admin, at once (L14). */
export function mayDeactivateBackend(roles: readonly string[] | undefined): boolean {
  return roles !== undefined && knownRoles(roles).includes("platform_admin");
}

/** `flow.reprocess_request`: a platform admin requests reprocessing (L9). */
export function mayRequestReprocess(roles: readonly string[] | undefined): boolean {
  return roles !== undefined && knownRoles(roles).includes("platform_admin");
}

/** `flow.reprocess_approve`: a SOC lead approves or rejects, never the requester (L9). */
export function mayDecideReprocess(roles: readonly string[] | undefined): boolean {
  return roles !== undefined && knownRoles(roles).includes("soc_lead");
}
