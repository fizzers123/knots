/**
 * Paths of the admin views this feature registers beyond `src/shell/paths.ts`. The menu
 * (`src/home/menu.ts`) links `adminRoutePaths.capabilities`, `.topology` and `.accessConfig`.
 */
export const adminRoutePaths = {
  /** NB-070: Platform › Capabilities (src/capabilities/), one page per capability */
  capabilities: "/admin/capabilities",
  /** GP-011: the live star, the scale and the live strip (counts and ids only) */
  topology: "/admin/topology",
  /** CF-030: Admin → Access configuration (the versioned RBAC rules, ADR 0017) */
  accessConfig: "/admin/access-config",
} as const;
