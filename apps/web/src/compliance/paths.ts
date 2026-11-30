import { routePaths } from "../shell/paths";

/** Paths this feature registers. The first and last are linked from the shell's sidebar. */
export const complianceRoutePaths = {
  frameworks: routePaths.complianceFrameworks,
  framework: "/compliance/frameworks/$frameworkId",
  reporting: routePaths.complianceReporting,
} as const;
