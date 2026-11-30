import { describe, expect, it } from "vitest";

import { holdsC14 } from "./config";
import type { Json } from "./notebooks";

const ROLES = ["analyst_l1", "analyst_l2", "approver", "incident_responder", "soc_lead"];

/**
 * AN-042: whether a compiled rbac version holds the demo change C14, by content. The
 * fixtures are the compiled values' `attributes` as `getConfigVersion` returns them
 * (`CompiledRbac.to_json()`, camelCase): version 1 of `config/rbac/`, the demo change C14
 * (version 2), the analyst version 3 of `config/rbac/next/` and a later version that drops
 * the grant again.
 */
function compiled(needToKnow: Json): Json {
  return {
    schemaVersion: 1,
    policy: {},
    attributes: { clearanceClaim: "clearance", teams: {}, needToKnow },
  };
}

const VERSION_1 = compiled({ hr: { grantedToTeams: [], roles: ROLES } });
const VERSION_2 = compiled({ hr: { grantedToTeams: ["insider-risk"], roles: ROLES } });
const VERSION_3 = compiled({
  hr: { grantedToTeams: ["insider-risk"], roles: ROLES },
  insider: {
    grantedToTeams: ["insider-risk"],
    roles: ["analyst_l2", "incident_responder", "soc_lead"],
  },
});
const LATER_WITHOUT = compiled({
  hr: { grantedToTeams: ["soc-leads"], roles: ROLES },
  insider: { grantedToTeams: ["insider-risk"], roles: ["soc_lead"] },
});

describe("holdsC14", () => {
  it("is false for version 1, the baseline: nobody holds hr", () => {
    expect(holdsC14(VERSION_1)).toBe(false);
  });

  it("is true for version 2, the demo change C14", () => {
    expect(holdsC14(VERSION_2)).toBe(true);
  });

  it("is true for a later version that keeps the grant (the analyst version 3)", () => {
    expect(holdsC14(VERSION_3)).toBe(true);
  });

  it("is false for a later version that drops the grant, even with insider-risk elsewhere", () => {
    expect(holdsC14(LATER_WITHOUT)).toBe(false);
  });

  it("is false when the grant has no role that may read the topic", () => {
    expect(holdsC14(compiled({ hr: { grantedToTeams: ["insider-risk"], roles: [] } }))).toBe(false);
  });

  it("is false for a version that did not compile, or a value of another shape", () => {
    expect(holdsC14(undefined)).toBe(false);
    expect(holdsC14(null)).toBe(false);
    expect(
      holdsC14({ attributes: { needToKnow: { hr: { grantedToTeams: "insider-risk" } } } }),
    ).toBe(false);
  });
});
