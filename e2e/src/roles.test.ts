import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { ROLE_LABELS, dayVerdict, noBusinessRole, workRoleStep, type RoleState } from "./roles";
import { DEMO_USERS } from "./users";

/**
 * AN-053: what the sign-in helpers do about a work role is decided by the active role list
 * alone, so a newer checkout works against an older stack, where everyone still starts
 * with their old default role, as well as against one where step-up roles start inactive.
 */
function state(id: string, active: string[], extra: Partial<RoleState> = {}): RoleState {
  return {
    id,
    active,
    eligible: ["employee", ...active],
    defaultRole: null,
    configured: ["approver", "auditor", "platform_admin", "soc_lead", "analyst_l2"],
    conflicts: [],
    ...extra,
  };
}

describe("workRoleStep", () => {
  it("does nothing when the work role is already active (an older stack's default)", () => {
    expect(workRoleStep(state("sbrunner", ["employee", "approver"]))).toEqual({ kind: "none" });
    expect(workRoleStep(state("auditor1", ["auditor"]))).toEqual({ kind: "none" });
  });

  it("activates the work role of a person who starts with none (AN-045)", () => {
    const s = state("sbrunner", ["employee"], { eligible: ["employee", "approver"] });
    expect(workRoleStep(s)).toEqual({ kind: "activate", role: "approver" });
  });

  it("activates it next to another active role that does not conflict", () => {
    const s = state("kzimmermann", ["analyst_l2"], { eligible: ["analyst_l2", "soc_lead"] });
    expect(workRoleStep(s)).toEqual({ kind: "activate", role: "soc_lead" });
  });

  it("leaves the active role when the work role conflicts with it, ending nothing", () => {
    const s = state("auditor1", ["analyst_l2"], {
      eligible: ["analyst_l2", "auditor"],
      conflicts: [{ role: "auditor", conflictsWith: ["analyst_l2"] }],
    });
    expect(workRoleStep(s)).toEqual({
      kind: "conflict",
      role: "auditor",
      conflictsWith: ["analyst_l2"],
    });
  });

  it("does nothing for a person without a work role or when the version lacks it", () => {
    expect(workRoleStep(state("rkeller", ["analyst_l2"]))).toEqual({ kind: "none" });
    const unconfigured = state("hbaer", ["employee"], {
      eligible: ["employee", "hr_case_officer"],
    });
    expect(workRoleStep(unconfigured)).toEqual({ kind: "none" });
  });
});

describe("noBusinessRole: who has nothing to read under the active rbac version (AN-055)", () => {
  it("is true for a person with only the base role", () => {
    const s = state("jmeier", ["employee"], { configured: ["employee", "approver"] });
    expect(noBusinessRole(s)).toBe(true);
  });

  it("is true when the work role is not configured by the active version", () => {
    const hbaerOnVersion1EligibleWithoutRule = state("hbaer", [], {
      eligible: ["hr_case_officer"],
      configured: [],
    });
    expect(noBusinessRole(hbaerOnVersion1EligibleWithoutRule)).toBe(true);
    const counsel = state("ylang", ["employee"], {
      eligible: ["employee", "legal_counsel"],
      configured: ["employee"],
    });
    expect(noBusinessRole(counsel)).toBe(true);
  });

  it("is true when the work role is configured but the person is not eligible for it", () => {
    const s = state("hbaer", ["employee"], { configured: ["employee", "hr_case_officer"] });
    expect(noBusinessRole(s)).toBe(true);
  });

  it("is false for a person with an active business role", () => {
    expect(noBusinessRole(state("rkeller", ["employee", "analyst_l2"]))).toBe(false);
    expect(noBusinessRole(state("auditor1", ["auditor"]))).toBe(false);
  });

  it("is false when a configured eligible role is off (the work role did not open)", () => {
    const s = state("sbrunner", ["employee"], { eligible: ["employee", "approver"] });
    expect(noBusinessRole(s)).toBe(false);
    const caseRole = state("hbaer", [], {
      eligible: ["hr_case_officer"],
      configured: ["hr_case_officer"],
    });
    expect(noBusinessRole(caseRole)).toBe(false);
  });
});

describe("dayVerdict", () => {
  const nobody = state("hbaer", [], { eligible: ["hr_case_officer"], configured: [] });
  const analyst = state("rkeller", ["employee", "analyst_l2"]);

  it("reads when a page of the sidebar was read, with or without a business role", () => {
    expect(dayVerdict(analyst, 4)).toBe("read");
    expect(dayVerdict(nobody, 1)).toBe("read");
  });

  it("names a person without a business role who read no page", () => {
    expect(dayVerdict(nobody, 0)).toBe("nothing_to_read");
  });

  it("fails a person with an active business role who read no page", () => {
    expect(dayVerdict(analyst, 0)).toBe("no_page");
  });
});

describe("who has no business role, from the realm and the rbac content: the stand-in for knots-test (AN-055), every demo person with the realm's roles against rbac version 1 and the next version, only the base role on", () => {
  const root = resolve(import.meta.dirname, "../..");
  const realm = JSON.parse(
    readFileSync(resolve(root, "infra/keycloak/import/vibesoar-realm.json"), "utf8"),
  ) as { users: { username: string; realmRoles?: string[] }[] };
  const configuredBy = (file: string): string[] =>
    [...readFileSync(resolve(root, file), "utf8").matchAll(/^ {2}([a-z_0-9]+):/gm)].map(
      (m) => m[1] ?? "",
    );
  const known = Object.keys(ROLE_LABELS);
  const without = (configured: readonly string[]): string[] =>
    DEMO_USERS.filter((login) => {
      const realmRoles = realm.users.find((u) => u.username === login)?.realmRoles ?? [];
      const eligible = realmRoles.filter((role) => known.includes(role));
      const s: RoleState = {
        id: login,
        active: eligible.filter((role) => role === "employee"),
        eligible,
        defaultRole: null,
        configured: eligible.filter((role) => configured.includes(role)),
        conflicts: [],
      };
      return noBusinessRole(s);
    });

  it("rbac version 1: the base-role people and HR's and Legal's case people", () => {
    const v1 = configuredBy("config/rbac/roles.yaml");
    expect(v1).not.toContain("hr_case_officer");
    expect(without(v1)).toEqual([
      "jmeier",
      "tmeyer",
      "droth",
      "nammann",
      "hbaer",
      "ylang",
      "mkessler",
    ]);
  });

  it("the analyst version: the base-role people only", () => {
    const next = configuredBy("config/rbac/next/roles.yaml");
    expect(next).toContain("hr_case_officer");
    expect(without(next)).toEqual(["jmeier", "tmeyer", "droth", "nammann"]);
  });
});
