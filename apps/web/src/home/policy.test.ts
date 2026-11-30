// @vitest-environment node -- reads the policy snapshot and its Python sources from disk
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { Role } from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import { CREATABLE_TYPES } from "../create/creatable";
import { BUSINESS_ROLES, MENU_ACTIONS, ROLE_ACTIONS, type RoleName } from "./policy";

const PACKAGE = resolve(import.meta.dirname, "../../../../packages/policy");
const POLICY = resolve(PACKAGE, "src/vibesoar_policy");

/**
 * KN-021 acceptance: the menu follows the policy. This test reads `rules` from the golden
 * snapshot of the policy, packages/policy/tests/golden/policy-2026-11.json: the canonical
 * JSON of `BASELINE`, which the compiled baseline document reproduces byte for byte (CF-011;
 * the Python literal tables are gone). It checks the action names against `Action` in
 * model.py, and fails when the web mirror in ./policy.ts or the create map in
 * ../create/creatable.ts disagrees with it, so a policy change cannot silently leave the
 * menu behind.
 */
const golden: unknown = JSON.parse(
  readFileSync(resolve(PACKAGE, "tests/golden/policy-2026-11.json"), "utf8"),
);
const model = readFileSync(resolve(POLICY, "model.py"), "utf8");
const classification = readFileSync(resolve(POLICY, "classification.py"), "utf8");

/** Capture group `index` of a match ("" if it did not take part). */
const group = (match: RegExpMatchArray, index: number): string => match[index] ?? "";

/** The action values of `class Action(StrEnum)` in model.py, for example "ticket.create". */
function actionValues(): Set<string> {
  const body = /^class Action\(StrEnum\):\n([\s\S]*?)^\S/m.exec(model)?.[1] ?? "";
  return new Set([...body.matchAll(/^ {4}[A-Z_]+ = "([a-z_.]+)"/gm)].map((m) => group(m, 1)));
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** `rules` of the golden snapshot: role value to the policy action values it grants. */
function parseRules(): Map<string, Set<string>> {
  const rules = isRecord(golden) ? golden.rules : undefined;
  if (!isRecord(rules)) throw new Error("rules not found in the golden snapshot");
  const known = actionValues();
  const result = new Map<string, Set<string>>();
  for (const [role, row] of Object.entries(rules)) {
    if (!isRecord(row)) throw new Error(`rules.${role} is not an object`);
    result.set(
      role,
      new Set(Object.keys(row).map((action) => (known.has(action) ? action : `unknown:${action}`))),
    );
  }
  return result;
}

const RULES = parseRules();
const ROLES = Object.values(Role) as RoleName[];
/** Roles added after rbac version 1 (AN-020, `policy_set.LATE_ROLES`): unconfigured in the
 * baseline, so the golden snapshot leaves out their empty rows. */
const LATE_ROLES: readonly RoleName[] = ["hr_case_officer", "legal_counsel"];

describe("the policy parser", () => {
  it("finds every contract role and known actions in RULES, spot checked so a broken parser cannot pass by finding nothing", () => {
    expect([...RULES.keys()].sort()).toEqual(ROLES.filter((r) => !LATE_ROLES.includes(r)).sort());
    for (const role of LATE_ROLES) expect(ROLE_ACTIONS[role]).toEqual([]);
    for (const actions of RULES.values()) {
      for (const action of actions) expect(action).not.toMatch(/^unknown:/);
    }
    expect(RULES.get("analyst_l1")).toContain("ticket.create");
    expect(RULES.get("soc_lead")).toContain("automation.enable");
    expect(RULES.get("platform_admin")).not.toContain("ticket.read");
    expect(RULES.get("employee")).toContain("portal.create");
  });
});

describe("the menu's policy mirror (src/home/policy.ts)", () => {
  it.each(ROLES)("grants %s exactly the menu actions of RULES", (role) => {
    const expected = MENU_ACTIONS.filter((action) => RULES.get(role)?.has(action));
    expect([...ROLE_ACTIONS[role]].sort()).toEqual([...expected].sort());
  });

  it("treats the same roles as business roles as classification.py", () => {
    expect(classification).toMatch(
      /^BUSINESS_ROLES = frozenset\(Role\) - \{Role\.PLATFORM_ADMIN\} - PORTAL_ROLES$/m,
    );
    expect(classification).toMatch(/^PORTAL_ROLES = frozenset\(\{Role\.EMPLOYEE\}\)$/m);
    expect([...BUSINESS_ROLES].sort()).toEqual(
      ROLES.filter((role) => role !== "platform_admin" && role !== "employee").sort(),
    );
  });
});

describe("the creatable work item types (src/create/creatable.ts)", () => {
  it.each(ROLES)("lets %s create by hand only if RULES grants ticket.create", (role) => {
    const mayCreate = RULES.get(role)?.has("ticket.create") ?? false;
    expect(CREATABLE_TYPES[role].length > 0).toBe(mayCreate);
  });

  it("never offers portal types by hand to a role that only has portal.create", () => {
    for (const role of ROLES) {
      if (RULES.get(role)?.has("portal.create") && !RULES.get(role)?.has("ticket.create")) {
        expect(CREATABLE_TYPES[role]).toEqual([]);
      }
    }
  });
});
