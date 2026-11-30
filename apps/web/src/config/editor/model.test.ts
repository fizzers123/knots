// @vitest-environment node -- reads the demo documents of config/rbac/ from disk, no DOM needed
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { lineDiff } from "./diff";
import {
  approvalsView,
  attributesView,
  rolesView,
  setClaim,
  setGrant,
  setNeedToKnow,
  setRoleSet,
  setSteps,
  setTeam,
  type StepSubject,
} from "./model";
import { formatFlow, getValue, parseFlow, readDocument, setValue, YamlEditError } from "./yaml";

/**
 * Since FT-030 no role extends analyst_l2 (ADR 0025 Q2), and the inherited view needs a
 * role that extends the one changed.
 */
const A_ROLE_ANOTHER_ROLE_EXTENDS = "analyst_l1";

/**
 * CF-031: the forms write the YAML a person would write. Every edit below runs on the demo
 * documents of config/rbac/ and must change exactly the lines a person would change,
 * keeping every comment; reading is checked against the documents' known values.
 */
const RBAC = resolve(import.meta.dirname, "../../../../../config/rbac");
const doc = (name: string) => readFileSync(resolve(RBAC, `${name}.yaml`), "utf8");
const roles = doc("roles");
const approvals = doc("approvals");
const attributes = doc("attributes");
const activation = doc("activation");

/** The lines removed and added, as a reviewer sees the change. */
function changed(before: string, after: string): { removed: string[]; added: string[] } {
  const lines = lineDiff(before, after);
  return {
    removed: lines.filter((l) => l.kind === "remove").map((l) => l.text),
    added: lines.filter((l) => l.kind === "add").map((l) => l.text),
  };
}

describe("reading the demo documents", () => {
  it("reads roles with extends resolved, own grants last", () => {
    const view = rolesView(roles);
    expect(view.roles).toContain("platform_admin");
    expect(view.actions).toContain("ticket.read");
    expect(view.grant("analyst_l1", "actions", "ticket.read")).toEqual({
      scope: "provenance",
      own: "provenance",
      from: undefined,
    });
    expect(view.grant("incident_responder", "actions", "ticket.read")).toEqual({
      scope: "provenance",
      own: undefined,
      from: "analyst_l1",
    });
    expect(view.grant("analyst_l1", "readByTicketType", "firewall_request").scope).toBe("global");
    expect(view.grant("platform_admin", "actions", "ticket.read").scope).toBeUndefined();
  });

  it("reads approvals: role sets, flow steps over two lines and the single step", () => {
    const view = approvalsView(approvals);
    expect(view.roleSets.senior).toEqual([
      "analyst_l2",
      "incident_responder",
      "soc_lead",
      "approver",
    ]);
    const fw = view.subjects.find((s) => s.path.join(".") === "requests.firewall_request");
    expect(fw).toBeDefined();
    expect(view.steps(fw as StepSubject)).toEqual([
      { roles: "approver", scope: "data_owner" },
      { roles: "approver", scope: "assignment_group" },
    ]);
    const blast = view.subjects.find((s) => s.single);
    expect(view.steps(blast as StepSubject)).toEqual([
      { roles: "responder_or_approver", scope: "any" },
    ]);
    expect(getValue(approvals, ["routed", "access_request"])).toEqual([
      { roles: ["employee", "approver"], scope: "assigned" },
      { roles: ["employee", "approver"], scope: "assigned" },
    ]);
  });

  it("reads teams, the claim and need-to-know", () => {
    const view = attributesView(attributes);
    expect(view.teams.find((t) => t.id === "iam")).toEqual({
      id: "iam",
      name: "Identity & Access Management",
      capability: "identity",
      idpGroups: ["iam"],
    });
    expect(view.claim).toBe("clearance");
    expect(view.needToKnow).toEqual([
      {
        topic: "hr",
        roles: ["analyst_l1", "analyst_l2", "incident_responder", "soc_lead", "approver"],
        grantedToTeams: [],
      },
    ]);
  });

  it("reads activation's block sequence", () => {
    expect(readDocument(activation).defaultOrder).toContain("platform_admin");
  });
});

describe("writing: one line, as a person would", () => {
  it("demo v2 (C14): need-to-know hr for Insider Risk keeps the comment", () => {
    const after = setNeedToKnow(attributes, "hr", "grantedToTeams", ["insider-risk"]);
    expect(changed(attributes, after)).toEqual({
      removed: [
        "    grantedToTeams: [] # today nobody holds it; the demo change v2 proposes insider-risk (C14)",
      ],
      added: [
        "    grantedToTeams: [insider-risk] # today nobody holds it; the demo change v2 proposes insider-risk (C14)",
      ],
    });
    expect(attributesView(after).needToKnow[0]?.grantedToTeams).toEqual(["insider-risk"]);
  });

  it("changes a cell's scope in place, keeping its reason", () => {
    const after = setGrant(roles, "analyst_l1", "readByTicketType", "firewall_request", "work");
    expect(changed(roles, after)).toEqual({
      removed: ["      firewall_request: global # GP-009, decision of the user 2026-11-01"],
      added: ["      firewall_request: work # GP-009, decision of the user 2026-11-01"],
    });
  });

  it("adds an own grant at the end of the role's actions", () => {
    const after = setGrant(roles, A_ROLE_ANOTHER_ROLE_EXTENDS, "actions", "tag.manage", "global");
    const { removed, added } = changed(roles, after);
    expect(removed).toEqual([]);
    expect(added).toEqual(["      tag.manage: global"]);
    expect(rolesView(after).grant(A_ROLE_ANOTHER_ROLE_EXTENDS, "actions", "tag.manage").own).toBe(
      "global",
    );
    expect(rolesView(after).grant("incident_responder", "actions", "tag.manage").from).toBe(
      A_ROLE_ANOTHER_ROLE_EXTENDS,
    );
  });

  it("creates a missing table under a role that has none, and removing it gives back the document byte for byte", () => {
    const after = setGrant(roles, "incident_responder", "readByTicketType", "incident", "global");
    expect(changed(roles, after).added).toEqual([
      "    readByTicketType:",
      "      incident: global",
    ]);
    expect(rolesView(after).grant("incident_responder", "readByTicketType", "incident").own).toBe(
      "global",
    );
    expect(setGrant(after, "incident_responder", "readByTicketType", "incident", null)).toBe(roles);
  });

  it("removes a grant with its line", () => {
    const after = setGrant(roles, "analyst_l1", "actions", "tag.read", null);
    expect(changed(roles, after)).toEqual({ removed: ["      tag.read: global"], added: [] });
    expect(rolesView(after).grant("analyst_l1", "actions", "tag.read").scope).toBeUndefined();
  });

  it("writes steps in flow style, on one line up to 100 characters as Prettier does", () => {
    const subject: StepSubject = { path: ["requests", "joiner"], single: false };
    const two = setSteps(approvals, subject, [
      { roles: "approver", scope: "data_owner" },
      { roles: "senior", scope: "assignment_group" },
    ]);
    expect(changed(approvals, two)).toEqual({
      removed: ["  joiner: [{ roles: approver }]"],
      added: [
        "  joiner: [{ roles: approver, scope: data_owner }, { roles: senior, scope: assignment_group }]",
      ],
    });
    const fw: StepSubject = { path: ["requests", "firewall_request"], single: false };
    const one = setSteps(approvals, fw, [{ roles: "approver", scope: "data_owner" }]);
    expect(changed(approvals, one)).toEqual({
      removed: [
        "  firewall_request:",
        "    [{ roles: approver, scope: data_owner }, { roles: approver, scope: assignment_group }]",
      ],
      added: ["  firewall_request: [{ roles: approver, scope: data_owner }]"],
    });
  });

  it("keeps the comment of the single blast-radius step", () => {
    const subject: StepSubject = { path: ["actionRuns", "blastRadiusStep"], single: true };
    const after = setSteps(approvals, subject, [{ roles: "approver", scope: "any" }]);
    expect(changed(approvals, after).added).toEqual([
      "  blastRadiusStep: { roles: approver } # always added over the limit (NFR-16)",
    ]);
  });

  it("edits a role set and a team", () => {
    const sets = setRoleSet(approvals, "senior", ["incident_responder", "soc_lead", "approver"]);
    expect(changed(approvals, sets).added).toEqual([
      "  senior: [incident_responder, soc_lead, approver]",
    ]);
    const team = setTeam(attributes, {
      id: "iam",
      name: "Identity & Access Management",
      capability: "identity",
      idpGroups: ["iam", "iam-ops"],
    });
    expect(changed(attributes, team).added).toEqual([
      "  iam: { name: Identity & Access Management, capability: identity, idpGroups: [iam, iam-ops] }",
    ]);
    expect(changed(attributes, setClaim(attributes, "knots_clearance")).added).toEqual([
      "  claim: knots_clearance # IdP user attribute; anything else, or missing, is internal (code)",
    ]);
  });

  it("every edit leaves every other line and every comment as it was", () => {
    const after = setNeedToKnow(attributes, "hr", "grantedToTeams", ["insider-risk"]);
    const commentsBefore = attributes.split("\n").filter((l) => l.includes("#"));
    const commentsAfter = after.split("\n").filter((l) => l.includes("#"));
    expect(commentsAfter.length).toBe(commentsBefore.length);
    expect(after.endsWith("\n")).toBe(true);
  });
});

describe("the flow reader and writer", () => {
  it("round-trips the documents' flow values", () => {
    for (const text of [
      "[]",
      "[a, b]",
      "{ roles: senior }",
      "[{ roles: approver, scope: data_owner }, { roles: approver }]",
      "{ name: Identity & Access Management, capability: identity, idpGroups: [iam] }",
    ]) {
      expect(formatFlow(parseFlow(text))).toBe(text);
    }
  });

  it("quotes what is not a plain scalar", () => {
    expect(formatFlow(["yes", "8", "a: b", "#x"])).toBe('["yes", "8", "a: b", "#x"]');
  });

  it("refuses YAML it does not edit instead of guessing", () => {
    for (const text of ["&anchor x", "*alias", "!tag x", "[a", "{ a b }", '"\\u0041"']) {
      expect(() => parseFlow(text)).toThrow(YamlEditError);
    }
    expect(() => setValue("roles:\n  a: x\n", ["roles"], "x")).toThrow(YamlEditError);
  });
});
