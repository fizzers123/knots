import { describe, expect, it } from "vitest";

import { activationStatus } from "./ActivationsPage";
import { activatable } from "./ActivationDialog";
import { DEFAULT_STEP_UP_PATH, roleChangeError, roleErrorKey, stepUpHref } from "./api";
import { environmentName } from "./EnvironmentBanner";
import {
  activeRoleNames,
  canSwitch,
  conflictRule,
  conflictsInSession,
  droppedRoles,
  durationLabel,
  durationOptions,
  eligibleRoles,
  justificationProblem,
  needsActivation,
  needsStepUp,
  nextExpiry,
  oneLine,
  ticketProblem,
  timeLeft,
  workingAs,
} from "./model";
import { parsePending, PENDING_MAX_AGE_MS } from "./pending";
import { HOUR, MSTEINER, PFREI, RKELLER, SBRUNNER, ruleFor, session } from "./test/fixtures";

/**
 * The pure parts of role activation (LV-041): what the top bar says, the countdown, the
 * conflict hints, the time boxes, the refusal details and the step-up memory.
 */
const NOW = Date.parse("2026-10-30T08:00:00Z");

describe("working as", () => {
  it("names the most privileged active role and how many more", () => {
    expect(workingAs(session(PFREI, NOW))).toEqual({ role: "analyst_l2", more: 0 });
    const lead = session({ ...PFREI, active: { analyst_l2: 6, soc_lead: 2 } }, NOW);
    expect(workingAs(lead)).toEqual({ role: "soc_lead", more: 1 });
  });

  it("leaves the always-on portal role out beside a business role", () => {
    expect(workingAs(session(RKELLER, NOW))).toEqual({ role: "analyst_l2", more: 0 });
    const employee = session({ ...RKELLER, eligible: ["employee"], active: { employee: 0 } }, NOW);
    expect(workingAs(employee)).toEqual({ role: "employee", more: 0 });
  });

  it("falls back to user.roles when the API sends no activeRoles", () => {
    const old = { ...session(PFREI, NOW), activeRoles: undefined, eligibleRoles: undefined };
    expect(activeRoleNames(old)).toEqual(["analyst_l2"]);
    expect(nextExpiry(old)).toBeUndefined();
    expect(canSwitch(old)).toBe(false);
  });

  it("asks for an activation only without a business role and with one to switch on", () => {
    /** AN-045: sbrunner and the DPOs sign in with approver eligible, nothing active. */
    const approverEligibleNothingActive = session(SBRUNNER, NOW);
    expect(needsActivation(approverEligibleNothingActive)).toBe(true);
    expect(approverEligibleNothingActive.defaultRole).toBeNull();
    const portal = session(
      { ...SBRUNNER, eligible: ["employee", "approver"], active: { employee: 0 } },
      NOW,
    );
    expect(needsActivation(portal)).toBe(true);
    expect(needsActivation(session({ ...SBRUNNER, active: { approver: 6 } }, NOW))).toBe(false);
    expect(needsActivation(session(RKELLER, NOW))).toBe(false);
    const employee = session({ ...RKELLER, eligible: ["employee"], active: { employee: 0 } }, NOW);
    expect(needsActivation(employee)).toBe(false);
    expect(needsActivation(session({ ...SBRUNNER, eligible: [] }, NOW))).toBe(false);
  });

  it("lists the eligible roles least privileged first, and what can be switched on", () => {
    const s = session(RKELLER, NOW);
    expect(eligibleRoles(s)).toEqual([
      "employee",
      "analyst_l1",
      "analyst_l2",
      "incident_responder",
    ]);
    expect(activatable(s)).toEqual(["analyst_l1", "incident_responder"]);
    expect(canSwitch(s)).toBe(true);
  });
});

describe("countdown", () => {
  it("says hours from 2 h on, then hours and minutes, minutes, under a minute, ended", () => {
    expect(timeLeft(NOW + 6.9 * HOUR, NOW)).toEqual({
      key: "roles.left.hours",
      params: { hours: 6 },
    });
    expect(timeLeft(NOW + 80 * 60_000, NOW)).toEqual({
      key: "roles.left.hoursMinutes",
      params: { hours: 1, minutes: 20 },
    });
    expect(timeLeft(NOW + 12.5 * 60_000, NOW)).toEqual({
      key: "roles.left.minutes",
      params: { minutes: 12 },
    });
    expect(timeLeft(NOW + 30_000, NOW).key).toBe("roles.left.underMinute");
    expect(timeLeft(NOW, NOW).key).toBe("roles.left.ended");
  });

  it("counts down to the first time box that ends, never an always-on role", () => {
    const s = session(
      { ...RKELLER, active: { employee: 0, analyst_l2: 6, incident_responder: 2 } },
      NOW,
    );
    expect(nextExpiry(s)).toBe(NOW + 2 * HOUR);
  });
});

describe("conflicts", () => {
  it("blocks the auditor while the approver is active (both directions)", () => {
    const s = session(MSTEINER, NOW);
    expect(conflictsInSession(s, "auditor")).toEqual(["approver"]);
    expect(conflictRule(s, "auditor")).toBe("auditor_alone");
    const auditor = session({ ...MSTEINER, active: { auditor: 8 } }, NOW);
    expect(conflictsInSession(auditor, "approver")).toEqual(["auditor"]);
  });

  it("has nothing to say for roles that combine", () => {
    expect(conflictsInSession(session(PFREI, NOW), "soc_lead")).toEqual([]);
  });
});

describe("step-up", () => {
  it("is needed for privileged roles without a step-up in the last 5 minutes", () => {
    const none = session(PFREI, NOW);
    expect(needsStepUp(none, "soc_lead", NOW)).toBe(true);
    expect(needsStepUp(none, "analyst_l2", NOW)).toBe(false);
    const fresh = session({ ...PFREI, stepUpAt: new Date(NOW - 60_000).toISOString() }, NOW);
    expect(needsStepUp(fresh, "soc_lead", NOW)).toBe(false);
    const old = session({ ...PFREI, stepUpAt: new Date(NOW - 301_000).toISOString() }, NOW);
    expect(needsStepUp(old, "soc_lead", NOW)).toBe(true);
  });

  it("goes only to the API's own step-up path, back to an in-app path", () => {
    expect(stepUpHref(DEFAULT_STEP_UP_PATH, "/queues/mine?x=1")).toBe(
      "/api/v1/auth/step-up?returnTo=%2Fqueues%2Fmine%3Fx%3D1",
    );
    expect(stepUpHref(DEFAULT_STEP_UP_PATH, "//evil.example/")).toBe(
      "/api/v1/auth/step-up?returnTo=%2F",
    );
    const error = roleChangeError(401, {
      code: "step_up_required",
      details: { reason: "step_up_required", stepUpUrl: "https://evil.example/x" },
    });
    expect(error.isStepUp).toBe(true);
    expect(error.stepUpUrl).toBe(DEFAULT_STEP_UP_PATH);
  });
});

describe("time boxes and fields", () => {
  it("offers steps up to the maximum, with the default", () => {
    expect(durationOptions(ruleFor("soc_lead"))).toEqual([15, 30, 60, 120, 240, 480]);
    expect(durationOptions(ruleFor("platform_admin"))).toEqual([15, 30, 60, 120, 240]);
    expect(durationLabel(90)).toEqual({
      key: "roles.duration.hoursMinutes",
      params: { hours: 1, minutes: 30 },
    });
    expect(durationLabel(480)).toEqual({ key: "roles.duration.hours", params: { count: 8 } });
    expect(durationLabel(30)).toEqual({ key: "roles.duration.minutes", params: { minutes: 30 } });
  });

  it("keeps the justification on one line and checks the work item number", () => {
    expect(oneLine("  Cover\nthe   shift\t")).toBe("Cover the shift");
    expect(justificationProblem(" a ")).toBe("roles.dialog.error.justificationShort");
    expect(justificationProblem("Shift cover")).toBeUndefined();
    expect(ticketProblem("")).toBeUndefined();
    expect(ticketProblem("sec-inc-48213")).toBeUndefined();
    expect(ticketProblem("48213")).toBe("roles.dialog.error.ticketFormat");
  });
});

describe("refusals", () => {
  it("keeps only the reason, contract roles and a number", () => {
    const conflict = roleChangeError(409, {
      code: "conflict",
      message: "free text never shown",
      details: { reason: "role_conflict", conflictsWith: ["approver", "superuser", 3] },
    });
    expect(conflict.reason).toBe("role_conflict");
    expect(conflict.conflictsWith).toEqual(["approver"]);
    expect(conflict.message).not.toContain("free text");
    expect(roleErrorKey(conflict)).toBe("roles.error.conflict");
    const tooLong = roleChangeError(422, {
      details: { reason: "duration_too_long", maxDurationMinutes: 240 },
    });
    expect(tooLong.maxDurationMinutes).toBe(240);
    expect(roleErrorKey(tooLong)).toBe("roles.error.durationTooLong");
    expect(
      roleErrorKey(roleChangeError(422, { details: { reason: "possible_client_data" } })),
    ).toBe("roles.error.clientData");
    expect(roleErrorKey(roleChangeError(403, { details: { reason: "not_eligible" } }))).toBe(
      "roles.error.notEligible",
    );
    expect(roleErrorKey(roleChangeError(429, {}))).toBe("roles.error.rateLimited");
    expect(roleErrorKey(roleChangeError(500, "<html>"))).toBe("roles.error.generic");
    expect(roleErrorKey(new Error("x"))).toBe("roles.error.generic");
  });
});

describe("pending activation", () => {
  const ok = {
    role: "soc_lead",
    durationMinutes: 120,
    justification: "Story SEC-INC-48252: lead the CFO fraud case",
    ticketId: "SEC-INC-48252",
    savedAt: NOW,
  };

  it("is read back field by field", () => {
    expect(parsePending(JSON.stringify(ok), NOW + 1000)).toEqual(ok);
  });

  it("is dropped when old, malformed or not a contract role", () => {
    expect(parsePending(JSON.stringify(ok), NOW + PENDING_MAX_AGE_MS + 1)).toBeUndefined();
    expect(parsePending("{", NOW)).toBeUndefined();
    expect(parsePending(null, NOW)).toBeUndefined();
    expect(parsePending(JSON.stringify({ ...ok, role: "superuser" }), NOW)).toBeUndefined();
    expect(parsePending(JSON.stringify({ ...ok, durationMinutes: 5000 }), NOW)).toBeUndefined();
    expect(parsePending(JSON.stringify({ ...ok, ticketId: "<script>" }), NOW)).toBeUndefined();
    expect(
      parsePending(JSON.stringify({ ...ok, justification: "x".repeat(201) }), NOW),
    ).toBeUndefined();
  });
});

describe("role set changes and history", () => {
  it("names the roles that dropped", () => {
    const before = session({ ...PFREI, active: { analyst_l2: 6, soc_lead: 1 } }, NOW);
    expect(droppedRoles(before, session(PFREI, NOW))).toEqual(["soc_lead"]);
  });

  it("labels each activation row", () => {
    const base = {
      id: "8e2a4c6b-1d3f-4a5b-8c7d-9e0f1a2b3c4d",
      userId: "pfrei",
      role: "soc_lead" as const,
      reason: "requested" as const,
      sessionId: "5b9d1f3a-2c4e-4d6f-8a0b-1c3e5a7b9d2f",
      startedAt: new Date(NOW - HOUR).toISOString(),
      expiresAt: new Date(NOW + HOUR).toISOString(),
    };
    expect(activationStatus(base, NOW)).toBe("roles.page.status.active");
    expect(activationStatus(base, NOW + 2 * HOUR)).toBe("roles.page.status.lapsed");
    expect(activationStatus({ ...base, endReason: "expired" }, NOW)).toBe(
      "roles.page.status.expired",
    );
  });

  it("reads the environment from the build, demo by default", () => {
    expect(environmentName(undefined)).toBe("demo");
    expect(environmentName("TEST")).toBe("test");
    expect(environmentName("none")).toBe("none");
    expect(environmentName("prod")).toBe("demo");
  });
});
