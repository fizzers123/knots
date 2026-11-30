import { describe, expect, it } from "vitest";

import { ApiError } from "../shell/api";
import { creatableTypes, isTicketType } from "./creatable";
import { EMPTY_VALUES, latestExpiry, submitErrorKey, validate, type FormValues } from "./form";

const NOW = new Date("2026-10-27T10:00:00");
const VALID: FormValues = {
  ...EMPTY_VALUES,
  title: "  Suspicious PowerShell on LAPTOP-ZH-0412  ",
  priority: "high",
  assignmentGroupId: "soc-l2",
};

describe("validate", () => {
  it("builds the createTicket body, trimmed and without empty optional fields", () => {
    expect(validate("incident", VALID, NOW)).toEqual({
      ok: true,
      body: {
        type: "incident",
        title: "Suspicious PowerShell on LAPTOP-ZH-0412",
        priority: "high",
        classification: "internal",
        assignmentGroupId: "soc-l2",
      },
    });
  });

  it("names every missing required field", () => {
    const result = validate("incident", EMPTY_VALUES, NOW);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(Object.keys(result.errors).sort()).toEqual(["assignmentGroupId", "priority", "title"]);
    }
  });

  it("lets the contract schema reject what the form cannot know", () => {
    const result = validate("incident", { ...VALID, assignmentGroupId: "Not A Team!" }, NOW);
    expect(result).toEqual({
      ok: false,
      errors: { assignmentGroupId: { key: "create.error.invalid" } },
    });
    const services = validate("incident", { ...VALID, serviceIds: ["service-1"] }, NOW);
    expect(services.ok).toBe(false);
  });

  it("checks lengths", () => {
    const result = validate(
      "problem",
      { ...VALID, title: "x".repeat(301), descriptionMd: "y".repeat(20_001) },
      NOW,
    );
    expect(result.ok ? [] : Object.keys(result.errors).sort()).toEqual(["descriptionMd", "title"]);
  });

  it("sends a due date only for types that have one, as the end of that day", () => {
    const finding = validate("finding", { ...VALID, dueDate: "2026-12-31" }, NOW);
    expect(finding.ok && finding.body.dueAt).toBe(new Date("2026-12-31T23:59:59").toISOString());
    const incident = validate("incident", { ...VALID, dueDate: "2026-12-31" }, NOW);
    expect(incident.ok && "dueAt" in incident.body).toBe(false);
    expect(validate("vulnerability", { ...VALID, dueDate: "2026-10-26" }, NOW)).toMatchObject({
      ok: false,
      errors: { dueAt: { key: "create.error.duePast" } },
    });
  });

  it("requires an exception expiry of at most 12 months", () => {
    expect(latestExpiry(NOW)).toBe("2027-10-27");
    expect(validate("security_exception", VALID, NOW)).toMatchObject({
      errors: { dueAt: { key: "create.error.dueRequired" } },
    });
    expect(validate("security_exception", { ...VALID, dueDate: "2027-10-28" }, NOW)).toMatchObject({
      errors: { dueAt: { key: "create.error.expiryTooLate" } },
    });
    expect(validate("security_exception", { ...VALID, dueDate: "2027-10-27" }, NOW).ok).toBe(true);
  });
});

describe("submitErrorKey", () => {
  it("maps server answers to catalog messages, never to the server's text", () => {
    expect(submitErrorKey(new ApiError("http", 403, "forbidden"))).toBe("create.error.forbidden");
    expect(submitErrorKey(new ApiError("http", 422, "validation_failed"))).toBe(
      "create.error.rejected",
    );
    expect(submitErrorKey(new ApiError("http", 401, "step_up_required"))).toBe(
      "create.error.stepUp",
    );
    expect(submitErrorKey(new ApiError("http", 429, "rate_limited"))).toBe(
      "create.error.rateLimited",
    );
    expect(submitErrorKey(new ApiError("invalid_response", 201, undefined))).toBe(
      "create.error.failed",
    );
    expect(submitErrorKey(new Error("network"))).toBe("create.error.failed");
  });
});

describe("creatable types", () => {
  it("joins the types of several roles in contract order", () => {
    expect(creatableTypes(["approver", "analyst_l1"])).toEqual([
      "incident",
      "threat_hunt",
      "problem",
      "firewall_change",
      "firewall_request",
      "access_request",
      "service_request",
      "finding",
    ]);
    expect(creatableTypes(["employee", "platform_admin", "auditor"])).toEqual([]);
  });

  it("recognises contract types only", () => {
    expect(isTicketType("incident")).toBe(true);
    expect(isTicketType("superuser")).toBe(false);
  });
});
