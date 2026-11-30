import { describe, expect, it } from "vitest";

import { appCatalogs } from "../i18n";
import { ApiError } from "../shell/api";
import { validateAccessStep, emptyAccess, accessBody } from "./access";
import { portalError } from "./api";
import { errorMessage, submitErrors } from "./errors";
import { checkFreeText } from "./form";
import {
  EMPTY_FIREWALL,
  FIREWALL_SERVER_FIELDS,
  firewallBody,
  objectEntityId,
  validateFirewallStep,
} from "./firewall";
import { stateKey, typeKey } from "./format";
import { messages } from "./messages";

const REASONS = [
  "not_in_catalog",
  "not_requestable_for",
  "already_requested",
  "not_in_inventory",
  "no_line_manager",
  "no_service_owner",
  "possible_client_data",
  "empty",
  "too_many_lines",
  "in_future",
  "too_old",
  "in_past",
  "too_far_ahead",
  "end_required",
  "too_long",
];

describe("portalError", () => {
  it("keeps only well-formed codes, reasons, field names and retry delays", () => {
    const error = portalError(422, {
      code: "validation_failed",
      message: "Anything the server says",
      details: { reason: "not_in_inventory", fields: ["sourceId", "<img>", 3], field: "x" },
    });
    expect(error).toBeInstanceOf(ApiError);
    expect([error.status, error.code, error.reason, error.fields]).toEqual([
      422,
      "validation_failed",
      "not_in_inventory",
      ["sourceId"],
    ]);
    expect(error.message).not.toContain("Anything");
    const hostile = portalError(429, { code: "<b>x</b>", details: { retryAfterSeconds: "9" } });
    expect([hostile.code, hostile.reason, hostile.retryAfterSeconds]).toEqual([
      undefined,
      undefined,
      undefined,
    ]);
    expect(portalError(429, { details: { retryAfterSeconds: 4.2 } }).retryAfterSeconds).toBe(5);
    expect(portalError(500, "not json").code).toBeUndefined();
  });
});

describe("error mapping", () => {
  const catalog = appCatalogs().en;

  it("has a catalog message for every reason the portal API answers", () => {
    for (const reason of REASONS) {
      const mapped = errorMessage(portalError(422, { details: { reason } }));
      expect(mapped.key, reason).not.toBe("portal.error.rejected");
      expect(catalog[mapped.key], reason).toBeDefined();
    }
  });

  it("names the field-specific variant where the meaning differs", () => {
    const key = (field: string, reason: string) =>
      errorMessage(portalError(422, { details: { field, reason } })).key;
    expect(key("startsAt", "in_past")).toBe("portal.error.startPast");
    expect(key("temporaryUntil", "in_past")).toBe("portal.error.expiryPast");
    expect(key("endsAt", "too_long")).toBe("portal.error.periodTooLongServer");
    expect(key("justification", "too_long")).toBe("portal.error.textTooLongServer");
  });

  it("puts each named field on its form field and the rest in the general message", () => {
    const split = submitErrors(
      portalError(422, {
        details: { reason: "not_in_inventory", fields: ["sourceId", "destinationId"] },
      }),
      FIREWALL_SERVER_FIELDS,
    );
    expect(Object.keys(split.fields)).toEqual(["sourceRef", "destinationRef"]);
    expect(split.general).toBeUndefined();
    const unknownField = submitErrors(
      portalError(422, { details: { reason: "too_long", field: "somethingElse" } }),
      FIREWALL_SERVER_FIELDS,
    );
    expect(unknownField.general?.key).toBe("portal.error.tooLongServer");
    const unknownReason = submitErrors(
      portalError(422, { details: { reason: "brand_new", field: "sourceId" } }),
      FIREWALL_SERVER_FIELDS,
    );
    expect(unknownReason.general?.key).toBe("portal.error.rejected");
  });

  it.each([
    [401, "unauthenticated", "portal.error.sessionExpired"],
    [403, "step_up_required", "portal.error.stepUp"],
    [403, "forbidden", "portal.error.forbidden"],
    [404, "not_found", "portal.error.notFound"],
    [413, "bad_request", "portal.error.tooLarge"],
    [429, "rate_limited", "portal.error.rateLimited"],
    [503, "internal", "portal.error.failed"],
  ])("maps %i %s", (status, code, key) => {
    expect(submitErrors(portalError(status, { code }), {}).general?.key).toBe(key);
  });

  it("maps a network failure or an invalid answer to the generic message", () => {
    expect(errorMessage(new TypeError("fetch failed")).key).toBe("portal.error.failed");
    expect(errorMessage(new ApiError("invalid_response", 200, undefined)).key).toBe(
      "portal.error.failed",
    );
  });

  it("uses only keys of the portal namespace", () => {
    for (const key of Object.keys(messages.en)) expect(key.startsWith("portal.")).toBe(true);
    expect(catalog[stateKey("waiting_for_approval")]).toBe("Waiting for approval");
    expect(stateKey("brand_new_state")).toBe("portal.state.other");
    expect(typeKey("incident")).toBe("portal.type.other");
  });
});

describe("form rules", () => {
  const now = new Date(2026, 9, 30, 10, 0, 0);

  it("limits the free text", () => {
    expect(checkFreeText("   ")?.key).toBe("portal.error.textRequired");
    expect(checkFreeText("x".repeat(2001))?.key).toBe("portal.error.textTooLong");
    expect(checkFreeText("a\n".repeat(60))?.key).toBe("portal.error.tooManyLines");
    expect(checkFreeText("Month-end closing.")).toBeUndefined();
  });

  it("builds firewall object IDs only from well-formed references", () => {
    expect(
      objectEntityId({ kind: "service_instance", ref: " at-1302 ", name: "", serviceId: "" }),
    ).toBe("service_instance:at-1302");
    expect(objectEntityId({ kind: "host", ref: "FS-ZH01", name: "", serviceId: "" })).toBe(
      "device:fs-zh01",
    );
    expect(
      objectEntityId({ kind: "zone", ref: "../tickets", name: "", serviceId: "" }),
    ).toBeUndefined();
    expect(objectEntityId({ kind: "zone", ref: "a/b", name: "", serviceId: "" })).toBeUndefined();
    expect(firewallBody(EMPTY_FIREWALL)).toBeUndefined();
  });

  it("keeps a temporary rule within a year and in the future", () => {
    const values = { ...EMPTY_FIREWALL, duration: "temporary" as const };
    expect(
      validateFirewallStep("duration", { ...values, untilDate: "2026-10-29" }, now).untilDate?.key,
    ).toBe("portal.error.expiryPast");
    expect(
      validateFirewallStep("duration", { ...values, untilDate: "2027-10-30" }, now).untilDate?.key,
    ).toBe("portal.error.temporaryTooLong");
    expect(validateFirewallStep("duration", { ...values, untilDate: "2027-10-28" }, now)).toEqual(
      {},
    );
  });

  it("bounds the access period by the entitlement's risk", () => {
    const high = {
      id: "payments-release",
      name: "Payments Hub: release payments",
      description: "",
      kind: "application_role" as const,
      riskClass: "high" as const,
      sodConflictsWith: [],
    };
    const base = { ...emptyAccess(now), forWhom: "self" as const, entitlement: high };
    expect(validateAccessStep("period", base, "jmeier", now).endDate?.key).toBe(
      "portal.error.endRequired",
    );
    expect(
      validateAccessStep("period", { ...base, endDate: "2027-10-30" }, "jmeier", now).endDate?.key,
    ).toBe("portal.error.periodTooLong");
    expect(validateAccessStep("period", { ...base, endDate: "2027-10-29" }, "jmeier", now)).toEqual(
      {},
    );
    expect(
      validateAccessStep("period", { ...base, startDate: "2027-05-01" }, "jmeier", now).startDate
        ?.key,
    ).toBe("portal.error.tooFarAhead");
    expect(
      validateAccessStep(
        "person",
        { ...base, forWhom: "report", reportUserId: "JMeier" },
        "jmeier",
        now,
      ).reportUserId?.key,
    ).toBe("portal.error.userIdSelf");
    expect(
      accessBody({ ...base, endDate: "2027-01-31", justification: "Deputy." }, "jmeier"),
    ).toEqual(expect.objectContaining({ forUserId: "jmeier", entitlementId: "payments-release" }));
  });
});
