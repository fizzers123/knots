import { describe, expect, it } from "vitest";

import {
  decisionBlock,
  exceedsBlastRadius,
  needsApproval,
  needsConfirmation,
  newIdempotencyKey,
  noteRequired,
} from "./policy";
import { DISABLE_NO_DRY_RUN, inboxItem, ISOLATE, me, SCAN } from "./test/fixtures";

describe("needsConfirmation", () => {
  it("is required for high and critical risk only", () => {
    expect(needsConfirmation("low")).toBe(false);
    expect(needsConfirmation("medium")).toBe(false);
    expect(needsConfirmation("high")).toBe(true);
    expect(needsConfirmation("critical")).toBe(true);
  });
});

describe("needsApproval", () => {
  it("follows the risk class (four-eyes from medium up)", () => {
    expect(needsApproval(SCAN, 1)).toBe(false);
    expect(needsApproval({ ...SCAN, riskClass: "medium" }, 0)).toBe(true);
    expect(needsApproval(ISOLATE, 1)).toBe(true);
    expect(needsApproval(DISABLE_NO_DRY_RUN, 1)).toBe(true);
  });

  it("asks for approval above the blast-radius limit (NFR-16)", () => {
    expect(needsApproval(SCAN, 2)).toBe(false);
    expect(needsApproval(SCAN, 3)).toBe(true);
    expect(exceedsBlastRadius(SCAN, 3)).toBe(true);
    expect(exceedsBlastRadius(DISABLE_NO_DRY_RUN, 100)).toBe(false);
  });
});

describe("decisionBlock", () => {
  it("lets an approver decide someone else's request", () => {
    expect(decisionBlock(inboxItem(), me({ id: "nammann" }))).toBeNull();
  });

  it("never lets the requester or the person the access is for decide", () => {
    expect(decisionBlock(inboxItem({ requestedBy: "rkeller" }), me())).toBe("own_request");
    expect(decisionBlock(inboxItem({ requestedForId: "rkeller" }), me())).toBe("own_request");
    expect(decisionBlock(inboxItem({ requestedBy: "rkeller" }), me({ roles: ["approver"] }))).toBe(
      "own_request",
    );
  });

  it("denies by default without a known user", () => {
    expect(decisionBlock(inboxItem(), undefined)).toBe("unknown_user");
  });

  it("blocks a second step by the same person", () => {
    expect(decisionBlock(inboxItem(), me({ id: "droth" }))).toBe("earlier_step_by_me");
  });
});

describe("noteRequired", () => {
  it("asks for a reason on every rejection", () => {
    expect(noteRequired(inboxItem({ riskClass: "low" }), "reject")).toBe(true);
  });

  it("asks for a note when approving high or critical risk only", () => {
    expect(noteRequired(inboxItem({ riskClass: "medium" }), "approve")).toBe(false);
    expect(noteRequired(inboxItem({ riskClass: null }), "approve")).toBe(false);
    expect(noteRequired(inboxItem({ riskClass: "high" }), "approve")).toBe(true);
    expect(noteRequired(inboxItem({ riskClass: "critical" }), "approve")).toBe(true);
  });
});

describe("newIdempotencyKey", () => {
  it("is unique and within the contract's length bounds", () => {
    const keys = new Set(Array.from({ length: 50 }, () => newIdempotencyKey()));
    expect(keys.size).toBe(50);
    for (const key of keys) {
      expect(key.length).toBeGreaterThanOrEqual(8);
      expect(key.length).toBeLessThanOrEqual(128);
    }
  });
});
