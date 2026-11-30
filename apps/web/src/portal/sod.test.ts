import { describe, expect, it } from "vitest";

import type { MyRequest } from "./api";
import { SOD_FOLLOW_UP_MS, SOD_POLL_MS, sodPollInterval } from "./Sod";

const CREATED = "2026-10-31T09:00:00Z";
const AT = Date.parse(CREATED);

function item(fields: Partial<MyRequest> = {}): MyRequest {
  return {
    ticketId: "ACC-REQ-50150",
    type: "access_request",
    title: "Access request",
    state: "waiting_for_approval",
    createdAt: CREATED,
    sodConflicts: [],
    ...fields,
  };
}

describe("sodPollInterval (SM-012)", () => {
  it("polls an access request during the first minute, conflicts shown or not", () => {
    expect(sodPollInterval(item(), AT + 1_000)).toBe(SOD_POLL_MS);
    expect(sodPollInterval(item(), AT + SOD_FOLLOW_UP_MS + 1)).toBe(false);
    const catalogConflict = { entitlementId: "payments-release", conflictsWith: "payments-entry" };
    expect(sodPollInterval(item({ sodConflicts: [catalogConflict] }), AT + 1_000)).toBe(
      SOD_POLL_MS,
    );
  });

  it("never polls other items, unknown data or unreadable dates", () => {
    expect(sodPollInterval(undefined, AT)).toBe(false);
    expect(sodPollInterval(item({ type: "firewall_request", state: "open" }), AT)).toBe(false);
    expect(sodPollInterval(item({ createdAt: "not a date" }), AT)).toBe(false);
  });
});
