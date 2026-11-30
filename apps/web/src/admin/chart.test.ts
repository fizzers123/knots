import { describe, expect, it } from "vitest";

import { enableStep, maySeeAutomations, maySeeSources, mayManageAutomations } from "./access";
import { buildSlots, CHART, layoutChart, niceMax } from "./chart";

const BUCKET = {
  start: "2026-10-27T07:00:00Z",
  received: 412,
  correlated: 9,
  suppressed: 37,
  falsePositive: 2,
  errors: 1,
  duplicates: 0,
};

describe("buildSlots", () => {
  it("has one slot per hour of the 24-hour window, zero where no bucket came", () => {
    const slots = buildSlots([BUCKET], "hour", "2026-10-26T10:00:00Z", "2026-10-27T10:00:00Z");
    expect(slots).toHaveLength(24);
    expect(slots[0]?.start).toBe("2026-10-26T10:00:00.000Z");
    const filled = slots.filter((slot) => slot.received > 0);
    expect(filled).toHaveLength(1);
    expect(slots[21]).toEqual({
      start: "2026-10-27T07:00:00.000Z",
      correlated: 9,
      new: 364,
      suppressed: 37,
      falsePositive: 2,
      received: 412,
      rejected: 1,
      total: 412,
    });
  });

  it("has one slot per day of the 30-day window", () => {
    const slots = buildSlots(
      [{ ...BUCKET, start: "2026-10-27T00:00:00Z" }],
      "day",
      "2026-09-28T00:00:00Z",
      "2026-10-28T00:00:00Z",
    );
    expect(slots).toHaveLength(30);
    expect(slots[29]?.received).toBe(412);
  });

  it("leaves out buckets outside the window and never counts new below zero", () => {
    /** A sensitive source: counts 1 to 4 show as 0, so the parts can exceed the total. */
    const sensitiveBucketWithPartsAboveTotal = {
      start: "2026-10-27T08:00:00Z",
      received: 0,
      correlated: 5,
      suppressed: 0,
      falsePositive: 0,
      errors: 0,
      duplicates: 0,
    };
    const slots = buildSlots(
      [{ ...BUCKET, start: "2026-10-25T07:00:00Z" }, sensitiveBucketWithPartsAboveTotal],
      "hour",
      "2026-10-26T10:00:00Z",
      "2026-10-27T10:00:00Z",
    );
    expect(slots.reduce((sum, slot) => sum + slot.received, 0)).toBe(0);
    expect(slots[22]?.new).toBe(0);
    expect(slots[22]?.total).toBe(5);
  });

  it("returns no slots for an invalid window", () => {
    expect(buildSlots([BUCKET], "hour", "2026-10-27T10:00:00Z", "2026-10-26T10:00:00Z")).toEqual(
      [],
    );
  });
});

describe("layoutChart", () => {
  it("stacks the dispositions bottom to top, proportional to a round maximum", () => {
    const slots = buildSlots([BUCKET], "hour", "2026-10-26T10:00:00Z", "2026-10-27T10:00:00Z");
    const layout = layoutChart(slots);
    expect(layout.max).toBe(500);
    const bar = layout.bars[21];
    expect(bar?.segments.map((segment) => segment.disposition)).toEqual([
      "correlated",
      "new",
      "suppressed",
      "falsePositive",
    ]);
    const plotHeight = CHART.height - CHART.top - CHART.bottom;
    const height = bar?.segments.reduce((sum, segment) => sum + segment.height, 0) ?? 0;
    expect(height).toBeCloseTo((412 / 500) * plotHeight, 1);
    expect(bar?.segments[0]?.y).toBeCloseTo(layout.plotBottom - (9 / 500) * plotHeight, 1);
    expect(layout.bars[0]?.segments).toEqual([]);
  });

  it("rounds the axis maximum", () => {
    expect(niceMax(0)).toBe(1);
    expect(niceMax(7)).toBe(10);
    expect(niceMax(412)).toBe(500);
    expect(niceMax(1200)).toBe(2000);
    expect(niceMax(2100)).toBe(2500);
  });
});

describe("access mirror", () => {
  it("shows the dashboard to platform admins and SOC leads only", () => {
    expect(maySeeSources(["platform_admin"])).toBe(true);
    expect(maySeeSources(["soc_lead"])).toBe(true);
    for (const role of ["analyst_l1", "analyst_l2", "auditor", "approver", "employee"]) {
      expect(maySeeSources([role]), role).toBe(false);
    }
  });

  it("lets SOC leads manage automations and platform admins read them", () => {
    expect(maySeeAutomations(["platform_admin"])).toBe(true);
    expect(mayManageAutomations(["platform_admin"])).toBe(false);
    expect(mayManageAutomations(["soc_lead"])).toBe(true);
    expect(maySeeAutomations(["auditor"])).toBe(false);
    expect(maySeeAutomations(["analyst_l2"])).toBe(false);
  });

  it("follows the four-eyes rule of enabling", () => {
    const rule = { enabled: false, requiresApproval: true, maxRiskClass: "high" as const };
    expect(enableStep(rule, "pfrei")).toBe("request");
    expect(enableStep({ ...rule, enableRequestedBy: "pfrei" }, "pfrei")).toBe("own_request");
    expect(enableStep({ ...rule, enableRequestedBy: "pfrei" }, "msteiner")).toBe("approve");
    expect(enableStep({ ...rule, enabled: true }, "pfrei")).toBe("on");
    expect(enableStep({ enabled: false, requiresApproval: false, maxRiskClass: "low" }, "x")).toBe(
      "enable",
    );
    const mediumRiskWithoutTheApprovalFlag = {
      enabled: false,
      requiresApproval: false,
      maxRiskClass: "medium",
    } as const;
    expect(enableStep(mediumRiskWithoutTheApprovalFlag, "x")).toBe("request");
  });
});
