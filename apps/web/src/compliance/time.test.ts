import { describe, expect, it } from "vitest";

import { createTranslator } from "../i18n";
import { appCatalogs } from "../i18n/registry";
import {
  formatDateTime,
  formatRemaining,
  fromLocalInputValue,
  remaining,
  toLocalInputValue,
} from "./time";

const t = createTranslator(appCatalogs(), "en", { strict: true });
const at = (iso: string) => Date.parse(iso);

describe("formatDateTime", () => {
  it("shows the API minute in the given zone", () => {
    expect(formatDateTime("2026-10-30T07:42:00Z", "en", "UTC")).toBe("Oct 30, 2026, 07:42 UTC");
    expect(formatDateTime("2026-10-30T07:42:00Z", "en", "Europe/Zurich")).toBe(
      "Oct 30, 2026, 08:42 GMT+1",
    );
    expect(formatDateTime("2026-07-30T07:42:00Z", "en", "Europe/Zurich")).toBe(
      "Jul 30, 2026, 09:42 GMT+2",
    );
  });

  it("cuts seconds off instead of rounding to the next minute", () => {
    expect(formatDateTime("2026-10-30T07:42:59.999Z", "en", "UTC")).toBe("Oct 30, 2026, 07:42 UTC");
  });

  it("respects an offset in the API timestamp", () => {
    expect(formatDateTime("2026-10-30T08:42:00+01:00", "en", "UTC")).toBe(
      "Oct 30, 2026, 07:42 UTC",
    );
  });

  it("uses the browser zone by default, to the minute", () => {
    const iso = "2026-10-30T07:42:00Z";
    const local = new Date(iso);
    const hhmm = `${String(local.getHours()).padStart(2, "0")}:${String(local.getMinutes()).padStart(2, "0")}`;
    expect(formatDateTime(iso, "en")).toContain(hhmm);
  });
});

describe("remaining", () => {
  it("counts whole minutes left", () => {
    const left = remaining("2026-10-30T07:42:00Z", at("2026-10-30T05:00:00Z"));
    expect(left).toEqual({ overdue: false, days: 0, hours: 2, minutes: 42, totalMinutes: 162 });
    expect(formatRemaining(left, t)).toBe("2 h 42 min left");
  });

  it("never shows more time than is left (seconds are cut off)", () => {
    const left = remaining("2026-10-30T07:42:00Z", at("2026-10-30T05:00:30Z"));
    expect(formatRemaining(left, t)).toBe("2 h 41 min left");
  });

  it("shows days for long clocks and minutes only for short ones", () => {
    expect(formatRemaining(remaining("2026-11-13T07:42:00Z", at("2026-10-30T05:00:00Z")), t)).toBe(
      "14 d 2 h 42 min left",
    );
    expect(formatRemaining(remaining("2026-10-30T05:09:00Z", at("2026-10-30T05:00:00Z")), t)).toBe(
      "9 min left",
    );
  });

  it("marks overdue deadlines", () => {
    const left = remaining("2026-10-30T07:42:00Z", at("2026-10-30T08:47:10Z"));
    expect(left.overdue).toBe(true);
    expect(formatRemaining(left, t)).toBe("Overdue by 1 h 5 min");
  });

  it("says due now within the deadline's minute", () => {
    expect(formatRemaining(remaining("2026-10-30T07:42:00Z", at("2026-10-30T07:41:30Z")), t)).toBe(
      "Due now",
    );
  });
});

describe("datetime-local values", () => {
  it("round-trip through the browser zone to an ISO timestamp with zone", () => {
    const ms = at("2026-10-30T09:15:00Z");
    const value = toLocalInputValue(ms);
    expect(value).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/);
    expect(fromLocalInputValue(value)).toBe("2026-10-30T09:15:00.000Z");
  });

  it("rejects incomplete values", () => {
    expect(fromLocalInputValue("")).toBeUndefined();
    expect(fromLocalInputValue("2026-10-30")).toBeUndefined();
  });
});
