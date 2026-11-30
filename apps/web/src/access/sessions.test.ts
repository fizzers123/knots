import { describe, expect, it } from "vitest";

import { DEFAULT_STEP_UP_PATH, parseStepUp, stepUpHref } from "./api";
import {
  connectSteps,
  DEFAULT_POLL_INTERVALS,
  extendChoices,
  formatRemaining,
  liveSessionFor,
  pollInterval,
  sortSessions,
  upsertSession,
} from "./sessions";
import { makeSession } from "./test/renderAccess";

const states = (steps: { state: string }[]) => steps.map((s) => s.state);

describe("connectSteps", () => {
  it("never starts role activation before step-up passed", () => {
    expect(states(connectSteps("idle", undefined))).toEqual([
      "done",
      "pending",
      "pending",
      "pending",
      "pending",
    ]);
    expect(states(connectSteps("checking", undefined))[1]).toBe("current");
    const blocked = connectSteps("stepUp", undefined);
    expect(states(blocked)).toEqual(["done", "blocked", "pending", "pending", "pending"]);
  });

  it("follows the session status", () => {
    const at = (status: Parameters<typeof makeSession>[0]) =>
      states(connectSteps("idle", makeSession(status)));
    expect(at({ status: "waiting_for_approval", startedAt: null })).toEqual([
      "done",
      "done",
      "current",
      "pending",
      "pending",
    ]);
    expect(at({ status: "activating", startedAt: null }).slice(2)).toEqual([
      "done",
      "current",
      "pending",
    ]);
    expect(at({ status: "active" }).slice(2)).toEqual(["done", "done", "done"]);
    expect(at({ status: "rejected", startedAt: null })[2]).toBe("failed");
    expect(at({ status: "ended", startedAt: null, endReason: "failed" })[3]).toBe("failed");
  });
});

describe("pollInterval", () => {
  const i = DEFAULT_POLL_INTERVALS;
  it("polls fast while in progress, slower while active, not at all otherwise", () => {
    expect(pollInterval(undefined, i)).toBe(false);
    expect(pollInterval([makeSession({ status: "activating" })], i)).toBe(i.progressMs);
    expect(pollInterval([makeSession()], i)).toBe(i.activeMs);
    expect(pollInterval([makeSession({ status: "ended" })], i)).toBe(false);
  });
});

describe("formatRemaining", () => {
  it("formats minutes and hours and clamps at zero", () => {
    expect(formatRemaining(65_000)).toBe("01:05");
    expect(formatRemaining(3_600_000 + 5 * 60_000)).toBe("1:05:00");
    expect(formatRemaining(-5_000)).toBe("00:00");
    expect(formatRemaining(400)).toBe("00:01");
  });
});

describe("extendChoices", () => {
  it("keeps the session within 4 hours of its start", () => {
    const start = Date.parse("2026-10-27T08:00:00Z");
    const session = (expiresMin: number) =>
      makeSession({
        startedAt: new Date(start).toISOString(),
        expiresAt: new Date(start + expiresMin * 60_000).toISOString(),
      });
    expect(extendChoices(session(60))).toEqual([15, 30, 60, 120]);
    expect(extendChoices(session(200))).toEqual([15, 30]);
    expect(extendChoices(session(240))).toEqual([]);
    expect(extendChoices(makeSession({ status: "ended" }))).toEqual([]);
  });
});

describe("session lists", () => {
  it("finds the newest live session per target and upserts by id", () => {
    const old = makeSession({ id: "a", status: "ended", startedAt: "2026-10-26T08:00:00Z" });
    const live = makeSession({ id: "b" });
    expect(liveSessionFor([old, live], "device:fs-zh01")?.id).toBe("b");
    expect(liveSessionFor([old], "device:fs-zh01")).toBeUndefined();
    expect(sortSessions([old, live]).map((s) => s.id)).toEqual(["b", "a"]);
    const updated = upsertSession([old, live], { ...live, status: "ended" });
    expect(updated).toHaveLength(2);
    expect(updated[0]?.status).toBe("ended");
  });
});

describe("step-up parsing", () => {
  it("accepts only a same-origin auth path", () => {
    const body = (stepUpUrl: unknown) => ({
      code: "step_up_required",
      message: "Step-up required",
      details: { stepUpUrl, maxAgeSeconds: 300 },
    });
    expect(parseStepUp(401, body("/api/v1/auth/step-up"))).toBe("/api/v1/auth/step-up");
    expect(parseStepUp(401, body("https://evil.example/x"))).toBe(DEFAULT_STEP_UP_PATH);
    expect(parseStepUp(401, body("//evil.example/x"))).toBe(DEFAULT_STEP_UP_PATH);
    expect(parseStepUp(401, body(undefined))).toBe(DEFAULT_STEP_UP_PATH);
    expect(parseStepUp(401, { code: "unauthenticated", message: "x" })).toBeUndefined();
    expect(parseStepUp(403, body("/api/v1/auth/step-up"))).toBeUndefined();
  });

  it("builds a step-up link that returns to a local path only", () => {
    expect(stepUpHref("/api/v1/auth/step-up", "/tickets/SEC-INC-48213?tab=a")).toBe(
      "/api/v1/auth/step-up?returnTo=%2Ftickets%2FSEC-INC-48213%3Ftab%3Da",
    );
    expect(stepUpHref("/api/v1/auth/step-up", "//evil.example")).toBe(
      "/api/v1/auth/step-up?returnTo=%2F",
    );
  });
});
