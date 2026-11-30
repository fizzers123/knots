// @vitest-environment node -- reads the contract and worker Python sources from disk
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { DecisionPoint, Verdict } from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import { messages } from "./messages";
import { DECISION_POINT_INFO, simpleNameKey, stepOfStage } from "./points";
import { FALLBACK_FINDING, PLATFORM_MESSAGE_PREFIX } from "./provenance";
import { FALLBACK_REASONS } from "./types";

/**
 * SM-021: the web mirror of the decision points cannot drift from the contract. This test
 * reads `DECISION_POINT_STAGES` (flows.py), `DECISION_POINTS` and `FallbackReason`
 * (decisions.py) and the worker's platform finding (flows/decisions.py), and fails when
 * ./points.ts, ./types.ts, ./provenance.ts or the catalog disagree with them.
 */
const ROOT = resolve(import.meta.dirname, "../../../..");
const CONTRACTS = resolve(ROOT, "packages/contracts/src/vibesoar_contracts");
const flows = readFileSync(resolve(CONTRACTS, "flows.py"), "utf8");
const decisions = readFileSync(resolve(CONTRACTS, "decisions.py"), "utf8");
const worker = readFileSync(
  resolve(ROOT, "apps/worker/src/vibesoar_worker/flows/decisions.py"),
  "utf8",
);
const en: Readonly<Record<string, string>> = messages.en;

const lower = (name: string) => name.toLowerCase();

function stages(): Map<string, [string, string]> {
  const body = /^DECISION_POINT_STAGES[^{]*\{\n([\s\S]*?)^\}/m.exec(flows)?.[1] ?? "";
  const found = new Map<string, [string, string]>();
  for (const m of body.matchAll(
    /DecisionPoint\.([A-Z_]+): \(Capability\.([A-Z_]+), FlowStage\.([A-Z_]+)\)/g,
  )) {
    found.set(lower(m[1] ?? ""), [lower(m[2] ?? ""), lower(m[3] ?? "")]);
  }
  return found;
}

function specs(): Map<string, { fallback: string; simpleName: string }> {
  const found = new Map<string, { fallback: string; simpleName: string }>();
  for (const m of decisions.matchAll(
    /_spec\(\s*DecisionPoint\.([A-Z_]+),[\s\S]*?FallbackMode\.([A-Z_]+),\s*"([^"]+)",?\s*\)/g,
  )) {
    found.set(lower(m[1] ?? ""), { fallback: lower(m[2] ?? ""), simpleName: m[3] ?? "" });
  }
  return found;
}

describe("decision points against the contract", () => {
  it("knows every point, with its capability and stage", () => {
    const contract = stages();
    expect(contract.size).toBe(Object.keys(DecisionPoint).length);
    for (const [point, [capability, stage]] of contract) {
      expect(DECISION_POINT_INFO[point as DecisionPoint], point).toMatchObject({
        capability,
        stage,
      });
    }
  });

  it("knows every point's fallback mode and product name (S1, S4)", () => {
    const contract = specs();
    expect([...contract.keys()].sort()).toEqual(Object.keys(DecisionPoint).sort());
    for (const [point, spec] of contract) {
      expect(DECISION_POINT_INFO[point as DecisionPoint].fallback, point).toBe(spec.fallback);
      expect(en[simpleNameKey(point as DecisionPoint)], point).toBe(spec.simpleName);
      expect(en[`decisions.point.${point}`], point).toBeTruthy();
    }
  });

  it("maps every decision stage to a capability step", () => {
    for (const info of Object.values(DECISION_POINT_INFO)) {
      expect(stepOfStage(info.stage)).toBeDefined();
    }
    expect(stepOfStage("normalise")).toBeUndefined();
  });

  it("knows every fallback reason and the worker's platform finding", () => {
    const body = /^class FallbackReason\(StrEnum\):\n([\s\S]*?)^\S/m.exec(decisions)?.[1] ?? "";
    const reasons = [...body.matchAll(/^ {4}[A-Z_]+ = "([a-z_]+)"/gm)].map((m) => m[1]);
    expect(reasons).toEqual([...FALLBACK_REASONS]);
    expect(worker).toContain(
      `FALLBACK_MESSAGE_PREFIX: Final = "${PLATFORM_MESSAGE_PREFIX.slice(0, -1)}"`,
    );
    expect(worker).toContain(`FALLBACK_FINDING: Final = "${FALLBACK_FINDING}"`);
    for (const reason of FALLBACK_REASONS) {
      expect(en[`decisions.fallback.${reason}`], reason).toBeTruthy();
      expect(en[`decisions.reason.${reason}`], reason).toBeTruthy();
    }
  });

  it("has a text for every verdict", () => {
    for (const verdict of Object.values(Verdict)) {
      expect(en[`decisions.verdict.${verdict}`], verdict).toBeTruthy();
    }
  });
});
