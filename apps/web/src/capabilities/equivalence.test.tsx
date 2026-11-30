import { screen, within } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { RUN_CODES, runOutcome, type EquivalenceRun } from "./equivalence";
import { messages } from "./messages";
import { json, NOTEBOOK_PATH, openAs } from "./test/fixtures";

/**
 * AN-043: the evidence names each equivalence run by what it found. "Found differences" only
 * for a run that compared outputs and found differing ones; a failed run that compared
 * nothing by its code through the catalog (gold_not_current never reads as differences);
 * a run recorded before AN-043 (no code) as before.
 */
const CATALOG: Record<string, string> = messages.en;
const ID = (n: number) => `4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d${String(n).padStart(2, "0")}`;

function run(changes: Partial<EquivalenceRun>): EquivalenceRun {
  return {
    id: ID(1),
    capability: "detection",
    goldVersion: 5,
    requestedBy: "admin1",
    startedAt: "2026-11-06T09:00:00Z",
    endedAt: "2026-11-06T09:20:00Z",
    status: "failed",
    consumers: ["correlation"],
    compared: 0,
    differing: 0,
    differingConsumers: [],
    ...changes,
  };
}

describe("a run's outcome", () => {
  it("is passed, found differences, or the code of a run that compared nothing", () => {
    expect(runOutcome(run({ status: "passed", compared: 12 }))?.key).toBe(
      "capabilities.run.passed",
    );
    expect(
      runOutcome(run({ compared: 198, differing: 194, differingConsumers: ["correlation"] })),
    ).toEqual({ key: "capabilities.run.differing", values: { differing: 194, compared: 198 } });
    for (const code of RUN_CODES) {
      expect(runOutcome(run({ code }))?.key).toBe(`capabilities.runCode.${code}`);
    }
    expect(runOutcome(run({ code: "another_code" }))?.key).toBe("capabilities.runCode.unknown");
  });

  it("leaves a run recorded before AN-043 and a running one as they were shown", () => {
    expect(runOutcome(run({ code: null }))).toBeUndefined();
    expect(runOutcome(run({ status: "running", endedAt: null }))).toBeUndefined();
  });

  it("never reads gold_not_current, or any code, as differences", () => {
    for (const code of [...RUN_CODES, "unknown"]) {
      const text = CATALOG[`capabilities.runCode.${code}`];
      expect(text, code).toBeDefined();
      expect(text, code).not.toMatch(/differ/i);
      expect(text, code).toMatch(/nothing compared/);
    }
    expect(CATALOG["capabilities.refusal.equivalence_failed"]).not.toMatch(/differ/i);
    expect(CATALOG["capabilities.run.differing"]).toMatch(/found differences/);
  });
});

describe("the evidence's equivalence runs", { timeout: 20_000 }, () => {
  const main = () => screen.getByRole("main");

  it("shows each run's outcome through the catalog, and older runs by id alone", async () => {
    const evidence = operations["getNotebookEvidence"]?.response as Record<string, unknown>;
    await openAs(`${NOTEBOOK_PATH}?view=evidence&version=3`, ["auditor"], "auditor1", () =>
      server.use(
        http.get(
          apiUrl("/capabilities/:capability/notebooks/:stem/versions/:version/evidence"),
          () => json({ ...evidence, equivalenceRunIds: [ID(1), ID(2), ID(3), ID(4)] }),
        ),
        http.get(apiUrl("/capabilities/:capability/equivalence-runs"), () =>
          json([
            run({ id: ID(1), code: "gold_not_current" }),
            run({
              id: ID(2),
              compared: 198,
              differing: 194,
              differingConsumers: ["correlation"],
            }),
            run({ id: ID(3), status: "passed", compared: 198 }),
            run({ id: ID(4) }),
          ]),
        ),
      ),
    );
    const bundle = await within(main()).findByRole("region", { name: "Evidence of version 3" });
    const item = (n: number) => bundle.querySelector(`[data-run="${ID(n)}"]`) as HTMLElement;
    const notCurrent = await within(bundle).findByText(/the stored Gold was not yet/);
    expect(item(1).contains(notCurrent)).toBe(true);
    expect(item(1).textContent).not.toMatch(/differ/i);
    expect(item(2).textContent).toContain("found differences: 194 of 198 outputs differ");
    expect(item(3).textContent).toContain("passed: 198 outputs compared");
    expect(item(4).textContent).toBe(ID(4));
  });
});
