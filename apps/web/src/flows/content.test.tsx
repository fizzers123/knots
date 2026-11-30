import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import {
  defenderFlow,
  FLOW_ID,
  gate,
  scenarioRun,
  serveFlows,
  SHA,
  SHADOW_ID,
  shadowRun,
  version,
  type ServeOptions,
} from "./test/fixtures";

const main = () => screen.getByRole("main");

async function openVersion(options: ServeOptions = {}, roles = ["platform_admin"], id = "admin2") {
  serveMe(roles, [], id);
  serveFlows(options);
  const rendered = await renderApp(`/admin/flows/${FLOW_ID}/versions/2`, { entityDrawer: false });
  await within(main()).findByRole("heading", { level: 1, name: /version 2/ });
  await within(main()).findByText(/Markdown cell 0/);
  return rendered;
}

const checklist = () => within(main()).getByRole("region", { name: "Promotion checklist" });
const scenarios = () => within(main()).getByRole("region", { name: "Scenario tests" });
const shadow = () => within(main()).getByRole("region", { name: "Shadow runs against PROD" });

function checkLine(title: string): HTMLElement {
  const line = within(checklist())
    .getAllByRole("listitem")
    .find((item) => item.textContent?.includes(title));
  if (line === undefined) throw new Error(`no check ${title}`);
  return line;
}

function promoteButton(): HTMLButtonElement {
  return within(main()).getByRole("button", { name: "Promote to PROD" }) as HTMLButtonElement;
}

function explanation(button: HTMLElement): string {
  const id = button.getAttribute("aria-describedby");
  return id === null ? "" : (document.getElementById(id)?.textContent ?? "");
}

function scenarioCard(name: string): HTMLElement {
  return within(scenarios()).getByRole("heading", { name }).closest("li") as HTMLElement;
}

describe("promotion checklist", { timeout: 20_000 }, () => {
  it("passed: every check with its evidence, and promotion is offered", async () => {
    await openVersion();
    await within(checklist()).findByText(/Every check passed/);
    const lines = within(checklist()).getAllByRole("listitem");
    expect(lines.map((line) => line.dataset.outcome)).toEqual([
      "passed",
      "passed",
      "passed",
      "passed",
      "passed",
      "passed",
    ]);
    expect(checkLine("Content lint").textContent).toContain("0 blocking, 0 waived, 0 warnings");
    expect(checkLine("Flow test at 100% coverage").textContent).toMatch(
      /8 tests run, 0 failed, line coverage 100%/,
    );
    expect(checkLine("Scenario tests on TEST").textContent).toContain(
      "2 of 2 scenarios passed on TEST for this commit.",
    );
    expect(checkLine("Shadow runs against PROD").textContent).toMatch(
      /3 of 3 PROD batches compared with PROD version 1\..*52 same, 2 changed, 0 new, 0 missing\. Changed fields \(records\): severity \(2\)/,
    );
    expect(checkLine("Four-eyes").textContent).toMatch(/other than the author/);
    await waitFor(() => expect(promoteButton().disabled).toBe(false));
  });

  it("failed: the failing scenario is named and promotion is refused in plain language", async () => {
    await openVersion({
      scenarioRuns: [
        scenarioRun("credential-stealer", {
          status: "failed",
          failures: [
            {
              expectationId: "work-item",
              reason: "mismatch",
              fields: ["priority", "assignmentGroupId"],
            },
            { expectationId: "endpoint-section", reason: "missing" },
          ],
        }),
        scenarioRun("informational-only"),
      ],
      gate: gate({
        scenarios: {
          refusal: "scenarios_failed",
          scenarioIdsPassed: ["informational-only"],
          scenarioIdsFailed: ["credential-stealer"],
        },
      }),
    });
    await within(checklist()).findByText(/Not yet: promotion is refused/);
    const line = checkLine("Scenario tests on TEST");
    expect(line.dataset.outcome).toBe("failed");
    expect(line.textContent).toContain("Failed: Credential stealer on a client");
    expect(promoteButton().disabled).toBe(true);
    expect(explanation(promoteButton())).toBe(
      "Scenario tests failed on TEST for this commit: Credential stealer on a client. Fix the flow or the scenario and run them again.",
    );

    const card = scenarioCard("Credential stealer on a client");
    expect(within(card).getByText("Failed")).toBeTruthy();
    const items = within(card).getAllByRole("listitem");
    const byId = (id: string) =>
      items.find((item) => item.querySelector("code")?.textContent === id);
    expect(byId("work-item")?.dataset.outcome).toBe("broken");
    expect(byId("work-item")?.textContent).toContain(
      "work item: Incident, priority High, team soc-l2",
    );
    expect(byId("work-item")?.textContent).toContain(
      "Different values in: priority, assignmentGroupId",
    );
    expect(byId("endpoint-section")?.textContent).toContain("Did not happen.");
    expect(byId("stealer-alert")?.dataset.outcome).toBe("held");
    expect(byId("isolate-dry-run")?.textContent).toContain(
      "automation isolate-critical-edr ends succeeded (dry run)",
    );
    expect(within(scenarios()).getByRole("status").textContent).toBe(
      "1 of 2 passed, 1 failed, 0 could not run, 0 running, 0 not run yet.",
    );
  });

  it("missing: a scenario that has not run for this commit blocks promotion", async () => {
    await openVersion({
      scenarioRuns: [scenarioRun("informational-only")],
      gate: gate({
        scenarios: {
          refusal: "scenarios_missing",
          scenarioIdsPassed: ["informational-only"],
          scenarioIdsMissing: ["credential-stealer"],
        },
      }),
    });
    await within(checklist()).findByText(/Not yet/);
    expect(checkLine("Scenario tests on TEST").textContent).toContain(
      "Not run for this commit yet: Credential stealer on a client",
    );
    const card = scenarioCard("Credential stealer on a client");
    expect(within(card).getByText("Not run")).toBeTruthy();
    expect(within(card).getByText("No run on TEST for this commit yet.")).toBeTruthy();
    expect(explanation(promoteButton())).toContain(
      "Not every scenario has run on TEST for this commit yet: Credential stealer on a client.",
    );
  });

  it("a version without any scenario cannot be promoted", async () => {
    await openVersion({
      scenarios: [],
      scenarioRuns: [],
      gate: gate({ scenarios: { refusal: "scenarios_missing", scenarioIdsPassed: [] } }),
    });
    await within(scenarios()).findByText(/has no scenario tests/);
    await waitFor(() =>
      expect(explanation(promoteButton())).toContain("This version has no scenario tests."),
    );
  });

  it("running: the scenarios show as running and cannot be started twice", async () => {
    await openVersion({
      scenarioRuns: [
        scenarioRun("credential-stealer", { status: "running" }),
        scenarioRun("informational-only", { status: "running" }),
      ],
      gate: gate({
        scenarios: {
          refusal: "scenarios_missing",
          scenarioIdsMissing: ["credential-stealer", "informational-only"],
        },
      }),
    });
    const card = scenarioCard("Credential stealer on a client");
    expect(await within(card).findByText("Running")).toBeTruthy();
    const button = within(scenarios()).getByRole("button", { name: "Scenarios running…" });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await waitFor(() =>
      expect(checkLine("Scenario tests on TEST").dataset.outcome).toBe("running"),
    );
    expect(checkLine("Scenario tests on TEST").textContent).toContain(
      "2 scenarios are running now.",
    );
  });

  it("could not run: the error class is explained, never a value", async () => {
    await openVersion({
      scenarioRuns: [
        scenarioRun("credential-stealer", {
          status: "error",
          errorSummary: "ScratchUnavailable: CREATE DATABASE refused",
        }),
        scenarioRun("informational-only"),
      ],
      gate: gate({
        scenarios: {
          refusal: "scenarios_failed",
          scenarioIdsPassed: ["informational-only"],
          scenarioIdsFailed: ["credential-stealer"],
        },
      }),
    });
    const card = scenarioCard("Credential stealer on a client");
    expect(await within(card).findByText("Could not run")).toBeTruthy();
    expect(card.textContent).toContain("The isolated TEST database could not be created.");
  });

  it("starts the scenario runs for exactly this commit and explains a refusal", async () => {
    const start = capture("post", `/flows/${FLOW_ID}/versions/2/scenario-runs`, 409, {
      code: "conflict",
      message: "internal",
      details: { reason: "scenario_runs_running" },
    });
    const { user } = await openVersion();
    await user.click(
      within(scenarios()).getByRole("button", { name: "Run all scenarios on TEST" }),
    );
    expect((await within(scenarios()).findByRole("alert")).textContent).toBe(
      "Scenarios are already running for this version.",
    );
    expect(start.bodies).toEqual([{ commitSha: SHA.v2 }]);
  });

  it("soc_lead reads the checklist and results without any control", async () => {
    await openVersion({}, ["soc_lead"], "lmueller");
    await within(checklist()).findByText(/Every check passed|Not yet/);
    expect(within(scenarios()).queryByRole("button")).toBeNull();
    expect(within(shadow()).queryByRole("button")).toBeNull();
  });

  it("is not shown for a version that is not in TEST", async () => {
    serveMe(["platform_admin"], [], "admin2");
    serveFlows();
    await renderApp(`/admin/flows/${FLOW_ID}/versions/3`, { entityDrawer: false });
    await within(main()).findByRole("heading", { level: 1, name: /version 3/ });
    expect(within(main()).queryByRole("region", { name: "Promotion checklist" })).toBeNull();
    expect(within(main()).getByRole("region", { name: "Scenario tests" })).toBeTruthy();
  });
});

describe("shadow runs", { timeout: 20_000 }, () => {
  it("shows same, changed (field names with counts), new and missing; a stale run does not count", async () => {
    await openVersion({
      shadowRuns: [
        shadowRun(),
        shadowRun({
          id: SHADOW_ID.old,
          prodVersion: 3,
          same: 10,
          changed: 1,
          changedFields: [{ field: "priority", count: 1 }],
        }),
      ],
    });
    const region = shadow();
    await within(region).findByText(/1 completed shadow run of version 2 against PROD version 1/);
    expect(region.textContent).toContain("Changed fields (records): severity (2).");
    const rows = within(within(region).getByRole("table")).getAllByRole("row").slice(1);
    expect(rows[0]?.textContent).toContain("52 same, 2 changed, 0 new, 0 missing.");
    expect(rows[1]?.textContent).toContain("(PROD has changed since; does not count)");
  });

  it("an unchanged flow reports every record the same", async () => {
    await openVersion({
      shadowRuns: [shadowRun({ same: 54, changed: 0, changedFields: [] })],
    });
    expect(
      await within(shadow()).findByText("Every compared record is the same as in PROD."),
    ).toBeTruthy();
  });

  it("too few batches: the refusal says how many were compared", async () => {
    await openVersion({
      shadowRuns: [shadowRun({ status: "running", endedAt: null, batches: 1 })],
      gate: gate({
        shadow: { refusal: "shadow_insufficient", shadowBatches: 1, shadowBatchesRequired: 3 },
      }),
    });
    await within(checklist()).findByText(/Not yet/);
    expect(explanation(promoteButton())).toContain(
      "Shadow runs compared 1 of the 3 PROD batches promotion needs.",
    );
    expect(within(shadow()).getByRole("button", { name: "Shadow run in progress…" })).toBeTruthy();
  });

  it("a first promotion waives the shadow check", async () => {
    await openVersion({
      flow: defenderFlow({ prodVersion: null, versions: [version(2), version(3)] }),
      shadowRuns: [],
      gate: gate({}),
    });
    await within(shadow()).findByText(/No version of this flow runs in PROD yet/);
    expect(within(shadow()).queryByRole("button")).toBeNull();
  });

  it("starts a shadow run for exactly this commit", async () => {
    const start = capture("post", `/flows/${FLOW_ID}/versions/2/shadow-runs`, 202, shadowRun());
    const { user } = await openVersion();
    await user.click(within(shadow()).getByRole("button", { name: "Start a shadow run" }));
    await waitFor(() => expect(start.bodies).toEqual([{ commitSha: SHA.v2 }]));
  });
});

describe("promotion with the gate", { timeout: 20_000 }, () => {
  it("sends the reviewed shadow runs, and a 409 from the gate updates the checklist", async () => {
    const refused = gate({
      scenarios: {
        refusal: "scenarios_failed",
        scenarioIdsPassed: ["informational-only"],
        scenarioIdsFailed: ["credential-stealer"],
      },
    });
    const promote = capture("post", `/flows/${FLOW_ID}/versions/2/promote-prod`, 409, {
      code: "conflict",
      message: "Promotion refused: scenarios (credential-stealer)",
      details: { reason: "scenarios_failed", gate: refused },
    });
    const { user } = await openVersion();
    await waitFor(() => expect(promoteButton().disabled).toBe(false));
    await user.click(promoteButton());
    const dialog = screen.getByRole("dialog", { name: /Promote/ });
    expect(dialog.textContent).toContain("2 of 2 scenarios passed on TEST for this commit.");
    expect(dialog.textContent).toContain("1 shadow run reviewed, 3 batches:");
    await user.type(within(dialog).getByRole("textbox"), "Reviewed.");
    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(within(dialog).getByRole("button", { name: "Promote to PROD" }));
    expect((await within(dialog).findByRole("alert")).textContent).toBe(
      "Promotion refused: a scenario test failed on TEST for this commit. The checklist shows which.",
    );
    expect(dialog.textContent).not.toContain("Promotion refused: scenarios (credential-stealer)");
    expect(promote.bodies).toEqual([
      expect.objectContaining({ reviewedShadowRunIds: [SHADOW_ID.a] }),
    ]);
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(checkLine("Scenario tests on TEST").dataset.outcome).toBe("failed"));
    expect(promoteButton().disabled).toBe(true);
  });
});
