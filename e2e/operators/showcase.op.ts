import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

import { expect, test, type Page } from "@playwright/test";

import { XDR_SILVER, notebookPage } from "../src/notebooks";
import { SHOWCASE_REPORT } from "./files";
import type { Json, JsonObject } from "./plan";
import { BROKEN, FIX, FLOW, NOTEBOOK_STEM, commitBroken, commitFix } from "./showcase";
import { main } from "./ui";
import { Cast } from "./world";

function log(line: string): void {
  process.stdout.write(`${line}\n`);
}

function obj(value: Json | undefined): JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value : {};
}

function list(value: Json | undefined): Json[] {
  if (Array.isArray(value)) return value;
  const items = obj(value)["items"];
  return Array.isArray(items) ? items : [];
}

interface Version {
  version: number;
  commitSha: string;
  status: string;
}

const FILE = `${NOTEBOOK_STEM}.ipynb`;
const NOTEBOOK_API = `/capabilities/${XDR_SILVER.capability}/notebooks/${XDR_SILVER.stem}`;
const JUSTIFICATIONS = {
  broken:
    "Showcase: the Defender XDR flow drops the IP evidence, which duplicates the device's " +
    "address; it goes through TEST first.",
  fix:
    "Showcase: the IP evidence is kept, and the alert's MITRE tactic joins the title of a " +
    "device alert; it goes through TEST first.",
} as const;

async function versions(cast: Cast): Promise<Version[]> {
  const notebook = obj(await cast.get("admin1", NOTEBOOK_API));
  return list(notebook["versions"]).map((v) => {
    const o = obj(v);
    return {
      version: typeof o["version"] === "number" ? o["version"] : 0,
      commitSha: typeof o["commitSha"] === "string" ? o["commitSha"] : "",
      status: typeof o["status"] === "string" ? o["status"] : "",
    };
  });
}

async function versionOf(cast: Cast, sha: string): Promise<Version | undefined> {
  return (await versions(cast)).find((v) => v.commitSha === sha);
}

async function until<T>(
  what: string,
  timeoutMs: number,
  probe: () => Promise<T | undefined>,
): Promise<T> {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const found = await probe();
    if (found !== undefined) return found;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((done) => setTimeout(done, 2000));
  }
}

/**
 * Real PROD traffic only: the shadow run waits for the next 3 Defender XDR batches
 * (a few minutes on a working day, up to half an hour on a quiet weekend).
 */
const SHADOW_WAIT_MS = Number(process.env["SHOWCASE_SHADOW_WAIT_MINUTES"] ?? "45") * 60_000;

const steps: {
  step: string;
  status: "done" | "skipped";
  via: "ui" | "api";
  seconds: number;
  note?: string;
}[] = [];

async function step(
  name: string,
  run: () => Promise<string | undefined | "skipped">,
  via: "ui" | "api" = "ui",
): Promise<void> {
  const t0 = Date.now();
  const result = await run();
  const entry = {
    step: name,
    status: result === "skipped" ? ("skipped" as const) : ("done" as const),
    via,
    seconds: Math.round((Date.now() - t0) / 1000),
    ...(result !== undefined && result !== "skipped" ? { note: result } : {}),
  };
  steps.push(entry);
  log(
    `[showcase] ${name}: ${entry.status} (${String(entry.seconds)} s, ${via})${entry.note === undefined ? "" : `, ${entry.note}`}`,
  );
}

/** The notebook page on one version, with its card in the Versions window. */
async function openVersion(page: Page, version: number): Promise<void> {
  await page.goto(notebookPage(XDR_SILVER, version));
  await expect(main(page).getByRole("heading", { level: 1 })).toContainText(
    `${FILE} version ${String(version)}`,
  );
}

function versionCard(page: Page, label: string) {
  return main(page)
    .getByRole("region", { name: "Versions", exact: true })
    .getByRole("article", { name: label, exact: true });
}

/** NB-070: the flows list is Platform › Capabilities, which syncs flows and notebooks. */
async function syncOnCapabilities(page: Page): Promise<void> {
  await page.goto("/admin/capabilities");
  await main(page).getByRole("button", { name: "Sync from repository" }).click();
  await expect(main(page).getByText(/new notebook versions? registered/)).toBeVisible({
    timeout: 60_000,
  });
}

/**
 * admin1: sync the repository, wait for the version's notebook test, deploy it to TEST.
 * On a rerun after the fix, the broken version stays where it is, never back to TEST.
 */
async function syncAndDeploy(cast: Cast, sha: string, why: string): Promise<Version> {
  const page = await cast.page("admin1");
  if ((await versionOf(cast, sha)) === undefined) await syncOnCapabilities(page);
  const tested = await until(`the notebook test of ${sha.slice(0, 8)}`, 300_000, async () => {
    const v = await versionOf(cast, sha);
    return v !== undefined && v.status !== "draft" ? v : undefined;
  });
  if (tested.status === "in_test" || tested.status === "in_prod") return tested;
  const aLaterVersionWasTested = (await versions(cast)).some(
    (v) => v.version > tested.version && v.status !== "draft",
  );
  if (aLaterVersionWasTested) return tested;
  await openVersion(page, tested.version);
  await versionCard(page, `v${String(tested.version)}`)
    .getByRole("button", { name: "Deploy to TEST…" })
    .click();
  const dialog = page.getByRole("dialog", {
    name: `Deploy ${FILE} version ${String(tested.version)} to TEST`,
  });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("textbox", { name: /^Justification/ }).fill(why);
  await dialog.getByLabel("Note (optional)").fill("Showcase: the change goes through TEST first.");
  await dialog.getByRole("button", { name: "Deploy to TEST" }).click();
  await expect(dialog).toHaveCount(0, { timeout: 30_000 });
  return until(`v${String(tested.version)} in TEST`, 60_000, async () => {
    const v = await versionOf(cast, sha);
    return v?.status === "in_test" ? v : undefined;
  });
}

interface ScenarioRunView {
  scenarioId: string;
  status: string;
  failures: string[];
}

/**
 * The notebook's version is the moved flow's version (ND13): its scenario runs are the
 * flow's.
 */
async function scenarioRuns(cast: Cast, version: number, sha: string): Promise<ScenarioRunView[]> {
  const raw = await cast.get("admin1", `/flows/${FLOW}/versions/${String(version)}/scenario-runs`);
  return list(raw)
    .map(obj)
    .filter((r) => r["commitSha"] === sha)
    .map((r) => ({
      scenarioId: String(r["scenarioId"]),
      status: String(r["status"]),
      failures: list(r["failures"]).map((f) => JSON.stringify(f)),
    }));
}

function newestRunPerScenario(runs: readonly ScenarioRunView[]): ScenarioRunView[] {
  const latest = new Map<string, ScenarioRunView>();
  for (const run of runs) if (!latest.has(run.scenarioId)) latest.set(run.scenarioId, run);
  return [...latest.values()];
}

/** The scenario runs the deploy started (the worker's), once every scenario of the commit ran. */
async function finishedScenarios(cast: Cast, v: Version): Promise<ScenarioRunView[]> {
  const finished = (runs: ScenarioRunView[]) =>
    runs.length >= 2 && runs.every((r) => r.status !== "running" && r.status !== "pending");
  return until("the scenario runs", 600_000, async () => {
    const values = newestRunPerScenario(await scenarioRuns(cast, v.version, v.commitSha));
    return finished(values) ? values : undefined;
  });
}

/**
 * admin2 starts the shadow run on the version's card: since LR-2 the author and the
 * deployer (admin1) may not start a shadow run of their own version (403 own_commit /
 * own_deployment).
 */
const SHADOW_STARTER = "admin2";

/**
 * The home page lists only the canaries that need attention; Platform › Capabilities
 * lists all (NB-070: the flows page redirects there). There the moved flow is named by
 * its notebook (NB-060, ND13: it keeps the id).
 */
const ALL_CANARIES_PAGE = "/admin/capabilities";

function checklist(page: Page, version: number) {
  return versionCard(page, `TEST v${String(version)}`).getByRole("region", {
    name: "Promotion checklist",
  });
}

/**
 * make demo-showcase (LV-022): "Change a flow in PROD, tested end to end", the chapter of
 * docs/demo-script.md, played by admin1 (the author) and admin2 (the second admin) in the
 * web app. Repeatable: commits and versions that exist are reused, steps that are done
 * are skipped. The report goes to var/demo-showcase-report.json.
 *
 * Since NB-060 the Defender XDR flow is the Silver notebook `detection/silver-defender-xdr`
 * (ND13: it continues the history of flow `defender-xdr`, so its versions and canaries
 * keep the flow's id), and its life cycle is the notebook page's (NB-070).
 *
 *  1. admin1 commits the broken change (showcase.ts, pushed into the stack's content
 *     repository), syncs on Platform › Capabilities and deploys it to TEST on the
 *     notebook page; the worker runs its scenarios;
 *  2. its scenario fails, naming the scenario and the field; admin2's Promote is refused
 *     with the reason;
 *  3. admin1 commits the fix, syncs and deploys it; its scenarios pass;
 *  4. admin2 starts a shadow run on the version's card (LR-2: not the author); on the next PROD batches it
 *     shows only the intended change (title);
 *  5. admin2 promotes it; 6. the promotion canary of the flow is green.
 */
const DEMO_SHOWCASE = "demo-showcase";

test(DEMO_SHOWCASE, async ({ browser }) => {
  const started = Date.now();
  const cast = new Cast(browser);
  try {
    let broken: Version | undefined;
    await step("admin1 commits the change that drops the IP evidence", () =>
      Promise.resolve(commitBroken().slice(0, 8)),
    );
    await step("admin1 syncs and deploys it to TEST", async () => {
      broken = await syncAndDeploy(cast, commitBroken(), JUSTIFICATIONS.broken);
      return `v${String(broken.version)}`;
    });
    if (broken === undefined) throw new Error("no broken version");
    const brokenVersion = broken;
    await step("its scenario fails, naming the field", async () => {
      const runs = await finishedScenarios(cast, brokenVersion);
      const failed = runs.filter((r) => r.status === "failed");
      expect(
        failed.map((r) => r.scenarioId),
        "the credential stealer scenario fails",
      ).toHaveLength(1);
      expect(failed[0]?.failures.join(" "), "the failure names the field").toMatch(/entityRefs/);
      if ((await versionOf(cast, brokenVersion.commitSha))?.status === "in_test") {
        const page = await cast.page("admin1");
        await openVersion(page, brokenVersion.version);
        await expect(checklist(page, brokenVersion.version)).toContainText(
          `Failed scenarios: ${failed[0]?.scenarioId ?? ""}`,
        );
      }
      return `failed: ${failed.map((r) => r.scenarioId).join(", ")}`;
    });
    await step("admin2 cannot promote it: the gate names the failed scenario", async () => {
      if ((await versionOf(cast, brokenVersion.commitSha))?.status !== "in_test") return "skipped";
      const page = await cast.page("admin2");
      await openVersion(page, brokenVersion.version);
      const gate = checklist(page, brokenVersion.version);
      await expect(gate).toContainText("Not yet: promotion is refused until every check passes.");
      await expect(gate).toContainText(/Failed scenarios: /);
      await expect(
        versionCard(page, `TEST v${String(brokenVersion.version)}`).getByRole("button", {
          name: "Promote to PROD…",
        }),
      ).toBeDisabled();
      return undefined;
    });

    let fixed: Version | undefined;
    await step("admin1 commits the fix with a better title", () =>
      Promise.resolve(commitFix().slice(0, 8)),
    );
    await step("admin1 syncs and deploys the fix to TEST", async () => {
      fixed = await syncAndDeploy(cast, commitFix(), JUSTIFICATIONS.fix);
      return `v${String(fixed.version)}`;
    });
    if (fixed === undefined) throw new Error("no fixed version");
    const fixedVersion = fixed;
    await step("its scenarios pass", async () => {
      const runs = await finishedScenarios(cast, fixedVersion);
      expect(
        runs.filter((r) => r.status !== "passed"),
        "every scenario passes",
      ).toEqual([]);
      return `${String(runs.length)} passed`;
    });

    await step("a shadow run on PROD batches shows only the intended change", async () => {
      const shownOnTheRunThatPromotedIt =
        (await versionOf(cast, fixedVersion.commitSha))?.status === "in_prod";
      if (shownOnTheRunThatPromotedIt) return "skipped";
      const path = `/flows/${FLOW}/versions/${String(fixedVersion.version)}/shadow-runs`;
      const shadow = async () => list(await cast.get(SHADOW_STARTER, path)).map(obj);
      const page = await cast.page(SHADOW_STARTER);
      if (!(await shadow()).some((r) => r["recorded"] !== true)) {
        await openVersion(page, fixedVersion.version);
        const card = versionCard(page, `TEST v${String(fixedVersion.version)}`);
        await card.getByRole("button", { name: "Start a shadow run against PROD" }).click();
        await expect(
          card.getByRole("status").filter({ hasText: "The shadow run compares" }),
        ).toBeVisible();
      }
      const done = await until("the shadow run's PROD batches", SHADOW_WAIT_MS, async () =>
        (await shadow()).find((r) => r["status"] === "completed" && r["recorded"] !== true),
      );
      const changed = list(done["changedFields"]).map((f) =>
        typeof f === "string" ? f : String(obj(f)["field"] ?? obj(f)["name"]),
      );
      expect(changed, "only the title changed").toEqual(["title"]);
      await openVersion(page, fixedVersion.version);
      await expect(checklist(page, fixedVersion.version)).toContainText(
        /\d+ of \d+ batches reviewed/,
      );
      return `changed: ${changed.join(", ")}; same ${String(done["same"])}, changed ${String(done["changed"])}`;
    });

    await step("admin2 promotes the fix", async () => {
      const current = await versionOf(cast, fixedVersion.commitSha);
      if (current?.status === "in_prod") return "skipped";
      const page = await cast.page("admin2");
      await openVersion(page, fixedVersion.version);
      await expect(checklist(page, fixedVersion.version)).toContainText(
        "Every check passed: this version may be promoted.",
        { timeout: 30_000 },
      );
      await versionCard(page, `TEST v${String(fixedVersion.version)}`)
        .getByRole("button", { name: "Promote to PROD…" })
        .click();
      const dialog = page.getByRole("dialog", {
        name: `Promote ${FILE} version ${String(fixedVersion.version)} to PROD`,
      });
      await dialog
        .getByRole("textbox", { name: /^Justification/ })
        .fill("Showcase: scenarios passed, the shadow run changes only the title.");
      await dialog
        .getByLabel("Review note (required)")
        .fill("Scenarios passed, the shadow diff changes only the title. Approved.");
      await dialog.getByRole("checkbox", { name: /^I reviewed the changes, the gate/ }).check();
      await dialog.getByRole("button", { name: "Promote to PROD" }).click();
      await until("the fix in PROD", 60_000, async () =>
        (await versionOf(cast, fixedVersion.commitSha))?.status === "in_prod" ? true : undefined,
      );
      return `v${String(fixedVersion.version)} in PROD`;
    });

    await step("the promotion canary is green", async () => {
      const run = await until("the promotion canary", 600_000, async () =>
        list(await cast.get("admin2", `/canary/runs?flowId=${FLOW}`))
          .map(obj)
          .find(
            (r) =>
              r["trigger"] === "promotion" &&
              r["version"] === fixedVersion.version &&
              ["passed", "failed", "error"].includes(String(r["status"])),
          ),
      );
      expect(run["status"], "the promotion canary").toBe("passed");
      const page = await cast.page("admin2");
      await page.goto(ALL_CANARIES_PAGE);
      const card = page
        .getByRole("region", { name: "PROD canaries" })
        .getByRole("listitem", { name: NOTEBOOK_STEM });
      await expect(card).toContainText(`PROD v${String(fixedVersion.version)}`);
      await expect(card).toContainText("Passing");
      await expect(card).toContainText("after a promotion");
      return "passed";
    });
  } finally {
    mkdirSync(dirname(SHOWCASE_REPORT), { recursive: true });
    writeFileSync(
      SHOWCASE_REPORT,
      `${JSON.stringify({ broken: BROKEN, fix: FIX, durationSeconds: Math.round((Date.now() - started) / 1000), steps }, null, 2)}\n`,
    );
    await cast.close();
  }
});
