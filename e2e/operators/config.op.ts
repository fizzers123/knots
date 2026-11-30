import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { expect, test, type Page } from "@playwright/test";

import { VAR_DIR } from "./files";
import type { Json, JsonObject } from "./plan";
import { Cast } from "./world";

/**
 * The demo change C14 (ADR 0017, CF-040), played by the people who make it, in the web app.
 * The reset (`scripts/demo_config.py`, step `config`) committed it as admin1 and deployed
 * it to TEST with his justification: `needToKnow.hr.grantedToTeams: [insider-risk]`.
 * Here, once its shadow evaluation against PROD has completed (24 h and 1000 decisions
 * outside the e2e stacks, `VIBESOAR_CONFIG_SHADOW_MIN_*`):
 *
 *  1. admin1 computes the impact report again (the directory facts come with sign-ins);
 *  2. sbrunner (CISO office, the owner team) approves it on the version page, bound to
 *     its compiled and impact hashes;
 *  3. admin2 promotes it with the confirmations and a justification of his own, and every
 *     API and worker process loads it.
 *
 * AN-045: none of the three signs in with a role (each holds only roles that need step-up);
 * the Cast's sign-in switches on their work role with the step-up first (session.ts,
 * WORK_ROLES): sbrunner approves as approver, admin1 and admin2 work as platform admin.
 *
 * For knots-test ("After the issues", step 2) and a rehearsal of add-on E. Repeatable: a
 * version already in PROD is reported done; a shadow evaluation that is not complete yet
 * fails with the hours it still needs, and nothing is approved or promoted. Report:
 * var/demo-config-report.json (versions, ids, hashes and reason codes only).
 *
 *   pnpm --filter @vibesoar/e2e exec playwright test -c operators/playwright.config.ts config.op.ts
 */
const REPORT = resolve(VAR_DIR, "demo-config-report.json");
const DOMAIN = "rbac";
const BASE = "/admin/access-config";
const C14 = "grantedToTeams: [insider-risk]";
const OWNER_NOTE =
  "CISO office: Insider Risk works HR cases; the impact report shows the one person who gains.";
const JUSTIFICATION =
  "HR need-to-know for Insider Risk (ADR 0017, C14): owner-approved by the CISO office, " +
  "shadow evaluation against PROD reviewed.";
const PROMOTION_NOTE = "Reviewed: the diff, the impact report, the shadow evaluation and the gate.";

interface Step {
  step: string;
  person: string;
  status: "done" | "skipped" | "failed";
  via: "ui" | "none";
  note: string;
}

function obj(value: Json | undefined): JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value : {};
}

function list(value: Json | undefined): Json[] {
  if (Array.isArray(value)) return value;
  const items = obj(value)["items"];
  return Array.isArray(items) ? items : [];
}

function str(value: Json | undefined): string {
  return typeof value === "string" ? value : "";
}

function num(value: Json | undefined): number {
  return typeof value === "number" ? value : 0;
}

function log(line: string): void {
  process.stdout.write(`${line}\n`);
}

function main(page: Page) {
  return page.getByRole("main");
}

async function openVersion(page: Page, n: number): Promise<void> {
  await page.goto(`${BASE}/${DOMAIN}/versions/${String(n)}`);
  await expect(main(page).getByRole("heading", { level: 1 })).toHaveText(
    `Access rules (RBAC), version ${String(n)}`,
  );
}

/** Every person signs in before the report is computed again. */
async function signInBeforeTheImpactReport(cast: Cast): Promise<void> {
  await cast.page("sbrunner");
  await cast.page("admin2");
}

test("the demo change C14: owner approval and promotion", async ({ browser }) => {
  const cast = new Cast(browser);
  const steps: Step[] = [];
  let version = 0;
  const write = () => {
    mkdirSync(dirname(REPORT), { recursive: true });
    writeFileSync(REPORT, `${JSON.stringify({ domain: DOMAIN, version, steps }, null, 2)}\n`);
  };
  const gate = async () =>
    obj(await cast.get("admin2", `/config/${DOMAIN}/versions/${String(version)}/promotion-gate`));
  const check = (g: JsonObject, name: string) =>
    list(g["checks"])
      .map(obj)
      .find((c) => str(c["name"]) === name) ?? {};
  try {
    const versions = list(await cast.get("admin1", `/config/${DOMAIN}/versions?limit=50`)).map(obj);
    const found: number[] = [];
    for (const v of versions) {
      const n = num(v["version"]);
      const detail = obj(await cast.get("admin1", `/config/${DOMAIN}/versions/${String(n)}`));
      const attributes = list(detail["documents"])
        .map(obj)
        .find((d) => str(d["path"]) === "config/rbac/attributes.yaml");
      if (str(attributes?.["text"]).includes(C14)) found.push(n);
    }
    version = Math.min(...found);
    if (!Number.isFinite(version)) throw new Error("no version holds the demo change C14");
    const status = str(
      obj(
        obj(await cast.get("admin1", `/config/${DOMAIN}/versions/${String(version)}`))["version"],
      )["status"],
    );
    log(`config: C14 is v${String(version)} (${status})`);
    if (status === "in_prod") {
      steps.push({
        step: "promote",
        person: "admin2",
        status: "skipped",
        via: "none",
        note: "already in PROD",
      });
      return;
    }
    if (status !== "in_test") throw new Error(`v${String(version)} is ${status}, not in TEST`);

    await signInBeforeTheImpactReport(cast);
    const shadow = check(await gate(), "shadow");
    if (!shadow["passed"]) {
      const g = await gate();
      const hours = Number(check(g, "shadow")["shadowHours"] ?? 0);
      throw new Error(
        `the shadow evaluation is not complete (${str(check(g, "shadow")["refusal"])}: ` +
          `${hours.toFixed(1)} of ${String(num(g["shadowMinHours"]))} h); try again later`,
      );
    }

    const admin = await cast.page("admin1");
    await admin.goto(`${BASE}/${DOMAIN}/versions/${String(version)}/impact`);
    await main(admin).getByRole("button", { name: "Compute again" }).click();
    await expect
      .poll(async () => str(check(await gate(), "impact_reviewed")["refusal"]), { timeout: 60_000 })
      .toBe("");
    steps.push({
      step: "impact",
      person: "admin1",
      status: "done",
      via: "ui",
      note: "computed again",
    });

    if (!check(await gate(), "owner_approval")["passed"]) {
      const owner = await cast.page("sbrunner");
      await openVersion(owner, version);
      await main(owner).getByRole("button", { name: "Approve as owner", exact: true }).click();
      const dialog = owner.getByRole("dialog", {
        name: `Owner approval of version ${String(version)}`,
      });
      await dialog
        .getByRole("checkbox", {
          name: "I reviewed the diff and the impact report of this version.",
        })
        .check();
      await dialog.getByRole("textbox", { name: "Note" }).fill(OWNER_NOTE);
      await dialog.getByRole("button", { name: "Approve as owner" }).click();
      await expect(dialog).toHaveCount(0, { timeout: 20_000 });
    }
    steps.push({ step: "approve-owner", person: "sbrunner", status: "done", via: "ui", note: "" });

    const promoter = await cast.page("admin2");
    await openVersion(promoter, version);
    const button = main(promoter).getByRole("button", { name: "Promote to PROD", exact: true });
    await expect(button).toBeEnabled({ timeout: 20_000 });
    await button.click();
    const dialog = promoter.getByRole("dialog", {
      name: `Promote version ${String(version)} to PROD`,
    });
    await dialog
      .getByRole("checkbox", { name: "I confirm the commit and the compiled hash shown above." })
      .check();
    await dialog
      .getByRole("checkbox", { name: "I reviewed the impact report with the hash shown above." })
      .check();
    await dialog
      .getByRole("checkbox", { name: /^I reviewed the .*shadow evaluations? shown/ })
      .check();
    await dialog.getByRole("radio", { name: "Allowed" }).check();
    await dialog.getByRole("textbox", { name: "Justification" }).fill(JUSTIFICATION);
    await dialog.getByRole("textbox", { name: "Note" }).fill(PROMOTION_NOTE);
    await dialog.getByRole("button", { name: "Promote to PROD" }).click();
    await expect(dialog).toHaveCount(0, { timeout: 30_000 });
    await expect
      .poll(
        async () => {
          const d =
            list(await cast.get("admin2", "/config/domains"))
              .map(obj)
              .find((x) => str(x["domain"]) === DOMAIN) ?? {};
          return (
            num(obj(d["prod"])["version"]) === version &&
            num(d["processes"]) > 0 &&
            num(d["loadedBy"]) === num(d["processes"])
          );
        },
        { message: "every process loads the demo change", timeout: 120_000 },
      )
      .toBe(true);
    steps.push({
      step: "promote",
      person: "admin2",
      status: "done",
      via: "ui",
      note: "loaded by every process",
    });
    log(`config: C14 v${String(version)} in PROD, loaded by every process`);
  } catch (error) {
    steps.push({
      step: "c14",
      person: "",
      status: "failed",
      via: "none",
      note: error instanceof Error ? error.message.slice(0, 200) : "failed",
    });
    throw error;
  } finally {
    write();
    await cast.close();
  }
});
