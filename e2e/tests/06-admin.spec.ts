import { expect, test, type Page, type Request } from "@playwright/test";

import { API_URL } from "../src/env";
import {
  XDR_SILVER,
  check as gateCheck,
  gate,
  list,
  notebookPage,
  obj,
  pageClient,
  prodVersion,
  statusOf,
  str,
} from "../src/notebooks";
import { probeDefenderAlerts } from "../src/changes";
import { cast } from "../src/people";
import { XDR_FLOW, stageSilverCandidate } from "../src/silver";
import { changesWorld } from "../src/world";

/**
 * Admin views (KN-023, KN-025): the sources with counts only, and a flow version promoted
 * from TEST to PROD by a second platform admin (four-eyes, NFR-05). docs/demo-script.md,
 * add-on B. NB-070 and NB-060 (ADR 0021): the sources dashboard is the Bronze column of
 * Platform › Capabilities › Detection, and the Defender XDR flow is the Silver notebook
 * `detection/silver-defender-xdr`, which continues the flow's history. The reset leaves
 * its v1 in PROD (written and deployed by admin1, promoted by admin2); the setup below
 * stages v2 as admin1 through the real gates (commit, push, sync, deploy, scenarios) and
 * admin2's shadow run against PROD (NB-071).
 */
const people = cast();
changesWorld("detection/silver-defender-xdr: admin1's candidate promoted to PROD by admin2");
test.afterAll(() => people.close());

/**
 * The Silver notebook's candidate staged in `beforeAll` (v2 on a fresh reset: v1 is the shipped
 * one). The candidate (NB-071): admin1's v2 of the Silver notebook in TEST with its scenarios,
 * and admin2's shadow run against PROD, through the API's real gates.
 */
let TEST_VERSION = 0;
/** The version PROD runs before the candidate's promotion (v1 on a fresh reset). */
let PROD_VERSION = 0;

/** Business data the sources dashboard must never show (work items, people, hosts, IPs). */
const BUSINESS_DATA = [
  /\b(SEC|FW|ACC|SVC)-[A-Z]{3}-\d+\b/,
  /Jana Meier|jmeier|R\. Keller|rkeller/,
  /LAPTOP-ZH-0412|FS-ZH01/i,
  /203\.0\.113\.\d+|192\.0\.2\.\d+/,
];

/**
 * What a Bronze card or the pipeline must never show either (NFR-04, the old "Counts and
 * health only"): an entity key, a seeded work item's or alert's title, or a payload's
 * words. The cards show counts, health, times and notebook ids only.
 */
const RECORD_DATA = [
  /\b(device|user|ip|domain|file|process|mail|host|service|group|share|application):[a-z0-9]/i,
  /Malware contained on|Credential theft|command and control|credential access/i,
  /\(synthetic\)|KNOTS e2e .* probe/,
  /"(title|payload|entityIds?)"\s*:/,
];

function main(page: Page) {
  return page.getByRole("main");
}

/**
 * How many Bronze cards had items in the last 7 days: a volume grid (items per UTC day)
 * with at least one day above zero. A day reads "<day>: <count>" (compact, "1.2k").
 */
async function cardsWithItems(page: Page): Promise<number> {
  const grids = main(page).getByRole("list", { name: /^Bronze items of .* per UTC day$/ });
  let found = 0;
  for (const grid of await grids.all()) {
    const days = await grid.getByRole("listitem").allTextContents();
    if (days.some((day) => /[1-9]/.test(day.split(": ").at(-1) ?? ""))) found += 1;
  }
  return found;
}

test("sources on the capability page: a Bronze card per source, no business data", async ({
  browser,
}) => {
  const { page, context } = await people.get(browser, "admin1");
  let apiCalls: string[] = [];
  page.on("request", (request: Request) => {
    const url = new URL(request.url());
    if (url.pathname.startsWith("/api/")) apiCalls.push(url.pathname);
  });
  await page.goto("/");
  /** The home page names each source that needs attention (counts and health only). */
  const home = main(page).getByRole("region", { name: "Sources" });
  await expect(home).toContainText(/\d+ of \d+ sources healthy\./);
  const summary = (await home.textContent()) ?? "";
  const unhealthy = Number(/(\d+) sources? needs? attention\./.exec(summary)?.[1] ?? "0");
  const named = home
    .getByRole("list", { name: "Sources that need attention" })
    .getByRole("listitem");
  await expect(named).toHaveCount(unhealthy);
  for (const line of await named.allTextContents()) expect(line).toMatch(/needs attention/);
  const homeText = (await main(page).textContent()) ?? "";
  for (const pattern of BUSINESS_DATA) expect(homeText).not.toMatch(pattern);

  await test.step("NB-070: the sources dashboard merged into Platform › Capabilities › Detection", async () => {
    apiCalls = [];
    await page
      .getByRole("navigation", { name: "Main navigation" })
      .getByRole("link", { name: "Capabilities" })
      .click();
    await expect(main(page).getByRole("heading", { level: 1, name: "Capabilities" })).toBeVisible();
    await main(page).getByRole("link", { name: "Detection", exact: true }).click();
  });
  /** Each source is a Bronze card with its health, last item, lag and items per UTC day (7 days). */
  const pipeline = main(page).getByRole("region", { name: "Pipeline", exact: true });
  const bronze = pipeline.getByRole("region", { name: "Bronze", exact: true });
  const cards = bronze.getByRole("article");
  await expect(cards.first()).toBeVisible({ timeout: 20_000 });
  await test.step("one card per signal source of Detection (Defender, Sentinel, the DLP gateway, ...)", async () => {
    expect(await cards.count()).toBeGreaterThanOrEqual(9);
    await expect
      .poll(() => cardsWithItems(page), { message: "cards with Bronze items in the last 7 days" })
      .toBeGreaterThan(1);
  });

  const text = (await main(page).textContent()) ?? "";
  for (const pattern of BUSINESS_DATA) expect(text).not.toMatch(pattern);
  /** The Bronze cards and the pipeline: counts, health and ids only, never a record. */
  const shown = (await pipeline.textContent()) ?? "";
  for (const pattern of RECORD_DATA) expect(shown, String(pattern)).not.toMatch(pattern);
  await test.step("the pages ask only for the caller, the capabilities, the connector definitions and counts (NB-070): never a work item, a signal or a value", async () => {
    for (const path of apiCalls) {
      expect(path).toMatch(
        /^\/api\/v1\/(me|auth\/session|capabilities(\/[a-z_]+)?|capabilities\/[a-z_]+\/sources\/[a-z0-9_-]+\/connection|connectors\/definitions|flows|canary\/(overview|runs)|layers\/bronze-stats.*)$/,
      );
    }
  });
  await test.step("and a platform admin reads no business data through the API either (NFR-04)", async () => {
    const ticket = await context.request.get(`${API_URL}/api/v1/tickets/SEC-INC-48213`);
    expect([403, 404]).toContain(ticket.status());
    const queues = await context.request.get(`${API_URL}/api/v1/queues`);
    if (queues.ok()) {
      const body = (await queues.json()) as { id: string }[] | { items?: { id: string }[] };
      const list = Array.isArray(body) ? body : (body.items ?? []);
      expect(list, "no queues for a platform admin").toEqual([]);
    } else {
      expect([403, 404]).toContain(queues.status());
    }
  });
});

function promoteButton(page: Page) {
  return main(page).getByRole("button", { name: "Promote to PROD…", exact: true });
}

/** A version card of the notebook page's Versions window ("TEST v2", "PROD v1"). */
function card(page: Page, label: string) {
  return main(page)
    .getByRole("region", { name: "Versions", exact: true })
    .getByRole("article", { name: label, exact: true });
}

test.beforeAll(async ({ browser }) => {
  test.setTimeout(15 * 60_000);
  const author = pageClient(await people.page(browser, "admin1"), "admin1");
  const promoter = pageClient(await people.page(browser, "admin2"), "admin2");
  PROD_VERSION = await prodVersion(author, XDR_SILVER);
  TEST_VERSION = await stageSilverCandidate(author, promoter);
  expect(TEST_VERSION, "the candidate is newer than PROD").toBeGreaterThan(PROD_VERSION);
  /** A rerun on the same world: the candidate is in PROD, the one before it was PROD. */
  const rerunOnTheSameWorld = (await statusOf(author, XDR_SILVER, TEST_VERSION)) === "in_prod";
  if (rerunOnTheSameWorld) {
    PROD_VERSION = TEST_VERSION - 1;
  }
});

test("flows: TEST next to PROD; admin1, the author, cannot promote", async ({ browser }) => {
  const page = await people.page(browser, "admin1");
  await test.step("nothing waits for the author's own promotion, on the home page or the flows list", async () => {
    await page.goto("/");
    await expect(main(page).getByRole("region", { name: "Sources" })).toBeVisible();
    await expect(main(page).getByText(/waiting for your promotion/)).toHaveCount(0);
  });
  await test.step("NB-070: the flows list is Platform › Capabilities; the flow is its Silver notebook", async () => {
    await page.goto("/admin/flows");
    await expect(page).toHaveURL(/\/admin\/capabilities$/);
    await expect(main(page).getByRole("heading", { level: 1, name: "Capabilities" })).toBeVisible();
    await expect(main(page).getByText(/waiting for your promotion/)).toHaveCount(0);
    await page.goto("/admin/capabilities/detection");
    await main(page)
      .getByRole("region", { name: "Pipeline", exact: true })
      .getByRole("link", { name: "silver-defender-xdr.ipynb" })
      .first()
      .click();
    await expect(main(page).getByRole("heading", { level: 1 })).toHaveText(
      "silver-defender-xdr.ipynb",
    );
    await expect(main(page)).toContainText("Defender XDR alerts");
  });
  const testCard = card(page, `TEST v${String(TEST_VERSION)}`);
  const prod = card(page, `PROD v${String(PROD_VERSION)}`);
  await expect(testCard).toContainText("waiting for promotion");
  await expect(testCard).toContainText(/coverage 100(\.0+)? %/);
  await expect(prod).toContainText("in PROD");
  await expect(prod).toContainText(/Promoted by\s*admin2/);

  await page.goto(notebookPage(XDR_SILVER, TEST_VERSION));
  await expect(promoteButton(page)).toBeVisible();
  await expect(promoteButton(page)).toBeDisabled();
  await expect(promoteButton(page)).toHaveAccessibleDescription(
    /The author does not promote their own version\./,
  );
});

test("canary health: the admin home shows the PROD canaries, linked to every canary", async ({
  browser,
}) => {
  const page = await people.page(browser, "admin1");
  await page.goto("/");
  const card = main(page).getByRole("region", { name: "PROD canaries" });
  await expect(card).toBeVisible();
  await test.step('attention only: what is degraded or failing, else one line that all pass; canaries are on again after the reset, before their first run a flow is "Unknown"', async () => {
    await expect(card).toContainText(
      /Every flow and automation in PROD passes its canary\.|Degraded|Failing|Unknown|No finished canary run yet/,
    );
  });
  for (const line of BUSINESS_DATA) expect((await card.textContent()) ?? "").not.toMatch(line);
  await card.getByRole("link", { name: "All canaries on the flows page" }).click();
  await test.step("NB-070: the flows page redirects to Platform › Capabilities, which lists them", async () => {
    await expect(page).toHaveURL(/\/admin\/capabilities$/);
  });
  const all = main(page).getByRole("region", { name: "PROD canaries" });
  await expect(all).toContainText(/\d+ of \d+ passing\. Canaries run every \d+ minutes\./);
  await test.step("NB-060: the moved flow is named by its notebook (ND13: it keeps the id defender-xdr)", async () => {
    await expect(all.getByRole("listitem", { name: "silver-defender-xdr" })).toBeVisible();
  });
});

/** The promotion checklist of the version card: one list item per check of the gate. */
function checklist(page: Page) {
  return card(page, `TEST v${String(TEST_VERSION)}`).getByRole("region", {
    name: "Promotion checklist",
  });
}

function check(page: Page, title: string) {
  return checklist(page).getByRole("listitem").filter({ hasText: title });
}

/** Reloads the notebook page until the gate allows it (the shadow run needs PROD batches). */
async function untilAllowed(page: Page, timeoutMs: number): Promise<void> {
  await expect
    .poll(
      async () => {
        await page.reload();
        await expect(checklist(page).getByText(/^(Every check passed|Not yet)/)).toBeVisible();
        return checklist(page)
          .getByText(/^Every check passed/)
          .count();
      },
      { timeout: timeoutMs, intervals: [10_000, 20_000, 30_000] },
    )
    .toBe(1);
}

test("promotion checklist: scenarios passed, the shadow state, Promote only once allowed", async ({
  browser,
}) => {
  const page = await people.page(browser, "admin2");
  const reader = pageClient(page, "admin2");
  await page.goto(notebookPage(XDR_SILVER, TEST_VERSION));
  await expect(checklist(page)).toBeVisible();
  const verdict = checklist(page).getByText(/^(Every check passed|Not yet)/);
  await expect(verdict).toBeVisible();
  /**
   * The worker ran every scenario of this commit on TEST after admin1's deploy: all passed
   * (at least 2, LR-15). The checklist says passed; the gate names the runs.
   */
  const scenarios = check(page, "Scenarios");
  await expect
    .poll(
      async () =>
        gateCheck(await gate(reader, XDR_SILVER, TEST_VERSION), "scenarios")["passed"] === true,
      { message: "the scenarios check of the gate passes", timeout: 10 * 60_000 },
    )
    .toBe(true);
  /** The moved flow's version is the notebook's (ND13): its scenario runs are the flow's. */
  const runs = list(
    await reader.get(`/flows/${XDR_FLOW}/versions/${String(TEST_VERSION)}/scenario-runs`),
  ).map(obj);
  const newest = new Map<string, string>();
  for (const run of runs) {
    const id = str(run["scenarioId"]);
    if (!newest.has(id)) newest.set(id, str(run["status"]));
  }
  expect(newest.size, "scenarios of the flow").toBeGreaterThanOrEqual(2);
  expect(
    [...newest.values()].every((status) => status === "passed"),
    JSON.stringify([...newest]),
  ).toBe(true);
  await page.reload();
  await expect(scenarios).toContainText("passed");
  /** Not the first promotion of defender-xdr: the shadow run against PROD counts (L8). */
  const shadow = check(page, "Shadow against PROD");
  await expect(shadow).toContainText(/passed|failed/);
  await expect(shadow).toContainText(/\d+ of \d+ batches reviewed/);
  await expect(check(page, "Four-eyes")).toContainText("passed");
  await test.step("AN-071: the shipped notebook lints clean, so the content lint check passes too", async () => {
    await expect(check(page, "Content lint")).toContainText("passed");
    await expect(check(page, "Content lint")).toContainText("0 blocking");
  });

  if (
    (await checklist(page)
      .getByText(/^Not yet/)
      .count()) > 0
  ) {
    await test.step("while the gate refuses, admin2 (allowed to promote) cannot: Promote is disabled", async () => {
      await expect(shadow).not.toContainText("passed");
      await expect(promoteButton(page)).toBeDisabled();
    });
  }
  test.setTimeout(20 * 60_000);
  /**
   * The shadow run compares the next 3 PROD batches of Defender XDR (real traffic). FT-003:
   * the spec brings its own traffic, a PROD alert every 30 s for 4 minutes, so the batches
   * come whichever files ran before (alone on a quiet world they did not within 18 min).
   */
  const traffic = probeDefenderAlerts(8, 30_000);
  await untilAllowed(page, 18 * 60_000);
  await traffic;
  await expect(shadow).toContainText("passed");
  await expect(promoteButton(page)).toBeEnabled();
});

test("flows: admin2 reviews the test report and promotes the TEST version to PROD", async ({
  browser,
}) => {
  const page = await people.page(browser, "admin2");
  await test.step("the home page names the version that waits for admin2, one click from Promote", async () => {
    await page.goto("/");
    const waiting = main(page).getByRole("region", { name: /waiting for your promotion$/ });
    /** NB-060: the moved flow is named by its notebook (ND13: it keeps the id defender-xdr). */
    const promoteLinkName = `Review and promote silver-defender-xdr v${String(TEST_VERSION)}`;
    const link = waiting.getByRole("link", { name: promoteLinkName });
    await expect(link.locator("xpath=..")).toContainText(
      "Written by admin1, deployed to TEST by admin1",
    );
    await link.click();
  });
  await test.step("NB-070: the version opens on the notebook that continues the flow", async () => {
    await expect(page).toHaveURL(
      /\/admin\/capabilities\/detection\/notebooks\/silver-defender-xdr/,
    );
  });
  const testCard = card(page, `TEST v${String(TEST_VERSION)}`);
  await expect(testCard.getByRole("region", { name: "Promotion checklist" })).toContainText(
    "Every check passed: this version may be promoted.",
  );
  await expect(testCard).toContainText(/coverage 100(\.0+)? %/);
  await expect(testCard).toContainText(/Author\s*admin1/);
  await expect(promoteButton(page)).toBeEnabled();
  await promoteButton(page).click();
  const dialog = page.getByRole("dialog", {
    name: `Promote silver-defender-xdr.ipynb version ${String(TEST_VERSION)} to PROD`,
  });
  const submit = dialog.getByRole("button", { name: "Promote to PROD" });
  await dialog
    .getByRole("textbox", { name: /^Justification/ })
    .fill("The Defender XDR flow's candidate passed its test, scenarios and shadow run.");
  await dialog
    .getByLabel("Review note (required)")
    .fill("Reviewed the diff, the flow test and the TEST run.");
  await dialog.getByRole("checkbox", { name: /^I reviewed the changes, the gate/ }).check();
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(dialog).toHaveCount(0, { timeout: 30_000 });

  await expect
    .poll(() => statusOf(pageClient(page, "admin2"), XDR_SILVER, TEST_VERSION), { timeout: 30_000 })
    .toBe("in_prod");
  await page.goto(notebookPage(XDR_SILVER));
  const prod = card(page, `PROD v${String(TEST_VERSION)}`);
  await expect(prod).toContainText("in PROD");
  await expect(prod).toContainText(/Promoted by\s*admin2/);
  /** The version before is an earlier version now, no longer in PROD. */
  const earlier = main(page).getByRole("table", { name: "Earlier versions of this notebook" });
  const row = earlier.getByRole("row").filter({
    has: page.getByRole("link", { name: `v${String(PROD_VERSION)}`, exact: true }),
  });
  await expect(row).toHaveCount(1);
  await expect(row).not.toContainText("in PROD");
  /** The flow's id stays: PROD runs the notebook's version under flow defender-xdr. */
  const flow = await page.request.get(`/api/v1/flows/${XDR_FLOW}`);
  expect(flow.ok()).toBe(true);
});
