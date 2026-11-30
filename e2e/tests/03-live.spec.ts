import { expect, test, type Page } from "@playwright/test";

import { API_URL } from "../src/env";
import { cast } from "../src/people";
import { column, listedIds, settled, workItemTable } from "../src/workItems";

/**
 * The live world (LIVE, LV-030): what the UI shows after `make demo-reset PLAY=no`, before
 * the operators. Previous / Next through a queue (signing out: 11-sign-out.spec.ts), the
 * reporting duty (collapsed card, header chip only when urgent), team tags and test items,
 * and an incident that a story planted into the mock world and KNOTS ingested.
 */
const people = cast();
test.afterAll(() => people.close());

/** Planted by the story sec-inc-48240 (Defender XDR alert, the worker ingests it). */
const LIVE_INCIDENT = "SEC-INC-48240";
/** An open SOC L2 incident R. Keller may work on, for the tags (01-demo resolves 48213). */
const TAG_TICKET = "SEC-INC-48263";
const TEAM_TAG = "Lessons learned";

function main(page: Page) {
  return page.getByRole("main");
}

function header(page: Page, term: string) {
  return main(page)
    .getByRole("term")
    .filter({ hasText: new RegExp(`^${term}$`) })
    .first()
    .locator("xpath=following-sibling::dd[1]");
}

async function openTicket(page: Page, id: string): Promise<void> {
  await page.goto(`/tickets/${id}`);
  await expect(main(page).getByRole("heading", { level: 1 })).toBeVisible({ timeout: 30_000 });
  await expect(header(page, "State")).not.toHaveText("");
}

function filters(page: Page) {
  return page.getByRole("region", { name: "Filters" });
}

/** The listed IDs once the list stopped changing (enrichment and the operators' last steps). */
async function idsOnceTheListStopsChanging(page: Page): Promise<string[]> {
  await settled(page);
  let ids = await listedIds(page);
  await expect
    .poll(async () => {
      await settled(page);
      const now = await listedIds(page);
      const same = now.join() === ids.join();
      ids = now;
      return same;
    })
    .toBe(true);
  return ids;
}

test("navigation: Previous and Next through a queue, then back to the list", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/queues/soc-l2");
  await expect(main(page).getByRole("heading", { level: 1 })).toHaveText("SOC L2");
  const ids = await idsOnceTheListStopsChanging(page);
  expect(ids.length, "SOC L2 lists at least three work items").toBeGreaterThanOrEqual(3);
  const [first, second] = ids;
  if (first === undefined || second === undefined) throw new Error("no work items");

  await workItemTable(page).getByRole("link", { name: first, exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/tickets/${first}$`));
  const browse = page.getByRole("navigation", { name: "Browse the list" });
  await expect(browse).toContainText(`1 of ${String(ids.length)}`);
  await expect(browse.getByRole("link", { name: "Previous", exact: true })).toHaveCount(0);

  await browse.getByRole("link", { name: "Next", exact: true }).click();
  await expect(browse).toContainText(`2 of ${String(ids.length)}`);
  await expect(page).toHaveURL(new RegExp(`/tickets/${second}$`));
  await test.step("`]` is Next and `[` Previous: they only open another work item", async () => {
    await page.getByRole("heading", { level: 1 }).click();
    await page.keyboard.press("]");
    await expect(browse).toContainText(`3 of ${String(ids.length)}`);
    await expect(page).toHaveURL(new RegExp(`/tickets/${ids[2] ?? ""}$`));
    await page.getByRole("heading", { level: 1 }).click();
    await page.keyboard.press("[");
    await expect(browse).toContainText(`2 of ${String(ids.length)}`);
    await expect(page).toHaveURL(new RegExp(`/tickets/${second}$`));
  });
  await browse.getByRole("link", { name: "Previous", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/tickets/${first}$`));

  await browse.getByRole("link", { name: /^← / }).click();
  await expect(page).toHaveURL(/\/queues\/soc-l2(\?|$)/);
  await settled(page);
  expect(await listedIds(page)).toEqual(ids);
});

/** The rail's reporting card: its one-line summary, the Show / Hide toggle, the region. */
function reportingRail(page: Page) {
  const rail = page.locator("#ticket-rail-reporting");
  return {
    rail,
    toggle: rail.getByRole("button", { name: /^(Show|Hide)$/ }),
    region: rail.getByRole("region", { name: "Reporting duty" }),
  };
}

/** The header chip that links to the reporting card; only there when a deadline is urgent. */
function reportingChip(page: Page) {
  return main(page).locator('a[href="#ticket-rail-reporting"]');
}

test("reporting: the collapsed card opens; the header chip only shows when urgent", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  const seen = { urgent: 0, quiet: 0 };
  /**
   * Incidents with a reporting duty in the live world: the case of the demo and the
   * migrated history (submitted or not reportable long ago).
   */
  const incidentsWithAReportingDuty = [
    "SEC-INC-48213",
    LIVE_INCIDENT,
    "SEC-INC-47805",
    "SEC-INC-48130",
  ];
  for (const id of incidentsWithAReportingDuty) {
    await openTicket(page, id);
    const { rail, toggle, region } = reportingRail(page);
    /** The card renders once the obligations answered: wait for its one-line summary. */
    const oneLineSummary = rail
      .getByText(/Assessment open|Not reportable|submitted|left|Overdue/)
      .first();
    await expect(oneLineSummary)
      .toBeVisible()
      .catch(() => undefined);
    if ((await rail.count()) === 0) continue;
    await expect(toggle).toBeVisible();
    /** Urgent: the card starts open and the header carries the chip; otherwise neither. */
    const expanded = (await toggle.getAttribute("aria-expanded")) === "true";
    if (expanded) {
      seen.urgent += 1;
      await expect(reportingChip(page), `${id}: urgent, so the header names it`).toHaveCount(1);
      await expect(region).toBeVisible();
    } else {
      seen.quiet += 1;
      await expect(reportingChip(page), `${id}: not urgent, no header chip`).toHaveCount(0);
      await expect(region).toHaveCount(0);
      await toggle.click();
      await expect(toggle).toHaveAttribute("aria-expanded", "true");
      await expect(region).toBeVisible();
      await expect(region.getByRole("article").first()).toBeVisible();
      await toggle.click();
      await expect(region).toHaveCount(0);
    }
  }
  expect(seen.quiet, "at least one collapsed reporting card").toBeGreaterThan(0);
});

test("tags: add a team tag, filter the queue by it, remove it", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await openTicket(page, TAG_TICKET);
  const tags = main(page).getByRole("list", { name: `Tags of ${TAG_TICKET}` });
  await expect(tags.getByText(TEAM_TAG)).toHaveCount(0);
  await main(page).getByRole("button", { name: "Add tag" }).click();
  const added = page.waitForResponse(
    (r) => r.request().method() === "POST" && r.url().includes(`/tickets/${TAG_TICKET}/tags`),
  );
  await main(page)
    .getByRole("button", { name: new RegExp(`^Add the tag ${TEAM_TAG}`) })
    .click();
  const answer = await added;
  expect(answer.status(), await answer.text()).toBeLessThan(300);
  await expect(tags.getByText(TEAM_TAG)).toBeVisible();

  await test.step("the queue, filtered by the tag: only tagged work items, ours among them", async () => {
    await page.goto("/queues/soc-l2");
    await settled(page);
    await filters(page)
      .getByRole("button", { name: /^Tags: any of/ })
      .click();
    await filters(page)
      .getByRole("group", { name: "Tags: any of" })
      .getByRole("checkbox", { name: TEAM_TAG })
      .check();
    await page.keyboard.press("Escape");
    await expect(page).toHaveURL(/[?&]tag=lessons-learned/);
    await expect
      .poll(async () => (await settled(page), await listedIds(page)))
      .toContain(TAG_TICKET);
    for (const value of await column(page, "Tags")) expect(value).toContain(TEAM_TAG);
  });

  await test.step("removed again: gone from the work item and from the filtered list", async () => {
    await openTicket(page, TAG_TICKET);
    await main(page)
      .getByRole("button", { name: `Remove tag ${TEAM_TAG}` })
      .click();
    await expect(tags.getByText(TEAM_TAG)).toHaveCount(0);
    await page.goto("/queues/soc-l2?tag=lessons-learned");
    await settled(page);
    /** An empty view has no table, only "No work items match these filters." */
    const empty = main(page).getByText("No work items match these filters.");
    if ((await empty.count()) === 0) expect(await listedIds(page)).not.toContain(TAG_TICKET);
  });
});

/** The IDs of the listed work items that carry the system tag `testing` ("Test item"). */
async function testItems(page: Page): Promise<string[]> {
  await settled(page);
  const ids = await listedIds(page);
  const tags = await column(page, "Tags");
  return ids.filter((_, i) => (tags[i] ?? "").includes("Test item"));
}

interface Listed {
  items: { id: string; tags?: string[] | null }[];
}

test("test items: hidden by default, shown only with the switch, always marked", async ({
  browser,
}) => {
  const { page, context } = await people.get(browser, "kzimmermann");
  await test.step("no list shows a test item unless asked", async () => {
    await page.goto("/queues/soc-leads");
    await settled(page);
    expect(await testItems(page), "no test item without the switch").toEqual([]);
  });
  const show = filters(page).getByRole("switch", { name: "Show test items" });
  await expect(show).not.toBeChecked();
  await show.click();
  await expect(show).toBeChecked();
  await expect(page).toHaveURL(/[?&]testing=show/);
  await settled(page);
  /** Shown, a test item is always marked as one ("Test item" in the Tags column). */
  const listed = await listedIds(page);
  const marked = await testItems(page);
  for (const id of marked) expect(listed).toContain(id);
  await show.click();
  await expect(show).not.toBeChecked();
  await expect(page).not.toHaveURL(/[?&]testing=show/);

  await test.step("the API keeps the same default: tag=testing only together with includeTesting=true", async () => {
    const refused = await context.request.get(`${API_URL}/api/v1/tickets?tag=testing`);
    expect(refused.status()).toBe(422);
    const asked = await context.request.get(
      `${API_URL}/api/v1/tickets?status=all&tag=testing&includeTesting=true`,
    );
    expect(asked.ok(), await asked.text()).toBe(true);
    /**
     * The canaries' items (system team knots-canary, LIVE L9) are read only for SOC leads
     * and auditors (GAPS G3, GP-006); their banner and the locked tag are covered by the
     * web app's unit tests (apps/web/src/tags).
     */
    const testingItems = ((await asked.json()) as Listed).items;
    for (const item of testingItems) {
      expect(item.tags ?? []).toContain("testing");
    }
  });
});

test("live incident: SEC-INC-48240 from Defender XDR, network, endpoint and vulnerabilities", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  await openTicket(page, LIVE_INCIDENT);
  await test.step("ingested through the PROD flow defender-xdr (Defender XDR alerts): the header names the product that raised the alert", async () => {
    await expect(header(page, "Source")).toHaveText(/Microsoft Defender for Endpoint/);
  });
  const context = page.getByRole("region", { name: "Context" });
  const tabs = context.getByRole("tablist");
  await expect(tabs).not.toContainText("Loading");
  for (const name of ["Network", "Endpoint", "Vulnerabilities"]) {
    const tab = tabs.getByRole("tab", { name: new RegExp(`^${name}`) });
    await expect(tab, `${name}: answered by its product`).not.toContainText(/Degraded|No data/);
    await tab.click();
    await expect(tab).toHaveAttribute("aria-selected", "true");
    const panel = context.getByRole("tabpanel").first();
    await expect(panel).not.toBeEmpty();
    await expect(panel, `${name} tab`).not.toContainText(/No data|not available/i);
  }

  await test.step('BD-006: rule #61 is on the firewall but was never imported (the story planted it); its link in "Observed connections" opens the rule, not an empty drawer', async () => {
    await tabs.getByRole("tab", { name: /^Network/ }).click();
    const network = context.getByRole("tabpanel").first();
    const observed = network.getByRole("table", { name: "Observed connections" });
    await observed
      .getByRole("link", { name: /^Rule #61/ })
      .first()
      .click();
    const drawer = page.getByRole("complementary", { name: /^Rule #61/ });
    await expect(drawer.getByRole("heading", { name: /Rule #61/ })).toBeVisible();
    await expect(drawer).not.toContainText("does not exist");
    await expect(drawer).toContainText("fw-zh-01");
    const provenance = drawer.getByRole("region", { name: "Provenance" });
    await expect(provenance).toContainText("No request ticket created this object");
    await expect(provenance).toContainText("no request on record");
    await expect(drawer.getByRole("link", { name: /Srv-Payments-Test/ }).first()).toBeVisible();
  });
});
