import { expect, test, type Page } from "@playwright/test";

import { API_URL } from "../src/env";
import { cast } from "../src/people";
import { column, listedIds, settled, workItemTable } from "../src/workItems";

/**
 * Work item lists (KN-020): sort, filter, Open / Closed / All, and the view in the URL,
 * on R. Keller's team queue SOC L2 with the seeded open and closed work items.
 */
const people = cast();
test.afterAll(() => people.close());

/**
 * Seeded SOC L2 work items: one closed incident and two open ones (KN-030 seed). The live
 * world keeps raising alerts in the background (demo_reset BACKGROUND=live), so another
 * critical incident can join SOC L2 at any time: the specs find SEC-INC-48243 among the
 * critical rows at the end the sort puts them, and check the order of every row.
 */
const CLOSED_INCIDENT = "SEC-INC-47180";
const OPEN_INCIDENT = "SEC-INC-48263";
const CRITICAL_INCIDENT = "SEC-INC-48243";
/**
 * The open SOC L2 advisory, on track. An extra of the live reset (seed SEC-ADV-48270): the
 * operators raise it after the stories, so it takes the next free number. Found by what it
 * is, not by its number.
 */
let OPEN_ADVISORY = "";

test.beforeAll(async ({ browser }) => {
  const { context } = await people.get(browser, "rkeller");
  const response = await context.request.get(
    `${API_URL}/api/v1/tickets?assignmentGroupId=soc-l2&type=threat_advisory&state=open&limit=50`,
  );
  expect(response.ok(), await response.text()).toBe(true);
  const items = ((await response.json()) as { items: { id: string }[] }).items;
  OPEN_ADVISORY = items[0]?.id ?? "";
  expect(OPEN_ADVISORY, "an open SOC L2 advisory").toMatch(/^SEC-ADV-\d+$/);
});

const CLOSED_STATES = new Set(["Resolved", "Closed", "Not applicable"]);

function filters(page: Page) {
  return page.getByRole("region", { name: "Filters" });
}

function header(page: Page, name: string) {
  return workItemTable(page).getByRole("columnheader", { name, exact: true });
}

async function ids(page: Page): Promise<string[]> {
  await settled(page);
  return listedIds(page);
}

const URGENCY = ["Critical", "High", "Medium", "Low"];

/** The priority of every row, top to bottom, as its rank (0 is Critical). */
async function ranks(page: Page): Promise<number[]> {
  await settled(page);
  return (await column(page, "Priority")).map((priority) => URGENCY.indexOf(priority));
}

/** Every row is in priority order: the most urgent first, or last for `ascending`. */
async function expectPriorityOrder(page: Page, order: "descending" | "ascending") {
  const found = await ranks(page);
  expect(found.length).toBeGreaterThan(0);
  for (const rank of found) expect(rank, "a known priority").toBeGreaterThanOrEqual(0);
  const sorted = [...found].sort((a, b) => (order === "descending" ? a - b : b - a));
  expect(found, `rows in ${order} priority order`).toEqual(sorted);
}

/** The IDs of the Critical rows at the top (`first`) or the bottom (`last`) of the list. */
async function criticalAt(page: Page, end: "first" | "last"): Promise<string[]> {
  await settled(page);
  const rows = await listedIds(page);
  const priorities = await column(page, "Priority");
  const pairs = rows.map((id, i) => [id, priorities[i]] as const);
  if (end === "last") pairs.reverse();
  const critical: string[] = [];
  for (const [id, priority] of pairs) {
    if (priority !== "Critical") break;
    critical.push(id);
  }
  return critical;
}

test("lists: sort by priority, filter by type, closed items under Closed and All", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/queues/soc-l2");
  await expect(page.getByRole("main").getByRole("heading", { level: 1 })).toHaveText("SOC L2");
  await expect(filters(page).getByRole("radio", { name: "Open" })).toBeChecked();
  await expect.poll(() => ids(page)).toContain(OPEN_ADVISORY);
  expect(await ids(page)).not.toContain(CLOSED_INCIDENT);

  await test.step("sort: the header is a button; the most urgent priority comes first", async () => {
    await header(page, "Priority").getByRole("button").click();
    await expect(page).toHaveURL(/[?&]sort=priority/);
    await expect(header(page, "Priority")).toHaveAttribute("aria-sort", "descending");
    await expect.poll(() => criticalAt(page, "first")).toContain(CRITICAL_INCIDENT);
    expect((await column(page, "Priority"))[0]).toBe("Critical");
    await expectPriorityOrder(page, "descending");
  });

  await test.step("filter: incidents only", async () => {
    await filters(page).getByRole("button", { name: /^Type/ }).click();
    await filters(page).getByRole("checkbox", { name: "Incident" }).check();
    await page.keyboard.press("Escape");
    await expect(filters(page).getByRole("button", { name: "Type 1 selected" })).toBeVisible();
    await expect(page).toHaveURL(/[?&]type=incident/);
    await expect.poll(() => ids(page)).not.toContain(OPEN_ADVISORY);
    expect(new Set(await column(page, "Type"))).toEqual(new Set(["Incident"]));
    expect(await ids(page)).toContain(OPEN_INCIDENT);
  });

  await test.step("Closed: only closed incidents, the seeded resolved one among them", async () => {
    await filters(page).getByRole("radio", { name: "Closed" }).check();
    await expect(page).toHaveURL(/[?&]status=closed/);
    await expect.poll(() => ids(page)).toContain(CLOSED_INCIDENT);
    expect(await ids(page)).not.toContain(OPEN_INCIDENT);
    for (const state of await column(page, "State")) expect(CLOSED_STATES).toContain(state);
    expect(new Set(await column(page, "Type"))).toEqual(new Set(["Incident"]));
  });

  await test.step("All: open and closed together, still sorted and filtered", async () => {
    await filters(page).getByRole("radio", { name: "All" }).check();
    await expect(page).toHaveURL(/[?&]status=all/);
    await expect.poll(() => ids(page)).toContain(OPEN_INCIDENT);
    expect(await ids(page)).toContain(CLOSED_INCIDENT);
    expect(await criticalAt(page, "first")).toContain(CRITICAL_INCIDENT);
    await expectPriorityOrder(page, "descending");
  });
});

test("lists: the view lives in the URL and survives a reload", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/queues/soc-l2?status=all&type=incident&sort=priority&order=desc");
  await expect.poll(() => criticalAt(page, "first")).toContain(CRITICAL_INCIDENT);
  await expectPriorityOrder(page, "descending");
  const before = await ids(page);
  expect(before).toContain(CLOSED_INCIDENT);

  await test.step("reverse the order with a second click", async () => {
    await header(page, "Priority").getByRole("button").click();
    await expect(page).toHaveURL(/[?&]order=asc/);
    await expect(header(page, "Priority")).toHaveAttribute("aria-sort", "ascending");
    await expect.poll(() => criticalAt(page, "last")).toContain(CRITICAL_INCIDENT);
    await expectPriorityOrder(page, "ascending");
  });
  const url = page.url();
  const sorted = await ids(page);

  await page.reload();
  expect(page.url()).toBe(url);
  await expect(filters(page).getByRole("radio", { name: "All" })).toBeChecked();
  await expect(filters(page).getByRole("button", { name: "Type 1 selected" })).toBeVisible();
  await expect(header(page, "Priority")).toHaveAttribute("aria-sort", "ascending");
  await expect.poll(() => ids(page)).toEqual(sorted);
  expect(new Set(sorted)).toEqual(new Set(before));
});

/**
 * A SOC L2 incident of the migrated history whose SLA was breached (resolved since). The
 * live stories are hours old and on track, so in the live world only the history has a
 * breached clock: the quick view is checked on Open and Closed together.
 */
const BREACHED_INCIDENT = "SEC-INC-47805";

test("lists: the SLA breached quick view, sorted by the SLA deadline", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/queues/soc-l2?status=all");
  await settled(page);
  const quick = page.getByRole("main").getByRole("group", { name: "Quick views" });
  const breached = quick.getByRole("button", { name: "SLA breached" });
  await expect(breached).toHaveAttribute("aria-pressed", "false");
  await test.step("one click: the filter and the sort, in the URL like any other view", async () => {
    await breached.click();
    await expect(breached).toHaveAttribute("aria-pressed", "true");
    await expect(page).toHaveURL(/[?&]sla=breached/);
    await expect(page).toHaveURL(/[?&]sort=slaDueAt/);
    await expect(page).toHaveURL(/[?&]order=asc/);
    await expect(filters(page).getByRole("button", { name: "SLA 1 selected" })).toBeVisible();
    await expect(header(page, "SLA")).toHaveAttribute("aria-sort", "ascending");
  });
  await expect.poll(async () => (await ids(page)).length).toBeGreaterThan(0);
  expect(new Set(await column(page, "SLA"))).toEqual(new Set(["Breached"]));
  await test.step("the breached incident of the history is in it; the advisory on track is not", async () => {
    expect(await ids(page)).toContain(BREACHED_INCIDENT);
    expect(await ids(page)).not.toContain(OPEN_ADVISORY);
  });
  await expect(
    page
      .getByRole("main")
      .getByRole("status")
      .filter({ hasText: /work items? found\. Sorted by SLA, Ascending\./ }),
  ).toHaveCount(1);

  await test.step("pressed again, the quick view is cleared", async () => {
    await breached.click();
    await expect(breached).toHaveAttribute("aria-pressed", "false");
    await expect(page).not.toHaveURL(/[?&]sla=/);
    await expect.poll(() => ids(page)).toContain(OPEN_ADVISORY);
  });
});

test("lists: sort by the SLA deadline from the column header", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/queues/soc-l2");
  await settled(page);
  await header(page, "SLA").getByRole("button").click();
  await expect(page).toHaveURL(/[?&]sort=slaDueAt/);
  const order = new URL(page.url()).searchParams.get("order");
  await expect(header(page, "SLA")).toHaveAttribute(
    "aria-sort",
    order === "desc" ? "descending" : "ascending",
  );
  if (order === "desc") {
    await header(page, "SLA").getByRole("button").click();
    await expect(page).toHaveURL(/[?&]order=asc/);
  }
  await expect.poll(async () => (await column(page, "SLA")).length).toBeGreaterThan(1);
  /**
   * The next deadline first. A breached clock has no deadline left to show, so read the
   * order from the work items on track ("Due <date>"); "Breached" can sit between them,
   * because a work item breached on one clock may have its next deadline on another.
   */
  const cells = (await column(page, "SLA")).filter((value) => value.startsWith("Due "));
  const now = Date.now();
  const MS: Record<string, number> = { d: 86_400_000, h: 3_600_000, min: 60_000 };
  /**
   * A near deadline reads "Due in 39 min" (or "in 2 h 5 min"), a later one "Due Nov 2,
   * 2026, 10:35 AM", with Intl's narrow no-break space before AM / PM.
   */
  const due = cells.map((value) => {
    const relative = /^Due in (.+)$/.exec(value);
    if (relative?.[1] !== undefined) {
      const parts = [...relative[1].matchAll(/(\d+)\s*(d|h|min)\b/g)];
      if (parts.length === 0) return Number.NaN;
      return parts.reduce((at, [, n, unit]) => at + Number(n) * (MS[unit ?? ""] ?? 0), now);
    }
    return Date.parse(
      value
        .replace(/^Due /, "")
        .replace(/,/g, "")
        .replace(/[\u00a0\u202f]/g, " "),
    );
  });
  expect(due.length, "work items on track").toBeGreaterThan(1);
  due.forEach((value, i) => expect(Number.isNaN(value), JSON.stringify(cells[i])).toBe(false));
  expect(due).toEqual([...due].sort((a, b) => a - b));
});
