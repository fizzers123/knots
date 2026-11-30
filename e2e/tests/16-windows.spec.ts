import { expect, test, type Locator, type Page } from "@playwright/test";

import { cast } from "../src/people";

/**
 * The window controls (RD-004, RD-030, ADR 0020 U2) on the live stack. Every window collapses
 * to its title bar (`_`, aria-expanded, remembered per window id) and opens over the page
 * (`□`, aria-pressed, Escape restores, never remembered). Only Home's side windows (Reporting
 * clocks, Latest handover, Recently opened) can be hidden (`×`); "Show hidden windows" brings
 * them back. Nothing is ever hidden on a work item, a queue, Approvals or a compliance page.
 */
const people = cast();
test.afterAll(() => people.close());

const INCIDENT = "SEC-INC-48213";
const SIDE = ["Reporting clocks", "Latest handover", "Recently opened"];
const NOT_HIDEABLE_ON_HOME = ["Needs you now", "My queue"];
const HIDE = /^Hide .+ from Home$/;

function windowOf(page: Page, title: string): Locator {
  return page.getByRole("main").getByRole("region", { name: title, exact: true });
}

/** The window's well: the element its collapse control names in aria-controls. */
async function well(page: Page, title: string): Promise<Locator> {
  const control = windowOf(page, title).getByRole("button", {
    name: new RegExp(`^(Collapse|Expand) ${title}$`),
  });
  const id = await control.getAttribute("aria-controls");
  expect(id, `${title}: the collapse control names its well`).toBeTruthy();
  return page.locator(`[id="${id ?? ""}"]`);
}

/** Forgets the remembered window state of this browser (keys `knots.window.<id>`). */
async function resetWindows(page: Page): Promise<void> {
  await page.evaluate(() => {
    for (const key of Object.keys(window.localStorage)) {
      if (key.startsWith("knots.window.")) window.localStorage.removeItem(key);
    }
  });
  await page.reload();
}

test("windows: collapse to the title bar, expand, and the choice is remembered", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  await page.goto(`/tickets/${INCIDENT}`);
  await resetWindows(page);
  const activity = windowOf(page, "Activity");
  await expect(activity).toBeVisible();
  const collapse = activity.getByRole("button", { name: "Collapse Activity", exact: true });
  await expect(collapse).toHaveAttribute("aria-expanded", "true");
  const body = await well(page, "Activity");
  await expect(body).toBeVisible();

  await collapse.click();
  const expand = activity.getByRole("button", { name: "Expand Activity", exact: true });
  await expect(expand).toHaveAttribute("aria-expanded", "false");
  await expect(body).toBeHidden();
  await test.step("the title bar stays: the window is still there, named, with its controls", async () => {
    await expect(activity.getByRole("heading", { name: "Activity" })).toBeVisible();
  });

  await test.step("remembered by window id across a reload, and only by window id (NFR-07)", async () => {
    await page.reload();
    await expect(
      windowOf(page, "Activity").getByRole("button", { name: "Expand Activity", exact: true }),
    ).toHaveAttribute("aria-expanded", "false");
    const keys = await page.evaluate(() =>
      Object.keys(window.localStorage).filter((key) => key.startsWith("knots.window.")),
    );
    expect(keys).toContain("knots.window.ticket.activity");
    for (const key of keys) expect(key).not.toMatch(/SEC-|FW-|ACC-|SVC-/);
  });

  await windowOf(page, "Activity").getByRole("button", { name: "Expand Activity" }).click();
  await expect(
    windowOf(page, "Activity").getByRole("button", { name: "Collapse Activity", exact: true }),
  ).toHaveAttribute("aria-expanded", "true");
  await expect(await well(page, "Activity")).toBeVisible();
  await resetWindows(page);
});

test("windows: open over the page, Escape restores, nothing is remembered", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto(`/tickets/${INCIDENT}`);
  await resetWindows(page);
  const context = windowOf(page, "Context");
  const open = context.getByRole("button", { name: "Open Context over the page", exact: true });
  await expect(open).toHaveAttribute("aria-pressed", "false");
  const small = await context.boundingBox();
  await open.click();

  const restore = context.getByRole("button", { name: "Restore Context", exact: true });
  await expect(restore).toHaveAttribute("aria-pressed", "true");
  await test.step('focus stays on the control, now "Restore Context"', async () => {
    await expect(restore).toBeFocused();
  });
  /** The window covers the main area (inset 8 px), not only its own place. */
  const main = await page.getByRole("main").boundingBox();
  await expect
    .poll(async () => (await context.boundingBox())?.width ?? 0)
    .toBeGreaterThan((small?.width ?? 0) + 1);
  const big = await context.boundingBox();
  expect(main).not.toBeNull();
  expect(big).not.toBeNull();
  if (main !== null && big !== null) {
    expect(big.width).toBeGreaterThanOrEqual(main.width - 40);
    expect(big.x).toBeLessThanOrEqual(main.x + 20);
  }

  await page.keyboard.press("Escape");
  await expect(open).toHaveAttribute("aria-pressed", "false");
  await expect(context).toBeVisible();

  await test.step("opened again and reloaded: back in its place (open over the page is never remembered)", async () => {
    await open.click();
    await expect(restore).toHaveAttribute("aria-pressed", "true");
    await page.reload();
    await expect(
      windowOf(page, "Context").getByRole("button", { name: "Open Context over the page" }),
    ).toHaveAttribute("aria-pressed", "false");
  });
});

test("windows: nothing can be hidden on a work item, a queue, Approvals or compliance", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  for (const path of [
    `/tickets/${INCIDENT}`,
    "/queues/soc-l2",
    "/approvals",
    "/compliance/reporting",
  ]) {
    await page.goto(path);
    const main = page.getByRole("main");
    await expect(main.getByRole("heading", { level: 1 })).toBeVisible();
    await test.step("every window there collapses and opens over the page; none has a hide control", async () => {
      await expect(main.getByRole("button", { name: /^Collapse / }).first()).toBeVisible();
      await expect(
        main.getByRole("button", { name: /^Open .+ over the page$/ }).first(),
      ).toBeVisible();
      await expect(
        main.getByRole("button", { name: HIDE }),
        `${path}: nothing to hide`,
      ).toHaveCount(0);
    });
  }
});

test("windows: only Home's side windows hide, and Show hidden windows brings them back", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/");
  await resetWindows(page);
  for (const title of SIDE) {
    await expect(
      windowOf(page, title).getByRole("button", { name: `Hide ${title} from Home`, exact: true }),
    ).toBeVisible();
  }
  for (const title of NOT_HIDEABLE_ON_HOME) {
    await expect(windowOf(page, title)).toBeVisible();
    await expect(windowOf(page, title).getByRole("button", { name: HIDE })).toHaveCount(0);
  }
  await expect(page.getByRole("main").getByRole("button", { name: HIDE })).toHaveCount(SIDE.length);

  await windowOf(page, "Latest handover")
    .getByRole("button", { name: "Hide Latest handover from Home" })
    .click();
  await expect(windowOf(page, "Latest handover")).toHaveCount(0);
  const show = page.getByRole("main").getByRole("button", { name: "Show hidden windows" });
  await test.step('focus moves to "Show hidden windows" after a hide', async () => {
    await expect(show).toBeFocused();
  });
  await expect(page.getByRole("main")).toContainText("1 window hidden");

  await test.step("remembered across a reload", async () => {
    await page.reload();
    await expect(windowOf(page, "Reporting clocks")).toBeVisible();
    await expect(windowOf(page, "Latest handover")).toHaveCount(0);
    await page.getByRole("main").getByRole("button", { name: "Show hidden windows" }).click();
    await expect(windowOf(page, "Latest handover")).toBeVisible();
    await expect(
      page.getByRole("main").getByRole("button", { name: "Show hidden windows" }),
    ).toHaveCount(0);
  });
  await resetWindows(page);
});
