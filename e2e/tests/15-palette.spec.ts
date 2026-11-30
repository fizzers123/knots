import { expect, test, type Locator, type Page, type Request } from "@playwright/test";

import { API_URL } from "../src/env";
import { mainNav, newButton, newMenuEntries, openAllGroups, resetSidebar } from "../src/nav";
import { cast } from "../src/people";

/**
 * The command palette (RD-010, RD-030, ADR 0020 U3) on the live stack. Ctrl K or the top
 * bar's "Search or jump to" opens it. Its pages are the person's own sidebar (folded groups
 * too) and New ▾'s forms, never more (U5); its items come only from GET /search: work items,
 * firewall rules (#), people (@) and other entities. Nothing in it approves, runs or changes
 * anything: it has no control but "Close (Esc)", and while it is open the browser sends no
 * request but reads.
 */
const people = cast();
test.afterAll(() => people.close());

const INCIDENT = "SEC-INC-48213";
const INCIDENT_TITLE = "Malware contained on LAPTOP-ZH-0412";
const RULE_88 = "firewall_rule:fw-zh-01-88";

function dialog(page: Page): Locator {
  return page.getByRole("dialog", { name: "Search or jump to" });
}

function opener(page: Page): Locator {
  return page.getByRole("banner").getByRole("button", { name: "Search or jump to" });
}

function field(page: Page): Locator {
  return dialog(page)
    .getByRole("search", { name: "Search work items, devices, users and more" })
    .getByRole("combobox", { name: "Search work items, devices, users and more" });
}

function results(page: Page): Locator {
  return dialog(page).getByRole("listbox", { name: "Search results" });
}

function optionGroup(page: Page, name: string): Locator {
  return results(page).getByRole("group", { name, exact: true });
}

/** The titles of a group's options (the first line of each, without kind and id). */
async function titles(group: Locator): Promise<string[]> {
  return group
    .getByRole("option")
    .evaluateAll((all) =>
      all.map((o) => (o.firstElementChild?.firstElementChild?.textContent ?? "").trim()),
    );
}

/** Every API request the page sends from now on, with its method. */
function recordApi(page: Page): { method: string; path: string }[] {
  const seen: { method: string; path: string }[] = [];
  page.on("request", (request: Request) => {
    const url = new URL(request.url());
    if (!url.pathname.startsWith("/api/")) return;
    seen.push({ method: request.method(), path: url.pathname });
  });
  return seen;
}

/**
 * Opens the palette by the top bar's button or by Ctrl K. The app is mounted (its shortcut
 * listener too) once the top bar shows the opener.
 */
async function openPalette(page: Page, how: "button" | "keys"): Promise<void> {
  await expect(opener(page)).toBeVisible();
  if (how === "button") await opener(page).click();
  else await page.keyboard.press("Control+k");
  await expect(dialog(page)).toBeVisible();
  await expect(field(page)).toBeFocused();
}

/** Every sidebar entry's label, each group opened, in sidebar order. */
async function sidebarLabels(page: Page): Promise<string[]> {
  await openAllGroups(page);
  return mainNav(page)
    .getByRole("link")
    .evaluateAll((all) =>
      all.map((a) => (a.querySelector("span")?.textContent ?? a.textContent ?? "").trim()),
    );
}

/** FT-092: My work's signal and suppression pages, for the roles that read them. */
const SIGNAL_PAGES: Record<"rkeller" | "auditor1" | "admin1", string[]> = {
  rkeller: ["Signals", "Suppressions"],
  auditor1: ["Signals", "Suppressions"],
  admin1: [],
};

for (const user of ["rkeller", "auditor1", "admin1"] as const) {
  test(`palette: ${user}'s pages are the sidebar and New ▾, nothing more`, async ({ browser }) => {
    const page = await people.page(browser, user);
    await page.goto("/");
    await resetSidebar(page);
    await expect(mainNav(page).getByRole("status")).toHaveCount(0);
    const sidebar = await sidebarLabels(page);
    const queues = await mainNav(page).locator('a[href^="/queues/"]').count();
    const forms = (await newButton(page).count()) > 0 ? await newMenuEntries(page) : [];
    await resetSidebar(page);
    await test.step("the reload asked GET /queues again: the queue entries are back in the sidebar", async () => {
      if (queues > 0) {
        await expect(mainNav(page).locator('a[href^="/queues/"]').first()).toBeVisible();
      }
    });
    await expect(mainNav(page).getByRole("status")).toHaveCount(0);

    await openPalette(page, "button");
    await field(page).fill(">");
    const pages = optionGroup(page, "Pages and forms in your sidebar");
    await expect(pages.getByRole("option").first()).toBeVisible();
    await test.step('the scope ">" lists pages only: no search, no other group', async () => {
      await expect(results(page).getByRole("group")).toHaveCount(1);
    });
    await test.step("the same set as the sidebar (folded groups included) plus New ▾, in sidebar order", async () => {
      await expect.poll(() => titles(pages)).toEqual([...new Set([...sidebar, ...forms])]);
      const listed = await titles(pages);
      expect(listed, `${user}: each page once`).toEqual([...new Set(listed)]);
      expect(
        listed.filter((title) => title === "Signals" || title === "Suppressions"),
        `${user}: the signal and suppression pages`,
      ).toEqual(SIGNAL_PAGES[user]);
    });
    await page.keyboard.press("Escape");
    await expect(dialog(page)).toHaveCount(0);
    await expect(opener(page)).toBeFocused();
  });
}

test("palette: a page by name, Enter opens it and the palette closes", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/");
  await openPalette(page, "keys");
  await field(page).fill(">Reporting dead");
  const option = optionGroup(page, "Pages and forms in your sidebar").getByRole("option");
  await expect(option).toHaveCount(1);
  await expect(option).toContainText("Reporting deadlines");
  await expect(option).toContainText("Compliance");
  await page.keyboard.press("Enter");
  await expect(dialog(page)).toHaveCount(0);
  await expect(page.getByRole("main").getByRole("heading", { level: 1 })).toContainText(
    "Reporting deadlines",
  );
});

test("palette: work items from GET /search, Enter opens one, Shift+Enter peeks", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/");
  await openPalette(page, "button");
  await field(page).fill(INCIDENT);
  const hit = optionGroup(page, "Work items").getByRole("option").filter({ hasText: INCIDENT });
  await expect(hit).toHaveCount(1);
  await expect(hit).toContainText(INCIDENT_TITLE);
  await expect(dialog(page).getByRole("status")).toContainText(/\d+ results?/);
  await test.step("the exact id ranks first, so Shift+Enter opens it in the side peek over Home", async () => {
    await expect(results(page).getByRole("option").first()).toContainText(INCIDENT);
    await page.keyboard.press("Shift+Enter");
    await expect(dialog(page)).toHaveCount(0);
    await expect(page.getByRole("complementary", { name: INCIDENT_TITLE })).toBeVisible();
    await expect(page).toHaveURL(new RegExp(`[?&]peek=${INCIDENT}`));
    await page.keyboard.press("Escape");
    await expect(page.getByRole("complementary", { name: INCIDENT_TITLE })).toHaveCount(0);
  });

  await openPalette(page, "keys");
  await field(page).fill(INCIDENT);
  await expect(results(page).getByRole("option").first()).toContainText(INCIDENT);
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(new RegExp(`/tickets/${INCIDENT}$`));
  await expect(page.getByRole("main").getByRole("heading", { level: 1 })).toHaveText(
    INCIDENT_TITLE,
  );
  await test.step('opened items come back as "Recently opened" before anything is typed', async () => {
    await openPalette(page, "keys");
    await expect(optionGroup(page, "Recently opened")).toContainText(INCIDENT);
    await page.keyboard.press("Escape");
  });
});

test("palette: # finds firewall rules, @ finds people, both from GET /search", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/");
  await openPalette(page, "button");
  await field(page).fill("#fw-zh-01-88");
  const rules = optionGroup(page, "Firewall rules");
  /**
   * The rule itself, by its exact id: once 19-firewall-propose narrowed #88 its change is a
   * rule entity too (`firewall_rule:fw-zh-01-88~fw-chg-<n>`), listed next to it (FT-094).
   */
  const rule88 = rules
    .getByRole("option")
    .filter({ has: page.getByText(RULE_88, { exact: true }) });
  await expect(rule88).toHaveCount(1);
  await test.step("the scope holds rules only: no work items, people or pages", async () => {
    await expect(results(page).getByRole("group")).toHaveCount(1);
  });

  await field(page).fill("@Huber");
  const person = optionGroup(page, "People").getByRole("option").filter({ hasText: "R. Huber" });
  await expect(person).toHaveCount(1);
  await expect(results(page).getByRole("group")).toHaveCount(1);

  await field(page).fill("#fw-zh-01-88");
  await rule88.click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(page.getByRole("main").getByRole("heading", { level: 1 })).toContainText("Rule #88");
});

test("palette: nothing in it approves, runs or changes anything", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/");
  const before = await page.request.get(`${API_URL}/api/v1/tickets/${INCIDENT}`);
  expect(before.ok(), await before.text()).toBe(true);
  const state = ((await before.json()) as { state: string }).state;

  const api = recordApi(page);
  await openPalette(page, "keys");
  await expect(dialog(page)).toContainText("Nothing here approves, runs or changes a state.");
  await test.step('the only control is "Close (Esc)": no approve, run, assign or state button', async () => {
    await expect(dialog(page).getByRole("button")).toHaveCount(1);
    await expect(dialog(page).getByRole("button", { name: "Close (Esc)" })).toBeVisible();
    for (const query of ["approve", "run", "resolve", "isolate", INCIDENT, "#88", "@Keller"]) {
      await field(page).fill(query);
      await expect(dialog(page).getByRole("status")).not.toHaveText("Searching…");
      await expect(dialog(page).getByRole("button")).toHaveCount(1);
      for (const title of await titles(results(page))) {
        expect(title, `"${query}": an option that acts`).not.toMatch(
          /^(Approve|Reject|Run|Resolve|Move to|Activate|Assign|Isolate|Purge|Block)\b/,
        );
      }
    }
  });
  await test.step("Tab stays in the dialog: the field and the close button, nothing else to press", async () => {
    await field(page).focus();
    await page.keyboard.press("Tab");
    await expect(dialog(page).getByRole("button", { name: "Close (Esc)" })).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(field(page)).toBeFocused();
  });
  await dialog(page).getByRole("button", { name: "Close (Esc)" }).click();
  await expect(dialog(page)).toHaveCount(0);

  await test.step("while it was open the browser only read", async () => {
    expect(api.length, "the palette searched").toBeGreaterThan(0);
    expect(api.filter((r) => r.method !== "GET")).toEqual([]);
    expect(api.some((r) => r.path === "/api/v1/search")).toBe(true);
    const after = await page.request.get(`${API_URL}/api/v1/tickets/${INCIDENT}`);
    expect(((await after.json()) as { state: string }).state).toBe(state);
  });
});
