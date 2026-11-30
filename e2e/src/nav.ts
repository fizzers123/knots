import { expect, type Locator, type Page } from "@playwright/test";

/**
 * The topic sidebar and the top bar (RD-003, ADR 0020 U3) for the specs. The sidebar is
 * the navigation "Main navigation"; each group is a region named after its heading, whose
 * button folds it (`aria-expanded`). A folded group renders no links: open it first with
 * `openGroup`. Creating moved to New ▾ in the top bar (`newMenuEntries`).
 */
export function mainNav(page: Page): Locator {
  return page.getByRole("navigation", { name: "Main navigation" });
}

/**
 * Forgets which groups the person folded or opened in this browser (the sidebar keeps
 * group ids in `knots.sidebar.groups`), so the defaults show again; reloads the page.
 */
export async function resetSidebar(page: Page): Promise<void> {
  await page.evaluate(() => {
    window.localStorage.removeItem("knots.sidebar.groups");
  });
  await page.reload();
}

/** The sidebar group `name` ("My work", "Detection and response", "Platform", …). */
export function navGroup(page: Page, name: string): Locator {
  return mainNav(page).getByRole("region", { name, exact: true });
}

/** The group headings in order, as shown ("My work", "Compliance", …). */
export async function groupNames(page: Page): Promise<string[]> {
  return mainNav(page).getByRole("region").getByRole("heading", { level: 2 }).allTextContents();
}

/** Opens the group `name` if it is folded and returns it; its links are then visible. */
export async function openGroup(page: Page, name: string): Promise<Locator> {
  const group = navGroup(page, name);
  const toggle = group.getByRole("button", { name, exact: true });
  await expect(toggle).toBeVisible();
  if ((await toggle.getAttribute("aria-expanded")) !== "true") await toggle.click();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  return group;
}

/**
 * Opens every folded group (to read every queue the sidebar links). Folded groups render
 * no links; opening one is a click in the sidebar, no request.
 */
export async function openAllGroups(page: Page): Promise<void> {
  for (const name of await groupNames(page)) await openGroup(page, name);
}

/** Whether the group `name` is folded right now. */
export async function isFolded(page: Page, name: string): Promise<boolean> {
  const toggle = navGroup(page, name).getByRole("button", { name, exact: true });
  return (await toggle.getAttribute("aria-expanded")) === "false";
}

/** The entry labels of the group `name` (opened first), without their counts. */
export async function groupLinks(page: Page, name: string): Promise<string[]> {
  const group = await openGroup(page, name);
  return group
    .getByRole("link")
    .evaluateAll((all) =>
      all.map((a) => (a.querySelector("span")?.textContent ?? a.textContent ?? "").trim()),
    );
}

/** The sub-headings of the group `name` with their entries: "Bronze: Sources, Connectors". */
export async function subgroups(page: Page, name: string): Promise<string[]> {
  const group = await openGroup(page, name);
  const found: string[] = [];
  for (const heading of await group.getByRole("heading", { level: 3 }).allTextContents()) {
    const names = await group
      .getByRole("list", { name: heading, exact: true })
      .getByRole("link")
      .evaluateAll((all) =>
        all.map((a) => (a.querySelector("span")?.textContent ?? a.textContent ?? "").trim()),
      );
    found.push(`${heading}: ${names.join(", ")}`);
  }
  return found;
}

/** The element with the id an `aria-controls` names (React ids hold colons). */
function byId(page: Page, id: string | null): Locator {
  return page.locator(`[id="${id ?? ""}"]`);
}

/** The top bar's New ▾ button; absent for people who create nothing by hand. */
export function newButton(page: Page): Locator {
  return page.getByRole("banner").getByRole("button", { name: "New", exact: true });
}

/** What New ▾ offers, in order ("Incident", …, "All work item types…"); closes it again. */
export async function newMenuEntries(page: Page): Promise<string[]> {
  const button = newButton(page);
  await button.click();
  const panel = byId(page, await button.getAttribute("aria-controls"));
  const entries = await panel.getByRole("link").allTextContents();
  await page.keyboard.press("Escape");
  await expect(button).toHaveAttribute("aria-expanded", "false");
  return entries.map((entry) => entry.trim());
}

/** Opens the user menu (theme, keyboard shortcuts, sign out) behind the initials. */
export async function openUserMenu(page: Page): Promise<Locator> {
  const button = page.getByRole("banner").getByRole("button", { name: /^Account and settings/ });
  if ((await button.getAttribute("aria-expanded")) !== "true") await button.click();
  return byId(page, await button.getAttribute("aria-controls"));
}
