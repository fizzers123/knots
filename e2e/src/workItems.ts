import { expect, type Locator, type Page } from "@playwright/test";

import { decideAfterSod } from "./sod";

/**
 * The work item table of a queue (apps/web/src/queues): rows, columns and the actions
 * in a row, read the way a person reads them (roles and accessible names).
 */
export function workItemTable(page: Page): Locator {
  return page.getByRole("main").getByRole("table", { name: /^Work items in / });
}

/** Body rows of the table (the first row holds the column headers). */
export function bodyRows(page: Page): Locator {
  return workItemTable(page).getByRole("rowgroup").nth(1).getByRole("row");
}

/**
 * Waits until the list shows the current view: the live region announced the result
 * ("3 work items found.", also for an empty view) and the table, which keeps the old rows
 * while a new view loads, is no longer busy.
 */
export async function settled(page: Page): Promise<void> {
  await expect(
    page
      .getByRole("main")
      .getByRole("status")
      .filter({ hasText: /\d+ work items? found\./ }),
  ).toHaveCount(1);
  await expect(workItemTable(page).and(page.locator("[aria-busy=true]"))).toHaveCount(0);
}

/** The text of one column in every body row, by the column's header name. */
export async function column(page: Page, name: string): Promise<string[]> {
  const headers = (await workItemTable(page).getByRole("columnheader").allTextContents()).map(
    (text) => text.trim(),
  );
  const index = headers.indexOf(name);
  if (index < 0) throw new Error(`no column ${name} in ${headers.join(", ")}`);
  const rows = bodyRows(page);
  const values: string[] = [];
  for (let i = 0; i < (await rows.count()); i += 1) {
    values.push(((await rows.nth(i).getByRole("cell").nth(index).textContent()) ?? "").trim());
  }
  return values;
}

/** The IDs of the listed work items, top to bottom. */
export async function listedIds(page: Page): Promise<string[]> {
  return column(page, "ID");
}

/** The Approvals inbox (`/approvals`), once it has loaded the caller's requests. */
export async function openInbox(page: Page): Promise<Locator> {
  await page.goto("/approvals");
  await expect(page.getByRole("main").getByRole("heading", { level: 1 })).toHaveText("Approvals");
  const waiting = page.getByRole("region", { name: "Waiting for a decision" });
  await expect(waiting).toBeVisible();
  await expect(page.getByText("Loading approvals…")).toHaveCount(0);
  await expect(
    waiting.getByText(/^(\d+ requests?|Nothing is waiting for your decision\.)$/),
  ).toBeVisible();
  return waiting;
}

/** The inbox card of a waiting request (`ACC-REQ-…`), or none. */
export function inboxCard(waiting: Locator, ticketId: string): Locator {
  return waiting.getByRole("article", { name: new RegExp(`^${ticketId} `) });
}

/**
 * Approves the caller's step of a routed request inline in the Approvals inbox. An access
 * request waits for its SoD assessment (SM-012) before an approver decides.
 */
export async function approveInInbox(page: Page, ticketId: string, note: string): Promise<Locator> {
  const card = inboxCard(await openInbox(page), ticketId);
  await expect(card, `${ticketId} waits for this person`).toHaveCount(1);
  await decideAfterSod(
    page,
    async () => {
      await card.getByRole("textbox", { name: /^Note/ }).fill(note);
      await card.getByRole("button", { name: `Approve ${ticketId}` }).click();
    },
    async () => {
      await openInbox(page);
    },
  );
  await expect(
    page.getByRole("status").filter({ hasText: `You approved ${ticketId}.` }),
  ).toBeVisible();
  return card;
}
