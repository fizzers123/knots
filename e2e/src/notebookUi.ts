import { expect, type Page } from "@playwright/test";

import { type Client, type NotebookRef, notebookPage, statusOf } from "./notebooks";

export function main(page: Page) {
  return page.getByRole("main");
}

export function fileOf(ref: NotebookRef): string {
  return `${ref.stem}.ipynb`;
}

/**
 * The notebook page's life cycle controls (NB-070, `src/capabilities/` of the web app):
 * the Versions window with one card per version ("TEST v2", "PROD v1", "v3"), its
 * promotion checklist, and the dialogs of deploy, owner approval, promotion and rollback.
 * Each person clicks with their own session; the API decides (four-eyes, the gate).
 *
 * The notebook page on one version: its heading names the file and the version.
 */
export async function openNotebookVersion(page: Page, ref: NotebookRef, n: number): Promise<void> {
  await page.goto(notebookPage(ref, n));
  await expect(main(page).getByRole("heading", { level: 1 })).toContainText(
    `${fileOf(ref)} version ${String(n)}`,
  );
}

/** A card of the Versions window by its label: `TEST v2`, `PROD v1` or `v3`. */
export function versionCard(page: Page, label: string) {
  return main(page)
    .getByRole("region", { name: "Versions", exact: true })
    .getByRole("article", { name: label, exact: true });
}

export function checklistOf(page: Page, n: number) {
  return versionCard(page, `TEST v${String(n)}`).getByRole("region", {
    name: "Promotion checklist",
  });
}

export function promoteButtonOf(page: Page, n: number) {
  return versionCard(page, `TEST v${String(n)}`).getByRole("button", {
    name: "Promote to PROD…",
    exact: true,
  });
}

/** Waits (reloading) until the version's checklist shows the gate open for this person. */
export async function gateOpens(
  page: Page,
  ref: NotebookRef,
  n: number,
  timeout: number,
): Promise<void> {
  const allowed = /^Every check passed: this version may be promoted\./;
  const verdict = /^(Every check passed|Not yet)/;
  await expect
    .poll(
      async () => {
        await openNotebookVersion(page, ref, n);
        const list = checklistOf(page, n);
        await expect(list.getByText(verdict).first()).toBeVisible({ timeout: 20_000 });
        return list.getByText(allowed).count();
      },
      {
        message: `the promotion gate of ${ref.stem} v${String(n)} opens`,
        timeout,
        intervals: [5000, 10_000, 15_000],
      },
    )
    .toBe(1);
}

/** admin1's "Deploy to TEST…" with a justification. */
export async function deployInUi(
  page: Page,
  ref: NotebookRef,
  n: number,
  justification: string,
  note: string,
): Promise<void> {
  await openNotebookVersion(page, ref, n);
  await versionCard(page, `v${String(n)}`)
    .getByRole("button", { name: "Deploy to TEST…" })
    .click();
  const dialog = page.getByRole("dialog", {
    name: `Deploy ${fileOf(ref)} version ${String(n)} to TEST`,
  });
  await dialog.getByRole("textbox", { name: /^Justification/ }).fill(justification);
  await dialog.getByLabel("Note (optional)").fill(note);
  await dialog.getByRole("button", { name: "Deploy to TEST" }).click();
  await expect(dialog).toHaveCount(0, { timeout: 30_000 });
}

/**
 * "Promote to PROD…" in the dialog: justification, review note, the confirmation of what
 * the read shadow found missing (when it found any), the review confirmation.
 */
export async function promoteInUi(
  page: Page,
  client: Client,
  ref: NotebookRef,
  n: number,
  justification: string,
): Promise<void> {
  await openNotebookVersion(page, ref, n);
  await promoteButtonOf(page, n).click();
  const dialog = page.getByRole("dialog", {
    name: `Promote ${fileOf(ref)} version ${String(n)} to PROD`,
  });
  await dialog.getByRole("textbox", { name: /^Justification/ }).fill(justification);
  await dialog.getByLabel("Review note (required)").fill("Reviewed in the e2e run.");
  const missing = dialog.getByRole("checkbox", { name: /the read shadow found missing/ });
  if ((await missing.count()) > 0) await missing.check();
  await dialog.getByRole("checkbox", { name: /^I reviewed the changes, the gate/ }).check();
  await dialog.getByRole("button", { name: "Promote to PROD" }).click();
  await expect(dialog).toHaveCount(0, { timeout: 30_000 });
  await expect.poll(() => statusOf(client, ref, n), { timeout: 30_000 }).toBe("in_prod");
}

/** The owner team's approval on the owner review page (an approver of the CISO office). */
export async function approveOwnerInUi(
  page: Page,
  ref: NotebookRef,
  n: number,
  justification: string,
): Promise<void> {
  await openNotebookVersion(page, ref, n);
  await main(page).getByRole("button", { name: "Approve as owner…" }).click();
  const dialog = page.getByRole("dialog", {
    name: `Approve ${fileOf(ref)} version ${String(n)} as the owner team`,
  });
  await dialog.getByRole("textbox", { name: /^Justification/ }).fill(justification);
  await dialog
    .getByRole("checkbox", { name: /^I reviewed the declared requests, the code and the tests/ })
    .check();
  await dialog.getByRole("button", { name: "Approve as owner" }).click();
  await expect(dialog).toHaveCount(0, { timeout: 30_000 });
}

/** "Roll back to v<to>…" on the degraded version's card. */
export async function rollbackInUi(
  page: Page,
  ref: NotebookRef,
  from: number,
  to: number,
  justification: string,
): Promise<void> {
  await page.goto(notebookPage(ref));
  const button = main(page)
    .getByRole("region", { name: "Versions", exact: true })
    .getByRole("button", { name: `Roll back to v${String(to)}…` });
  await button.click();
  const dialog = page.getByRole("dialog", {
    name: `Roll ${fileOf(ref)} back to version ${String(to)}`,
  });
  await expect(dialog).toContainText(`from version ${String(from)} to version ${String(to)}`);
  await dialog.getByRole("textbox", { name: /^Justification/ }).fill(justification);
  await dialog.getByRole("button", { name: `Roll back to v${String(to)}` }).click();
  await expect(dialog).toHaveCount(0, { timeout: 30_000 });
}
