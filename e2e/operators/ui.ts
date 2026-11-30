import { expect, type Locator, type Page } from "@playwright/test";

import { decideAfterSod } from "../src/sod";

/**
 * What a demo person does in the web app, one control at a time, by role and accessible
 * name like the e2e suite (e2e/tests). Every helper waits for the UI's own confirmation
 * (a status message, the header, the feed) before it returns.
 */
export const STATE_LABELS: Record<string, string> = {
  new: "New",
  in_progress: "In progress",
  contained: "Contained",
  eradication: "Eradication",
  recovery: "Recovery",
  resolved: "Resolved",
  open: "Open",
  waiting_for_approval: "Waiting for approval",
  approved: "Approved",
  rejected: "Rejected",
  implemented: "Implemented",
  closed: "Closed",
  triage: "Triage",
  converted: "Converted",
  assessing: "Assessing",
  applicable: "Applicable",
  not_applicable: "Not applicable",
  remediation: "Remediation",
  risk_accepted: "Risk accepted",
  verified: "Verified",
  requested: "Requested",
  active: "Active",
};

export const PRIORITY_LABELS: Record<string, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

export function label(map: Record<string, string>, key: string): string {
  const found = map[key];
  if (found === undefined) throw new Error(`no label for ${key}`);
  return found;
}

function escape(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function main(page: Page): Locator {
  return page.getByRole("main");
}

/** A definition of the work item header, by its term ("State", "Team", ...). */
export function header(page: Page, term: string): Locator {
  return main(page)
    .getByRole("term")
    .filter({ hasText: new RegExp(`^${term}$`) })
    .first()
    .locator("xpath=following-sibling::dd[1]");
}

export async function openTicket(page: Page, id: string): Promise<void> {
  await page.goto(`/tickets/${id}`);
  await expect(main(page).getByRole("heading", { level: 1 })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("heading", { name: "Work item not found" })).toHaveCount(0);
  await expect(header(page, "State")).not.toHaveText("");
}

/**
 * "Move to <state>", confirming the dialog a closing step asks first: a step into a closed
 * state asks first (optional note); other steps save at once.
 */
export async function moveTo(page: Page, id: string, state: string, note?: string): Promise<void> {
  await openTicket(page, id);
  const name = label(STATE_LABELS, state);
  const group = page.getByRole("group", { name: "Change the state" });
  await group.getByRole("button", { name: `Move to ${name}`, exact: true }).click();
  const dialog = page.getByRole("dialog");
  const saved = header(page, "State");
  await expect(saved.filter({ hasText: new RegExp(`^${escape(name)}$`) }).or(dialog)).toBeVisible();
  if (await dialog.isVisible()) {
    const box = dialog.getByRole("textbox").first();
    if (note !== undefined && (await box.count()) > 0) await box.fill(note);
    await dialog
      .getByRole("button", {
        name: new RegExp(`^(Move to ${escape(name)}|${escape(name)}|Confirm|Close)`),
      })
      .last()
      .click();
    await expect(dialog).toHaveCount(0);
  }
  await expect(saved).toHaveText(name);
}

/** "Assign to me" in the header, with the take-over confirmation when a colleague has it. */
export async function assignToMe(page: Page, id: string): Promise<void> {
  await openTicket(page, id);
  await main(page).getByRole("button", { name: "Assign to me" }).first().click();
  const dialog = page.getByRole("dialog");
  if (await dialog.isVisible({ timeout: 1500 }).catch(() => false)) {
    await dialog.getByRole("button", { name: "Assign to me" }).click();
  }
  await expect(header(page, "Assignee")).toContainText(/\(you\)/);
}

/** The severity control: upgrades save at once, a downgrade asks for a reason. */
export async function changeSeverity(
  page: Page,
  id: string,
  priority: string,
  reason: string,
): Promise<void> {
  await openTicket(page, id);
  const target = label(PRIORITY_LABELS, priority);
  await page.getByRole("combobox", { name: "Severity" }).selectOption(priority);
  await page.getByRole("button", { name: "Change severity" }).click();
  const dialog = page.getByRole("dialog", { name: /^Lower the severity/ });
  if (await dialog.isVisible({ timeout: 2000 }).catch(() => false)) {
    await dialog.getByRole("textbox", { name: "Reason" }).fill(reason);
    await dialog.getByRole("button", { name: `Lower to ${target}` }).click();
    await expect(dialog).toHaveCount(0);
  }
  await expect(header(page, "Severity")).toHaveText(target);
}

/** A security report's "Close with reason" on its Triage panel. */
export async function closeReport(page: Page, id: string, reason: string): Promise<void> {
  await openTicket(page, id);
  const triage = page.getByRole("region", { name: "Triage" });
  await triage.getByRole("button", { name: "Close with reason" }).click();
  await triage.getByRole("radio", { name: reason, exact: true }).check();
  await triage.getByRole("button", { name: "Close security report" }).click();
  await expect(
    triage.getByRole("status").filter({ hasText: "The security report was closed." }),
  ).toBeVisible({ timeout: 20_000 });
}

/** `false` when the page shows no comment box to this person. */
export async function comment(page: Page, id: string, text: string): Promise<boolean> {
  await openTicket(page, id);
  const activity = page.getByRole("region", { name: "Activity" });
  await expect(activity.getByRole("list", { name: "Activity" })).toBeVisible();
  const composer = page.getByRole("form", { name: "Add a comment" });
  if ((await composer.count()) === 0) return false;
  const box = composer.getByRole("textbox", { name: "Add a comment" });
  await box.fill(text);
  await box.press("Control+Enter");
  await expect(box).toHaveValue("", { timeout: 20_000 });
  return true;
}

export interface CreateForm {
  type: string;
  title: string;
  descriptionMd: string;
  priority: string;
  classification: string;
  teamName: string;
  dueDate?: string;
  services?: string[];
}

/** /create/<type>: fills the form and returns the new work item's ID from the URL. */
export async function createByForm(page: Page, form: CreateForm): Promise<string> {
  await page.goto(`/create/${form.type}`);
  const m = main(page);
  await expect(m.getByRole("heading", { level: 1 })).toHaveText(/^New /);
  await m.getByLabel(/^Title/).fill(form.title);
  if (form.descriptionMd !== "")
    await m.getByRole("textbox", { name: /^Description/ }).fill(form.descriptionMd);
  await m.getByLabel(/^Priority/).selectOption(form.priority);
  await m.getByLabel(/^Classification/).selectOption(form.classification);
  const team = m.getByLabel(/^Team/);
  await expect(team.locator("option", { hasText: form.teamName })).toHaveCount(1);
  await team.selectOption({ label: form.teamName });
  if (form.dueDate !== undefined) await m.getByLabel(/^(Due date|Expiry)/).fill(form.dueDate);
  for (const service of form.services ?? []) {
    await m.getByRole("checkbox", { name: new RegExp(`\\(${escape(service)}\\)$`) }).check();
  }
  await m.getByRole("button", { name: /^Create / }).click();
  await page.waitForURL(/\/tickets\/[A-Z]+-[A-Z]+-\d+/, { timeout: 30_000 });
  const found = /\/tickets\/([A-Z]+-[A-Z]+-\d+)/.exec(page.url());
  if (found?.[1] === undefined) throw new Error("the new work item did not open");
  return found[1];
}

/** The card of a regime is named by the regime's short name (as e2e/tests/01-demo). */
const REGIME_NAMES: Record<string, RegExp> = {
  finma: /FINMA/,
  "ch-isg": /BACS|ISG/,
  dora: /DORA/,
};

/**
 * The card is collapsed to one line unless a deadline is urgent; it decides that once
 * the obligations have loaded (e2e/tests/01-demo, openReporting).
 */
async function reportingArticle(page: Page, id: string, regimeName: string): Promise<Locator> {
  await openTicket(page, id);
  const rail = page.locator("#ticket-rail-reporting");
  await expect(rail).toBeVisible();
  await expect(
    rail.getByText(/Assessment|Reportable|Not reportable|submitted|left|Overdue/).first(),
  ).toBeVisible();
  const toggle = rail.getByRole("button", { name: /^(Show|Hide)$/ });
  if ((await toggle.count()) > 0 && (await toggle.getAttribute("aria-expanded")) !== "true")
    await toggle.click();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  const article = rail
    .getByRole("region", { name: "Reporting duty" })
    .getByRole("article", { name: REGIME_NAMES[regimeName] ?? new RegExp(escape(regimeName)) })
    .first();
  await expect(article).toBeVisible();
  const details = article.getByRole("button", { name: "Show details" });
  if ((await details.count()) > 0) await details.click();
  return article;
}

export async function reportingDecision(
  page: Page,
  id: string,
  regimeName: string,
  applies: boolean,
  criteria: readonly string[],
  allCriteria: readonly string[],
  rationale: string,
): Promise<void> {
  const article = await reportingArticle(page, id, regimeName);
  await article.getByRole("button", { name: /Record decision|Change decision/ }).click();
  await article.getByRole("radio", { name: applies ? "Yes, reportable" : /^No/ }).check();
  if (applies) {
    for (const description of allCriteria) {
      const box = article.getByRole("checkbox", { name: description, exact: true });
      await box.setChecked(criteria.includes(description));
    }
  }
  await article.getByLabel("Rationale").fill(rationale);
  await article.getByRole("button", { name: "Save decision" }).click();
  await expect(article.getByRole("status").filter({ hasText: "Decision saved." })).toBeVisible();
}

/**
 * "Submitted at" defaults to this minute; a report submitted in the same minute as the
 * one before it is refused (it must come after it). Then the next minute is used.
 */
const SUBMISSION_ATTEMPTS = 2;

/**
 * Marks a report as submitted. The card may re-render (and collapse) once the obligation
 * is saved: then the caller checks the reporting duty itself.
 */
export async function reportingSubmission(
  page: Page,
  id: string,
  regimeName: string,
  ruleId: string,
  reference: string,
): Promise<void> {
  const article = await reportingArticle(page, id, regimeName);
  const form = article.getByRole("form", { name: "Mark as submitted" });
  await expect(form).toBeVisible();
  await form.getByRole("combobox", { name: "Report" }).selectOption(ruleId);
  await form.getByLabel("Authority reference").fill(reference);
  for (let attempt = 0; attempt < SUBMISSION_ATTEMPTS; attempt += 1) {
    await form.getByLabel("Submitted at").fill(zurichMinute());
    await form.getByRole("button", { name: "Mark as submitted" }).click();
    const saved = form.getByRole("status").filter({ hasText: "Submission recorded." });
    const refused = form.getByRole("alert");
    const shown = await expect(saved.or(refused).first())
      .toBeVisible()
      .then(() => true)
      .catch(() => false);
    if (!shown || (await saved.isVisible())) return;
    await page.waitForTimeout(61_000 - (Date.now() % 60_000));
  }
  throw new Error(`the ${regimeName} submission ${ruleId} of ${id} was refused`);
}

/** `YYYY-MM-DDTHH:MM` in Zurich, the value of a datetime-local field. */
function zurichMinute(): string {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Europe/Zurich",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  }).formatToParts(new Date());
  const part = (type: string) => parts.find((p) => p.type === type)?.value ?? "00";
  return `${part("year")}-${part("month")}-${part("day")}T${part("hour")}:${part("minute")}`;
}

export async function openInbox(page: Page): Promise<Locator> {
  await page.goto("/approvals");
  await expect(main(page).getByRole("heading", { level: 1 })).toHaveText("Approvals");
  const waiting = page.getByRole("region", { name: "Waiting for a decision" });
  await expect(waiting).toBeVisible();
  await expect(page.getByText("Loading approvals…")).toHaveCount(0);
  await expect(waiting.getByText(/^\d+ requests?$/)).toBeVisible();
  return waiting;
}

/** A card of the inbox for this work item (a routed request or an action run on it). */
export function inboxCard(waiting: Locator, ticketId: string, hasText?: string): Locator {
  const cards = waiting.getByRole("article").filter({ hasText: ticketId });
  return hasText === undefined ? cards : cards.filter({ hasText });
}

/**
 * Approves or rejects an inbox card. An access request whose SoD assessment is still
 * pending (409 `sod_assessment_pending`, SM-012) is decided again after a wait, with the
 * inbox reloaded; no other refusal is retried.
 */
export async function decideCard(
  page: Page,
  card: Locator,
  decision: "approve" | "reject",
  note: string,
): Promise<void> {
  const button = decision === "approve" ? /^Approve/ : /^Reject/;
  await decideAfterSod(
    page,
    async () => {
      await card.getByRole("textbox", { name: /^Note/ }).fill(note);
      await card.getByRole("button", { name: button }).first().click();
    },
    async () => {
      await openInbox(page);
    },
  );
  const confirmed = decision === "approve" ? "You approved" : "You rejected";
  await expect(page.getByRole("status").filter({ hasText: confirmed })).toBeVisible();
}

export async function approveCard(page: Page, card: Locator, note: string): Promise<void> {
  await decideCard(page, card, "approve", note);
}
