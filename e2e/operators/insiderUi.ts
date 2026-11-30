import { expect } from "@playwright/test";

import type { CaseReview, PendingExtension, ReviewDriver } from "./insiderReviews";
import type { Json, JsonObject } from "./plan";
import type { Cast } from "./world";

const MINUTE = 60_000;

function obj(value: Json | undefined): JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value : {};
}

function str(value: Json | undefined): string | null {
  return typeof value === "string" ? value : null;
}

function date(value: Json | undefined, where: string): Date {
  const text = str(value);
  const parsed = text === null ? Number.NaN : Date.parse(text);
  if (Number.isNaN(parsed)) throw new Error(`${where} is not a date`);
  return new Date(parsed);
}

function pendingOf(raw: JsonObject): PendingExtension[] {
  const list = Array.isArray(raw["extensions"]) ? raw["extensions"] : [];
  return list
    .map(obj)
    .filter((e) => e["status"] === "requested")
    .map((e) => ({
      id: str(e["id"]) ?? "",
      requestedBy: str(e["requestedBy"]) ?? "",
      days: typeof e["days"] === "number" ? e["days"] : 0,
    }))
    .filter((e) => e.id !== "");
}

/** `getInsiderCase` as the person reads it (one sensitive-read audit record, pseudonymised). */
export function caseReviewOf(raw: Json, caseId: string): CaseReview {
  const c = obj(raw);
  return {
    caseId,
    state: str(c["state"]) ?? "",
    openedAt: date(c["openedAt"], `${caseId}.openedAt`),
    reviewAt: date(c["reviewAt"], `${caseId}.reviewAt`),
    pending: pendingOf(c),
  };
}

/**
 * The extension through the web app, as P. Frei and M. Kessler would do it on the case
 * page: "Request an extension" with the days and the reason, then Legal's "Approve" with
 * a one-line note. Each waits for the page's own confirmation (LV-022's rules).
 */
export class InsiderReviewUi implements ReviewDriver {
  constructor(private readonly cast: Cast) {}

  async read(login: string, caseId: string): Promise<CaseReview | null> {
    const raw = await this.cast.maybe(login, `/insider-cases/${caseId}`);
    return raw === null ? null : caseReviewOf(raw, caseId);
  }

  async request(login: string, caseId: string, days: number, reason: string): Promise<string> {
    this.cast.story = caseId;
    const page = await this.cast.page(login);
    await page.goto(`/insider-cases/${caseId}`);
    const panel = page.getByTestId("insider-extensions");
    await expect(panel).toBeVisible({ timeout: MINUTE });
    await panel.getByRole("button", { name: "Request an extension" }).click();
    const form = panel.getByRole("form", { name: "Request an extension" });
    await form.getByLabel("Days", { exact: true }).fill(String(days));
    await form.getByLabel("Reason", { exact: true }).fill(reason);
    await form.getByRole("button", { name: "Ask Legal" }).click();
    await expect(panel.getByRole("status")).toContainText(
      "The extension is requested. Legal decides.",
      { timeout: MINUTE },
    );
    const after = await this.read(login, caseId);
    const asked = after?.pending.find((p) => p.requestedBy === login && p.days === days);
    if (asked === undefined) throw new Error(`${caseId}: the requested extension is not listed`);
    return asked.id;
  }

  async approve(login: string, caseId: string, extensionId: string, note: string): Promise<void> {
    this.cast.story = caseId;
    const page = await this.cast.page(login);
    await page.goto(`/insider-cases/${caseId}`);
    const item = page.locator(`[data-extension="${extensionId}"]`);
    const decision = item.getByRole("group", { name: "Decide" });
    await expect(decision).toBeVisible({ timeout: MINUTE });
    await decision.getByLabel("Note (one line)").fill(note);
    await decision.getByRole("button", { name: "Approve" }).click();
    await expect(decision.getByRole("status")).toContainText("Your decision is recorded.", {
      timeout: MINUTE,
    });
  }
}
