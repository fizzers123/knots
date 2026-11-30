import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { expect, type Page } from "@playwright/test";

import { WEB_URL, loginUrl } from "./env";
import { TOTP_STEP_SECONDS, totp } from "./totp";
import { password, totpSeed, type DemoUser } from "./users";

/**
 * Keycloak rejects a code that was already used (otpPolicyCodeReusable: false), so a
 * second login or a step-up of the same user in the same 30 s window waits for the next.
 * The last used window is kept in a file: Playwright starts a new worker process after a
 * failed test, and a reused code would count as a failed login (brute force detection).
 */
const STEPS_FILE = resolve(import.meta.dirname, "../../reports/e2e/totp-steps.json");

/** A code this close to the end of its window could expire on the way. */
const MIN_CODE_LIFETIME_MS = 3000;

function usedSteps(): Partial<Record<DemoUser, number>> {
  try {
    return JSON.parse(readFileSync(STEPS_FILE, "utf8")) as Partial<Record<DemoUser, number>>;
  } catch {
    return {};
  }
}

function markUsed(user: DemoUser, step: number): void {
  mkdirSync(dirname(STEPS_FILE), { recursive: true });
  writeFileSync(STEPS_FILE, JSON.stringify({ ...usedSteps(), [user]: step }));
}

async function freshCode(user: DemoUser): Promise<string> {
  for (;;) {
    const now = Date.now();
    const step = Math.floor(now / 1000 / TOTP_STEP_SECONDS);
    const left = (step + 1) * TOTP_STEP_SECONDS * 1000 - now;
    if ((usedSteps()[user] ?? -1) < step && left > MIN_CODE_LIFETIME_MS) {
      markUsed(user, step);
      return totp(totpSeed(user), now);
    }
    await new Promise((done) => setTimeout(done, left + 250));
  }
}

/**
 * Answers the Keycloak forms the flow shows: username and password (unless Keycloak
 * already knows the user), then the one-time code.
 */
export async function answerKeycloak(page: Page, user: DemoUser): Promise<void> {
  await page.waitForURL(/\/realms\/vibesoar\//);
  const username = page.getByRole("textbox", { name: "Username" });
  const otp = page.getByRole("textbox", { name: "One-time code" });
  await expect(
    username
      .or(otp)
      .or(page.getByLabel("Password", { exact: true }))
      .first(),
  ).toBeVisible();
  if (await username.isVisible()) await username.fill(user);
  const pwd = page.getByLabel("Password", { exact: true });
  if (await pwd.isVisible()) {
    await pwd.fill(password(user));
    await page.getByRole("button", { name: "Sign In" }).click();
  }
  await expect(otp).toBeVisible();
  await otp.fill(await freshCode(user));
  await page.getByRole("button", { name: "Sign In" }).click();
}

/**
 * Full login through the real Keycloak browser flow: API login URL, Keycloak password and
 * TOTP, back on the web app.
 */
export async function login(page: Page, user: DemoUser, returnTo = "/queues/mine"): Promise<void> {
  await page.goto(loginUrl(returnTo));
  await answerKeycloak(page, user);
  await page.waitForURL((url) => url.href.startsWith(WEB_URL));
}
