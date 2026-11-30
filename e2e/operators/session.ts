import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { expect, type Browser, type BrowserContext, type Page } from "@playwright/test";

import { API_URL, CONTEXT_OPTIONS, WEB_URL, loginUrl } from "../src/env";
import { TOTP_STEP_SECONDS, base32Decode, hotp } from "../src/totp";
import { ensureWorkRole } from "../src/roles";
import { demoPassword } from "../src/users";
import { OPERATOR_DIR } from "./files";

/**
 * AN-015, AN-026: the DPOs and their deputies, HR's case officer and Legal's counsels
 * (e2e/src/users.ts DEMO_USERS), for the operators that sign them in (AN-053).
 */
const DPO_AND_CASE_LOGINS = [
  "nmarti",
  "abrunold",
  "lschmit",
  "pwagner",
  "hbaer",
  "ylang",
  "mkessler",
] as const;

/** Every login of the realm (infra/keycloak/README.md), the operators' people. */
export const LOGINS = [
  "rkeller",
  "avogel",
  "msteiner",
  "rhuber",
  "auditor1",
  "admin1",
  "pfrei",
  "kzimmermann",
  "admin2",
  "jmeier",
  "tmeyer",
  "droth",
  "nammann",
  "sbrunner",
  "bfrei",
  "lhofer",
  "ulehmann",
  ...DPO_AND_CASE_LOGINS,
] as const;

export type Login = (typeof LOGINS)[number];

export function isLogin(value: string): value is Login {
  return (LOGINS as readonly string[]).includes(value);
}

/**
 * Local-dev-only realm credentials (published in the repository, they protect nothing), or
 * the stack's own from KNOTS_DEMO_PASSWORDS_FILE (the homelab's generated ones).
 */
function password(login: Login): string {
  return demoPassword(login);
}

let seedFile: Map<string, string> | undefined;

/** Lines `<login> <base32 seed>`, `#` comments (the homelab's demo-totp.txt, GP-008). */
function seedsFrom(path: string): Map<string, string> {
  if (seedFile !== undefined) return seedFile;
  seedFile = new Map();
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const text = line.trim();
    if (text === "" || text.startsWith("#")) continue;
    const [name, seed, ...rest] = text.split(/\s+/);
    if (name !== undefined && seed !== undefined && rest.length === 0) seedFile.set(name, seed);
  }
  return seedFile;
}

/**
 * The raw TOTP key: the realm export's published `local-dev-only-totp-<user>`, or the
 * stack's own seed from KNOTS_DEMO_TOTP_FILE when that is set (the homelab's generated
 * seeds, which replace the published ones). A login missing there fails, naming the login
 * only.
 */
function totpKey(login: Login): Buffer {
  const file = process.env["KNOTS_DEMO_TOTP_FILE"];
  if (file === undefined || file === "") return Buffer.from(`local-dev-only-totp-${login}`, "utf8");
  const seed = seedsFrom(file).get(login);
  if (seed === undefined)
    throw new Error(`KNOTS_DEMO_TOTP_FILE has no one-time code seed for ${login}`);
  return base32Decode(seed);
}

const STATE_DIR = resolve(OPERATOR_DIR, "state");
const STEPS_FILE = resolve(OPERATOR_DIR, "totp-steps.json");

/** A hash of the stack's URL keeps sessions of two stacks apart. */
function stateFile(login: Login): string {
  const stack = createHash("sha256").update(API_URL).digest("hex").slice(0, 8);
  return resolve(STATE_DIR, `${stack}-${login}.json`);
}

function usedSteps(): Partial<Record<Login, number>> {
  try {
    return JSON.parse(readFileSync(STEPS_FILE, "utf8")) as Partial<Record<Login, number>>;
  } catch {
    return {};
  }
}

/**
 * A code of a 30 s window that this person has not used yet: Keycloak refuses a code
 * twice, and a refused code counts as a failed login. The windows used are kept in a
 * file, because every operator turn is its own process.
 */
async function freshCode(login: Login): Promise<string> {
  for (;;) {
    const now = Date.now();
    const step = Math.floor(now / 1000 / TOTP_STEP_SECONDS);
    const left = (step + 1) * TOTP_STEP_SECONDS * 1000 - now;
    if ((usedSteps()[login] ?? -1) < step && left > 3000) {
      mkdirSync(OPERATOR_DIR, { recursive: true });
      writeFileSync(STEPS_FILE, JSON.stringify({ ...usedSteps(), [login]: step }));
      return hotp(totpKey(login), step);
    }
    await new Promise((done) => setTimeout(done, left + 250));
  }
}

/**
 * Answers the Keycloak forms: username and password, then a code if one is asked for.
 * Codes on: the OTP form follows. Codes off: Keycloak goes straight back to KNOTS.
 */
export async function answerKeycloak(page: Page, login: Login): Promise<void> {
  await page.waitForURL(/\/realms\/vibesoar\//);
  const username = page.getByRole("textbox", { name: "Username" });
  const pwd = page.getByLabel("Password", { exact: true });
  const otp = page.getByRole("textbox", { name: "One-time code" });
  await expect(username.or(pwd).or(otp).first()).toBeVisible();
  if (await username.isVisible()) await username.fill(login);
  if (await pwd.isVisible()) {
    await pwd.fill(password(login));
    await page.getByRole("button", { name: "Sign In" }).click();
  }
  const until = Date.now() + 20_000;
  while (Date.now() < until) {
    if (!new URL(page.url()).pathname.startsWith("/realms/")) return;
    if (await otp.isVisible()) {
      await otp.fill(await freshCode(login));
      await page.getByRole("button", { name: "Sign In" }).click();
      return;
    }
    await page.waitForTimeout(200);
  }
  throw new Error(`Keycloak showed neither the one-time code nor KNOTS for ${login}`);
}

async function signedInAs(context: BrowserContext): Promise<string | undefined> {
  const response = await context.request.get(`${API_URL}/api/v1/me`);
  if (!response.ok()) return undefined;
  const body = (await response.json()) as { user?: { id?: string } };
  return body.user?.id;
}

function withTimeouts(context: BrowserContext): BrowserContext {
  context.setDefaultTimeout(15_000);
  context.setDefaultNavigationTimeout(30_000);
  return context;
}

/** Saves the session again, for example after a step-up rotated the cookie. */
export async function saveSession(context: BrowserContext, login: Login): Promise<void> {
  mkdirSync(STATE_DIR, { recursive: true });
  await context.storageState({ path: stateFile(login) });
}

async function cachedContext(browser: Browser, login: Login): Promise<BrowserContext | undefined> {
  try {
    readFileSync(stateFile(login));
  } catch {
    return undefined;
  }
  const context = withTimeouts(
    await browser.newContext({ ...CONTEXT_OPTIONS, storageState: stateFile(login) }),
  );
  if ((await signedInAs(context)) === login) return context;
  await context.close();
  return undefined;
}

/**
 * AN-045: the work role of a person who signs in with none, switched on with the step-up;
 * the session is saved again when the step-up rotated its cookie.
 */
async function withWorkRole(context: BrowserContext, login: Login): Promise<BrowserContext> {
  if (await ensureWorkRole(context, (p) => answerKeycloak(p, login))) {
    await saveSession(context, login);
  }
  return context;
}

/**
 * Signing in as a demo person for the operators (LV-022). Unlike src/auth.ts, which the
 * e2e suite uses with one-time codes always on, this answers whatever Keycloak asks:
 * username and password, then the one-time code only when the realm requires it (the
 * developer's stack keeps codes off, the isolated stack has them on). Sessions are kept
 * per person under var/operators/state, so the many short operator processes of a reset
 * sign each person in once. AN-045: a person whose eligible roles all need step-up starts
 * with no role; signIn switches their work role on with the step-up (src/roles.ts,
 * WORK_ROLES) and saves the session with it.
 *
 * A browser window signed in as `login`: the cached session, or a fresh sign-in.
 */
export async function signIn(browser: Browser, login: Login): Promise<BrowserContext> {
  const cached = await cachedContext(browser, login);
  if (cached !== undefined) return withWorkRole(cached, login);
  const context = withTimeouts(await browser.newContext(CONTEXT_OPTIONS));
  const page = await context.newPage();
  await page.goto(loginUrl("/"));
  await answerKeycloak(page, login);
  await page.waitForURL((url) => url.href.startsWith(WEB_URL), { timeout: 30_000 });
  const who = await signedInAs(context);
  if (who !== login) throw new Error(`sign-in as ${login} failed (signed in: ${who ?? "nobody"})`);
  await saveSession(context, login);
  await page.close();
  return withWorkRole(context, login);
}
