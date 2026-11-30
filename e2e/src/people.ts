import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import type { Browser, BrowserContext, Page } from "@playwright/test";

import { answerKeycloak, login } from "./auth";
import { API_URL, CONTEXT_OPTIONS } from "./env";
import { ensureWorkRole, restoreSignInRoles } from "./roles";
import type { DemoUser } from "./users";

const STATE_DIR = resolve(import.meta.dirname, "../../reports/e2e/state");

function stateFile(user: DemoUser): string {
  return resolve(STATE_DIR, `${user}.json`);
}

export function clearSessionCache(): void {
  rmSync(STATE_DIR, { recursive: true, force: true });
}

/**
 * An id of this run, the same in every worker process (Playwright starts a new one after a
 * failed test). Kept next to the session cache, which every run clears in global-setup.
 */
export function runId(): string {
  const file = resolve(STATE_DIR, "run-id");
  if (existsSync(file)) return readFileSync(file, "utf8").trim();
  mkdirSync(STATE_DIR, { recursive: true });
  const id = Date.now().toString(36);
  writeFileSync(file, id);
  return id;
}

/** Stores the context's cookies, for example after a step-up rotated the session. */
export async function saveSession(context: BrowserContext, user: DemoUser): Promise<void> {
  mkdirSync(STATE_DIR, { recursive: true });
  await context.storageState({ path: stateFile(user) });
}

export async function isSignedIn(context: BrowserContext, user: DemoUser): Promise<boolean> {
  const response = await context.request.get(`${API_URL}/api/v1/me`);
  if (!response.ok()) return false;
  const body = (await response.json()) as { user?: { id?: string } };
  return body.user?.id === user;
}

export interface Person {
  user: DemoUser;
  context: BrowserContext;
  page: Page;
}

/** The config's `use` timeouts do not reach contexts made with `browser.newContext`. */
export function withTimeouts(context: BrowserContext): BrowserContext {
  context.setDefaultTimeout(10_000);
  context.setDefaultNavigationTimeout(20_000);
  return context;
}

/**
 * Ends every role the session holds beyond those it signed in with (FT-003). Quiet when the
 * session already ended (nothing is left to restore then).
 */
export async function restoreRoles(context: BrowserContext, user: DemoUser): Promise<void> {
  if (await isSignedIn(context, user)) await restoreSignInRoles(context.request);
}

/**
 * One browser context per person, like the demo's private windows. A signed-in context is
 * cached as a storage state file, so a new worker process (after a failed test) does not
 * sign everybody in again. global-setup.ts clears the cache at the start of each run.
 * FT-003: a cached session is handed out with the roles it signed in with (another spec
 * may have switched one on), and `close()` puts each session back to them, so the spec
 * files pass in any order.
 *
 * A signed-in person with one open page, reusing the cached session when it is valid and
 * holds the roles of a new sign-in (FT-003: extra roles end first; a session missing one
 * of its sign-in roles is replaced by a new sign-in). AN-045: for the people of
 * `WORK_ROLES` the sign-in includes switching on their work role with the step-up.
 */
export async function person(browser: Browser, user: DemoUser): Promise<Person> {
  if (existsSync(stateFile(user))) {
    const context = withTimeouts(
      await browser.newContext({ ...CONTEXT_OPTIONS, storageState: stateFile(user) }),
    );
    if ((await isSignedIn(context, user)) && (await restoreSignInRoles(context.request))) {
      return { user, context, page: await context.newPage() };
    }
    await context.close();
  }
  const context = withTimeouts(await browser.newContext(CONTEXT_OPTIONS));
  const page = await context.newPage();
  await login(page, user);
  await ensureWorkRole(context, (p) => answerKeycloak(p, user));
  await saveSession(context, user);
  return { user, context, page };
}

/** The people of one spec file: each signed in once, every context closed in afterAll. */
export interface Cast {
  get(browser: Browser, user: DemoUser): Promise<Person>;
  page(browser: Browser, user: DemoUser): Promise<Page>;
  /** Puts each session back to the roles it signed in with, so the next spec finds them (FT-003). */
  close(): Promise<void>;
}

export function cast(): Cast {
  const signedIn = new Map<DemoUser, Person>();
  const get = async (browser: Browser, user: DemoUser): Promise<Person> => {
    const known = signedIn.get(user);
    if (known !== undefined) return known;
    const fresh = await person(browser, user);
    signedIn.set(user, fresh);
    return fresh;
  };
  return {
    get,
    page: async (browser, user) => (await get(browser, user)).page,
    close: async () => {
      for (const { user, context } of signedIn.values()) {
        await restoreRoles(context, user).catch(() => undefined);
        await context.close();
      }
      signedIn.clear();
    },
  };
}
