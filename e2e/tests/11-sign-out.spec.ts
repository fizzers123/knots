import { execFileSync } from "node:child_process";

import { expect, test, type Page } from "@playwright/test";

import { answerKeycloak, login } from "../src/auth";
import { API_URL, CONTEXT_OPTIONS, KEYCLOAK_URL, WEB_URL } from "../src/env";
import { openUserMenu } from "../src/nav";
import { isSignedIn, withTimeouts } from "../src/people";

/**
 * Sign out (GP-003, decision G2). The API ends the KNOTS session and Keycloak's SSO
 * session on the back channel; the browser goes straight to the web app's signed-out page:
 * no Keycloak page in between ("Do you want to log out?"), no token in any URL, and the
 * next sign-in asks for the password again. With Keycloak stopped the KNOTS session still
 * ends and the page says the single sign-on session may still be open.
 *
 * After a session ends, one sign-in works (FT-094): with two tabs starting their logins,
 * and a refused callback lands on a page with one "Sign in again" instead of raw JSON.
 *
 * Query parameters that carry a token or a session secret.
 */
const SECRET_PARAMS = [
  "id_token_hint",
  "id_token",
  "access_token",
  "refresh_token",
  "token",
  "code",
  "session_state",
];
/** A JWT anywhere in a URL (header and payload start with `{"` in base64url). */
const JWT = /eyJ[\w-]+\.eyJ[\w-]+/;

/** Every URL the page navigates to, every redirect hop included, from now on. */
function recordNavigations(page: Page): string[] {
  const urls: string[] = [];
  page.on("request", (request) => {
    if (request.isNavigationRequest()) urls.push(request.url());
  });
  page.on("response", (response) => {
    const location = response.headers()["location"];
    if (location !== undefined) urls.push(new URL(location, response.url()).href);
  });
  return urls;
}

function expectNoTokenIn(urls: readonly string[]): void {
  for (const href of urls) {
    const url = new URL(href);
    for (const name of SECRET_PARAMS) {
      expect(url.searchParams.has(name), `${name} in ${url.origin}${url.pathname}`).toBe(false);
    }
    expect(JWT.test(href), `a token in ${url.origin}${url.pathname}`).toBe(false);
  }
}

test("sign out: straight to the signed-out page, no token in a URL, password asked again", async ({
  browser,
}) => {
  const context = withTimeouts(await browser.newContext(CONTEXT_OPTIONS));
  const page = await context.newPage();
  await login(page, "avogel");
  expect(await isSignedIn(context, "avogel")).toBe(true);
  const urls = recordNavigations(page);
  /** The logout answer itself, read before the page navigates away. */
  const answers: { status: number; body: string }[] = [];
  await page.route(`${WEB_URL}/api/v1/auth/logout`, async (route) => {
    const response = await route.fetch();
    answers.push({ status: response.status(), body: await response.text() });
    await route.fulfill({ response });
  });

  await test.step('RD-003: "Sign out" in the user menu behind the initials', async () => {
    await (await openUserMenu(page)).getByRole("button", { name: "Sign out" }).click();
  });

  await expect(page).toHaveURL(`${WEB_URL}/signed-out?result=ended`);
  expect(answers.map((a) => a.status)).toEqual([200]);
  expect(JSON.parse(answers[0]?.body ?? "{}")).toEqual({
    redirectTo: `${WEB_URL}/signed-out?result=ended`,
  });
  await expect(page.getByRole("heading", { name: "You are signed out of KNOTS" })).toBeVisible();
  await expect(page.getByText(/asks for your password again/)).toBeVisible();
  await test.step("no Keycloak page in between: every navigation stayed on the web app", () => {
    expect(urls.length).toBeGreaterThan(0);
    const visited = urls.map((href) => `${new URL(href).origin}${new URL(href).pathname}`);
    for (const href of urls) expect(new URL(href).origin, visited.join(" -> ")).toBe(WEB_URL);
    expect(urls.some((href) => href.startsWith(KEYCLOAK_URL))).toBe(false);
  });
  expectNoTokenIn(urls);
  expect((await context.request.get(`${API_URL}/api/v1/me`)).status()).toBe(401);

  await test.step("the SSO session is gone: the next sign-in shows Keycloak's form again, not passing through on the old SSO cookie", async () => {
    await page.getByRole("link", { name: "Sign in again" }).click();
    await page.waitForURL((url) => url.href.startsWith(KEYCLOAK_URL));
    await expect(page.getByRole("textbox", { name: "Username" })).toBeVisible();
    await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
    await answerKeycloak(page, "rkeller");
    await page.waitForURL((url) => url.href.startsWith(WEB_URL));
    expect(await isSignedIn(context, "rkeller")).toBe(true);
  });
  await test.step("who is signed in is the user menu's first line (RD-003)", async () => {
    await expect((await openUserMenu(page)).getByText(/^Signed in as /)).toBeVisible();
  });
  await context.close();
});

test("after the session ends, one sign-in works, with a second tab signing in too (FT-094)", async ({
  browser,
}) => {
  /**
   * The user's report (2026-11-15): after a session timeout the first sign-in ended on
   * `{"code":"bad_request","message":"The login request is invalid or has expired. ..."}`.
   * Each tab whose page found the session over started a login of its own, and the newer
   * one replaced the browser binding of the older, so the sign-in the person completed was
   * refused. Here both sessions end as after the timeout (KNOTS' and Keycloak's single
   * sign-on: the browser holds neither cookie any more), two tabs start their logins, and
   * the person signs in in the first.
   */
  const context = withTimeouts(await browser.newContext(CONTEXT_OPTIONS));
  const first = await context.newPage();
  await login(first, "avogel", "/queues/mine");
  const second = await context.newPage();
  await second.goto("/tickets/SEC-INC-48213");
  await expect(second).toHaveURL(`${WEB_URL}/tickets/SEC-INC-48213`);
  await context.clearCookies();

  await test.step("a page load counts as someone at the page: each tab goes to Keycloak's form at once", async () => {
    await first.reload();
    await first.waitForURL((url) => url.href.startsWith(KEYCLOAK_URL));
    await second.reload();
    await second.waitForURL((url) => url.href.startsWith(KEYCLOAK_URL));
  });

  await answerKeycloak(first, "avogel");
  await first.waitForURL((url) => url.href.startsWith(WEB_URL));
  await expect(first).toHaveURL(`${WEB_URL}/queues/mine`);
  await expect(first.locator("body")).not.toContainText("bad_request");
  expect(await isSignedIn(context, "avogel")).toBe(true);
  await context.close();
});

test("a sign-in that comes back refused offers one new sign-in, no raw error (FT-094)", async ({
  browser,
}) => {
  const context = withTimeouts(await browser.newContext(CONTEXT_OPTIONS));
  const page = await context.newPage();
  await login(page, "avogel");
  const urls = recordNavigations(page);
  /**
   * A callback KNOTS cannot accept (here an unknown state; also one older than the login
   * timeout or from another browser): the web app's page, not JSON, and no session change.
   */
  const forged = `${API_URL}/api/v1/auth/callback?state=e2e-unknown-state&code=e2e`;
  await page.goto(forged);
  await expect(page).toHaveURL(`${WEB_URL}/signed-out?result=login-expired`);
  await expect(page.getByRole("heading", { name: "Sign-in not completed" })).toBeVisible();
  await expect(page.locator("body")).not.toContainText("bad_request");
  const hopsAfterTheTestsOwnForgedCallback = urls.filter((href) => href !== forged);
  expectNoTokenIn(hopsAfterTheTestsOwnForgedCallback);
  await test.step("one restart, no loop: the page waits for the click; Keycloak's SSO session is still open, so the new sign-in passes straight through", async () => {
    await page.waitForTimeout(2_000);
    await expect(page).toHaveURL(`${WEB_URL}/signed-out?result=login-expired`);
    await page.getByRole("link", { name: "Sign in again" }).click();
    await page.waitForURL(
      (url) => url.href.startsWith(WEB_URL) && !url.pathname.startsWith("/signed-out"),
    );
  });
  expect(await isSignedIn(context, "avogel")).toBe(true);
  await context.close();
});

/**
 * The Keycloak-down test stops and starts the stack's Keycloak container itself, so it
 * runs only when E2E_KEYCLOAK_CONTAINER names it (an isolated stack's, never the
 * developer's, under its project name `knots` or its legacy one): for example
 * `knots-gp-003-keycloak-1`.
 */
const KEYCLOAK_CONTAINER = process.env["E2E_KEYCLOAK_CONTAINER"] ?? "";

/** The developer's project before OS-014, until its owner moves it (scripts/knots_move/move.sh). */
const LEGACY_DEVELOPER_PROJECT = "vibesoar";

/**
 * Whether the container is the developer's Keycloak: any container of the legacy project,
 * or `knots-keycloak-<n>` (an isolated stack's project has its own name).
 */
function isTheDevelopersKeycloak(name: string): boolean {
  return name.startsWith(`${LEGACY_DEVELOPER_PROJECT}-`) || /^knots[-_]keycloak[-_]\d+$/.test(name);
}

function docker(...args: string[]): void {
  execFileSync("docker", args, { stdio: "ignore", timeout: 120_000 });
}

/** Whether Docker runs the container (`docker inspect`), whatever its port answers. */
function keycloakRunning(): boolean {
  const state = execFileSync(
    "docker",
    ["inspect", "--format", "{{.State.Running}}", KEYCLOAK_CONTAINER],
    { encoding: "utf8", timeout: 30_000 },
  );
  return state.trim() === "true";
}

/** How long one readiness probe may take. */
const PROBE_MS = 3_000;

/**
 * Whether the realm answers, each probe bounded (FT-094). In FT-003's run the poll's first
 * probe never returned within the poll's 30 s, so the test failed without ever reading an
 * answer ("Timeout 30000ms exceeded while waiting on the predicate", no received value).
 * The cause is unproven: on slot 2, `docker stop` closed the port at once in 7 trials
 * (ECONNREFUSED within 54 ms). A probe that gets no answer in time is no answer: Keycloak
 * is not ready; the test also checks with `docker inspect` that the container is stopped.
 */
async function keycloakReady(): Promise<boolean> {
  const started = Date.now();
  const took = () => `${String(Date.now() - started)} ms`;
  try {
    const response = await fetch(
      `${KEYCLOAK_URL}/realms/vibesoar/.well-known/openid-configuration`,
      { signal: AbortSignal.timeout(PROBE_MS) },
    );
    probes.push(`HTTP ${String(response.status)} in ${took()}`);
    return response.ok;
  } catch (error) {
    probes.push(`${failure(error)} after ${took()}`);
    return false;
  }
}

/** What each probe got, shown on the test in the report (FT-094: refused, or no answer). */
const probes: string[] = [];

function failure(error: unknown): string {
  if (!(error instanceof Error)) return "error";
  const cause: unknown = error.cause;
  const code =
    typeof cause === "object" && cause !== null && "code" in cause ? String(cause.code) : "";
  return code === "" ? error.name : code;
}

test("sign out with Keycloak stopped: the KNOTS session still ends and the page says so", async ({
  browser,
}) => {
  test.skip(KEYCLOAK_CONTAINER === "", "set E2E_KEYCLOAK_CONTAINER (isolated stack only)");
  expect(isTheDevelopersKeycloak(KEYCLOAK_CONTAINER), "never the developer's stack").toBe(false);
  const context = withTimeouts(await browser.newContext(CONTEXT_OPTIONS));
  const page = await context.newPage();
  await login(page, "avogel");
  expect(await isSignedIn(context, "avogel")).toBe(true);
  docker("stop", KEYCLOAK_CONTAINER);
  try {
    await test.step("down for Docker and for a client: the container stopped, the realm does not answer", async () => {
      expect(keycloakRunning(), `${KEYCLOAK_CONTAINER} still runs`).toBe(false);
      probes.length = 0;
      await expect.poll(keycloakReady, { timeout: 30_000 }).toBe(false);
      test.info().annotations.push({
        type: "Keycloak probes after the stop",
        description: probes.join("; "),
      });
    });
    const urls = recordNavigations(page);

    await (await openUserMenu(page)).getByRole("button", { name: "Sign out" }).click();

    await expect(page).toHaveURL(`${WEB_URL}/signed-out?result=sso-open`, { timeout: 15_000 });
    await expect(page.getByRole("heading", { name: "You are signed out of KNOTS" })).toBeVisible();
    await expect(page.getByRole("status")).toContainText("may still be open");
    for (const href of urls) expect(new URL(href).origin).toBe(WEB_URL);
    expectNoTokenIn(urls);
    expect((await context.request.get(`${API_URL}/api/v1/me`)).status()).toBe(401);
  } finally {
    docker("start", KEYCLOAK_CONTAINER);
    await expect.poll(keycloakReady, { timeout: 120_000, intervals: [2000] }).toBe(true);
    await context.close();
  }
});
