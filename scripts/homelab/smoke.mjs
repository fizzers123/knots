import { createHmac } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { request as httpsRequest } from "node:https";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { rootCertificates } from "node:tls";

/** Run from e2e/, whose package.json resolves @playwright/test. */
const E2E_PACKAGE_JSON = join(process.cwd(), "package.json");
const require = createRequire(E2E_PACKAGE_JSON);
const { chromium } = require("@playwright/test");

const env = (name, fallback) => {
  const value = process.env[name] ?? fallback;
  if (value === undefined || value === "") throw new Error(`${name} is not set`);
  return value;
};
const PUBLIC = env("KNOTS_PUBLIC_URL");
const AUTH = env("KNOTS_AUTH_URL");
const HTTP = process.env["KNOTS_HTTP_URL"] ?? "";
const USER = env("SMOKE_USER", "rkeller");
const TICKET = env("SMOKE_TICKET", "SEC-INC-48240");
const OPEN_TICKET = TICKET !== "none";
const PKI_HOME = process.env["KNOTS_PKI_HOME"] ?? "";
const VIA = process.env["SMOKE_VIA"] ?? "";
const VIA_CA = process.env["SMOKE_VIA_CA"] ?? "";
const FORWARDED_FOR = process.env["SMOKE_FORWARDED_FOR"] ?? "";
const SESSION_COOKIE = "__Host-vibesoar_session";
const PUBLISHED_SEED = (user) => Buffer.from(`local-dev-only-totp-${user}`, "utf8");

const results = [];
function check(name, ok, detail = "") {
  results.push({ name, ok });
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${detail ? ` (${detail})` : ""}`);
}

function secretOf(file, user, what) {
  for (const line of readFileSync(env(file), "utf8").split("\n")) {
    const [name, value] = line.trim().split(/\s+/);
    if (name === user && value) return value;
  }
  throw new Error(`no generated ${what} for ${user}`);
}
const passwordOf = (user) => secretOf("KNOTS_USERS_FILE", user, "password");

/** The generated seed (GP-008): base32 of the raw secret Keycloak keeps. */
function generatedSeed(user) {
  const text = secretOf("KNOTS_TOTP_FILE", user, "one-time code seed").replace(/=+$/, "");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  const out = [];
  for (const char of text.toUpperCase()) {
    const index = alphabet.indexOf(char);
    if (index < 0) throw new Error(`the one-time code seed of ${user} is not base32`);
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** RFC 6238: HMAC-SHA1, 6 digits, 30 s. */
function totp(key, now = Date.now()) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 30_000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

async function freshCode(key) {
  const left = 30_000 - (Date.now() % 30_000);
  if (left < 4_000) await new Promise((done) => setTimeout(done, left + 250));
  return totp(key);
}

/**
 * Keycloak refuses a code twice (and counts it as a failure): a second smoke within the
 * same 30 s window waits for the next one. The windows used are kept per user in
 * var/homelab/smoke-totp-steps.json (step numbers only, no code, no seed).
 */
const STEPS_FILE = join(process.cwd(), "..", "var", "homelab", "smoke-totp-steps.json");

function usedSteps() {
  try {
    return JSON.parse(readFileSync(STEPS_FILE, "utf8"));
  } catch {
    return {};
  }
}

async function unusedCode(user, key) {
  for (;;) {
    const now = Date.now();
    const step = Math.floor(now / 30_000);
    const left = (step + 1) * 30_000 - now;
    if ((usedSteps()[user] ?? -1) < step && left > 4_000) {
      mkdirSync(dirname(STEPS_FILE), { recursive: true });
      writeFileSync(STEPS_FILE, JSON.stringify({ ...usedSteps(), [user]: step }));
      return totp(key, now);
    }
    await new Promise((done) => setTimeout(done, left + 250));
  }
}

function launchEnv() {
  return PKI_HOME ? { ...process.env, HOME: PKI_HOME } : process.env;
}

/**
 * SMOKE_VIA: both names to the proxy's address, in the browser (its resolver rules, which
 * keep the URL, the Host header and the SNI) and in this script's own requests.
 */
function via() {
  if (!VIA) return undefined;
  const at = VIA.lastIndexOf(":");
  const host = at > 0 && !VIA.endsWith("]") ? VIA.slice(0, at) : VIA;
  const port = at > 0 && !VIA.endsWith("]") ? Number(VIA.slice(at + 1)) : undefined;
  return { host, port };
}

function launchArgs() {
  const target = via();
  if (target === undefined) return [];
  const rules = [PUBLIC, AUTH].map((url) => {
    const { hostname, port } = new URL(url);
    const from = `${hostname}:${port || 443}`;
    return `MAP ${from} ${target.host}${target.port ? `:${target.port}` : ""}`;
  });
  return [`--host-resolver-rules=${rules.join(", ")}`];
}

/**
 * One https request from this script, through SMOKE_VIA when set; the session cookie and an
 * Origin as given. Never prints the cookie.
 */
function send(url, { method = "GET", headers = {}, body } = {}) {
  const target = new URL(url);
  const port = Number(target.port || 443);
  const to = via();
  const ca = VIA_CA ? [...rootCertificates, readFileSync(VIA_CA, "utf8")] : undefined;
  const extra = process.env["NODE_EXTRA_CA_CERTS"];
  if (ca && extra) ca.push(readFileSync(extra, "utf8"));
  return new Promise((done, fail) => {
    const req = httpsRequest(
      {
        host: to ? to.host : target.hostname,
        port: to?.port ?? port,
        servername: target.hostname,
        method,
        path: `${target.pathname}${target.search}`,
        headers: {
          Host: target.host,
          ...(FORWARDED_FOR ? { "X-Forwarded-For": FORWARDED_FOR } : {}),
          ...headers,
        },
        ...(ca ? { ca } : {}),
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () =>
          done({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") }),
        );
      },
    );
    req.setTimeout(30_000, () => req.destroy(new Error(`timeout: ${target.pathname}`)));
    req.on("error", fail);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

async function cookieHeader(context) {
  const cookies = await context.cookies(PUBLIC);
  return cookies.map((c) => `${c.name}=${c.value}`).join("; ");
}

/**
 * Keycloak's quick-login check locks a user out for a minute when two sign-ins fail within
 * a second; a success resets the count, so the refused published seed costs nothing.
 */
const QUICK_LOGIN_PAUSE_MS = 1500;

/**
 * make homelab-smoke (LV-050): one person through the front door of the homelab stack, in
 * a real Chromium. Sign in at https://KNOTS_HOSTNAME with the generated password (and the
 * one-time code when the realm asks), open SEC-INC-48240 with its context, check the
 * session cookie, the security headers and the origin guard, sign out.
 *
 *   pnpm --filter @vibesoar/e2e exec node ../scripts/homelab/smoke.mjs
 *
 * Environment: KNOTS_PUBLIC_URL, KNOTS_AUTH_URL, KNOTS_HTTP_URL (the plain http address),
 * KNOTS_USERS_FILE (the demo users' passwords), KNOTS_TOTP_FILE (their one-time code seeds,
 * base32), KNOTS_PKI_HOME (the browser's HOME: Chromium trusts Caddy's root in
 * $KNOTS_PKI_HOME/.pki/nssdb, make homelab-smoke puts it there),
 * SMOKE_USER (default rkeller),
 * SMOKE_TICKET (default SEC-INC-48240; "none" signs in and out without opening one),
 * SMOKE_VIA (GP-008: "<address>[:<port>]" of a reverse proxy in front of Caddy: the browser
 * and this script's own requests go there instead of to the names' DNS answer, as a
 * visitor's would; SMOKE_VIA_CA: a PEM file to trust for it besides the system's),
 * SMOKE_FORWARDED_FOR (an X-Forwarded-For the "visitor" adds to every request, to show it
 * is never believed). Prints check names and results, never a secret.
 *
 * The steps, in order:
 * - plain http only redirects to https (Caddy's own; a proxy in front answers http itself);
 * - behind a proxy the Server header is the proxy's own (nginx proxy manager: openresty),
 *   so Caddy's is checked on the direct path (without SMOKE_VIA);
 * - sign in: the API sends the browser to Keycloak on its own name and back; the realm
 *   export's published seed is no use here, the generated one is (GP-008);
 * - the work item with its context sections;
 * - the origin guard behind the proxy: a foreign Origin is refused, the own one passes it.
 */
async function main() {
  if (HTTP && !VIA) {
    const response = await fetch(`${HTTP}/queues/mine`, { redirect: "manual" });
    const location = response.headers.get("location") ?? "";
    check(
      "http redirects to https",
      [301, 308].includes(response.status) && location === `${PUBLIC}/queues/mine`,
      `${response.status}`,
    );
  }

  if (VIA) console.log(`     through ${VIA} (SMOKE_VIA)`);
  const browser = await chromium.launch({ env: launchEnv(), args: launchArgs() });
  try {
    const context = await browser.newContext({
      locale: "en-US",
      timezoneId: "Europe/Zurich",
      viewport: { width: 1440, height: 1000 },
      ...(FORWARDED_FOR ? { extraHTTPHeaders: { "X-Forwarded-For": FORWARDED_FOR } } : {}),
    });
    const page = await context.newPage();

    const start = await page.goto(`${PUBLIC}/`);
    const headers = start?.headers() ?? {};
    check("web app over TLS", start?.status() === 200, `${start?.status()}`);
    check("CSP header", (headers["content-security-policy"] ?? "").includes("connect-src 'self'"));
    check("HSTS header", (headers["strict-transport-security"] ?? "").includes("max-age="));
    if (VIA) {
      check("no Server header from Caddy", !/caddy/i.test(headers["server"] ?? ""));
    } else {
      check("no Server header", headers["server"] === undefined, headers["server"] ?? "");
    }

    const returnTo = OPEN_TICKET ? `/tickets/${TICKET}` : "/";
    await page.goto(`${PUBLIC}/api/v1/auth/login?returnTo=${encodeURIComponent(returnTo)}`);
    await page.waitForURL((url) => url.href.startsWith(`${AUTH}/realms/vibesoar/`));
    check("sign-in page on the auth name", page.url().startsWith(`${AUTH}/realms/vibesoar/`));
    await page.getByRole("textbox", { name: "Username" }).fill(USER);
    await page.getByLabel("Password", { exact: true }).fill(passwordOf(USER));
    await page.getByRole("button", { name: "Sign In" }).click();
    const otp = page.getByRole("textbox", { name: "One-time code" });
    const landed = page.waitForURL((url) => url.href.startsWith(`${PUBLIC}/`), { timeout: 30_000 });
    const asked = await Promise.race([
      otp.waitFor({ state: "visible", timeout: 30_000 }).then(() => true),
      landed.then(() => false),
    ]);
    if (asked) {
      await otp.fill(await freshCode(PUBLISHED_SEED(USER)));
      const answered = page.waitForResponse(
        (r) => r.request().method() === "POST" && r.url().startsWith(`${AUTH}/realms/vibesoar/`),
      );
      await page.getByRole("button", { name: "Sign In" }).click();
      await answered;
      await page.waitForLoadState("load").catch(() => undefined);
      const refused =
        page.url().startsWith(`${AUTH}/realms/vibesoar/`) &&
        (await otp.isVisible().catch(() => false)) &&
        (await page
          .getByText(/invalid authenticator code/i)
          .isVisible()
          .catch(() => false));
      check("the published one-time code seed is refused", refused);
      await page.waitForTimeout(QUICK_LOGIN_PAUSE_MS);
      await otp.fill(await unusedCode(USER, generatedSeed(USER)));
      await page.getByRole("button", { name: "Sign In" }).click();
    }
    await page.waitForURL((url) => url.href.startsWith(`${PUBLIC}${returnTo}`), {
      timeout: 30_000,
    });
    check(
      `signed in as ${USER}${asked ? " with the generated one-time code seed" : " (codes off)"}`,
      true,
    );

    const cookie = (await context.cookies(PUBLIC)).find((c) => c.name === SESSION_COOKIE);
    check(
      "session cookie Secure, HttpOnly, SameSite=Strict",
      Boolean(cookie?.secure && cookie.httpOnly && cookie.sameSite === "Strict"),
    );
    const me = await send(`${PUBLIC}/api/v1/me`, {
      headers: { Cookie: await cookieHeader(context) },
    });
    check("GET /api/v1/me", me.status === 200, `${me.status}`);

    if (OPEN_TICKET) await openTicket(page);
    else console.log("     no work item opened (SMOKE_TICKET=none)");

    const body = JSON.stringify({ textMd: "**homelab smoke**" });
    const write = async (origin) =>
      send(`${PUBLIC}/api/v1/markdown/preview`, {
        method: "POST",
        body,
        headers: {
          Cookie: await cookieHeader(context),
          Origin: origin,
          "Content-Type": "application/json",
        },
      });
    const foreign = await write("https://evil.example");
    check("cross-origin write refused", foreign.status === 403, `${foreign.status}`);
    const own = await write(PUBLIC);
    check(
      "same-origin write passes the origin guard",
      !own.text.includes("Cross-origin request refused"),
      `${own.status}`,
    );

    await signOut(page, context);
    await context.close();
  } finally {
    await browser.close();
  }
  const failed = results.filter((r) => !r.ok);
  console.log(
    failed.length === 0
      ? `homelab smoke: ${results.length} checks passed`
      : `homelab smoke: ${failed.length} of ${results.length} checks FAILED`,
  );
  process.exitCode = failed.length === 0 ? 0 : 1;
}

async function openTicket(page) {
  const heading = page.getByRole("heading", { level: 1 });
  await heading.waitFor({ state: "visible", timeout: 30_000 });
  check(`${TICKET} opens`, (await heading.textContent())?.includes("PAY-ZH-T-APP01") ?? false);
  const region = page.getByRole("region", { name: "Context" });
  const tabs = region.getByRole("tablist");
  await tabs.waitFor({ state: "visible", timeout: 30_000 });
  for (const name of ["Endpoint", "Network", "Vulnerabilities"]) {
    const tab = tabs.getByRole("tab", { name: new RegExp(`^${name}`) });
    let text = "";
    for (let i = 0; i < 60; i += 1) {
      text = (await tab.textContent()) ?? "";
      if (!/Loading/.test(text)) break;
      await page.waitForTimeout(1000);
    }
    check(`context section ${name} answered`, !/Degraded|No data|Loading/.test(text), text.trim());
  }
  await tabs.getByRole("tab", { name: /^Endpoint/ }).click();
  const panel = region.getByRole("tabpanel");
  let shown = false;
  for (let i = 0; i < 30 && !shown; i += 1) {
    shown = ((await panel.textContent()) ?? "").toLowerCase().includes("pay-zh-t-app01");
    if (!shown) await page.waitForTimeout(1000);
  }
  check("endpoint section shows PAY-ZH-T-APP01", shown);
  await page
    .screenshot({ path: join(process.cwd(), "..", "var", "homelab", "smoke-ticket.png") })
    .catch(() => undefined);
}

/**
 * Sign out. Before GP-003 the page follows the API's {redirectTo} to Keycloak's logout and
 * back (Keycloak asks "Do you want to log out?"); since GP-003 the API ends the SSO session
 * on the back channel and the page lands on KNOTS's own /signed-out. Either way the KNOTS
 * session must be gone.
 *
 * "Sign out" sits in the user menu of the top bar (RD-003), so the menu is opened first.
 * The landing is reported by its path only, and GP-003's result: never the IdP's query
 * (state, nonce).
 */
async function signOut(page, context) {
  const visited = [];
  page.on("framenavigated", (frame) => {
    if (frame === page.mainFrame()) visited.push(frame.url());
  });
  const logout = page.waitForResponse((r) => r.url() === `${PUBLIC}/api/v1/auth/logout`);
  const account = page.getByRole("banner").getByRole("button", { name: /^Account and settings/ });
  if ((await account.count()) > 0 && (await account.getAttribute("aria-expanded")) !== "true") {
    await account.click();
  }
  await page.getByRole("button", { name: "Sign out" }).click();
  check("logout route answers", (await logout).status() === 200);
  const endSession = `${AUTH}/realms/vibesoar/protocol/openid-connect/logout`;
  let back = false;
  for (let i = 0; i < 30 && !back; i += 1) {
    const now = page.url();
    if (now.startsWith(endSession)) {
      const confirm = page.getByRole("button", { name: "Logout" });
      if (await confirm.isVisible().catch(() => false)) await confirm.click();
    }
    const throughKeycloak =
      visited.some((url) => url.startsWith(endSession)) &&
      (now.startsWith(`${PUBLIC}/`) ||
        now.startsWith(`${AUTH}/realms/vibesoar/protocol/openid-connect/auth`));
    back = throughKeycloak || now.startsWith(`${PUBLIC}/signed-out`);
    if (!back) await page.waitForTimeout(1000);
  }
  const landed = new URL(page.url());
  check(
    "sign-out landed back on KNOTS",
    back,
    `${back ? "" : `at ${landed.origin}`}${landed.pathname}${
      landed.searchParams.has("result") ? `?result=${landed.searchParams.get("result")}` : ""
    }`,
  );
  if (!back) {
    await page
      .screenshot({ path: join(process.cwd(), "..", "var", "homelab", "smoke-logout.png") })
      .catch(() => undefined);
  }
  await page.waitForLoadState("networkidle").catch(() => undefined);
  const after = await send(`${PUBLIC}/api/v1/me`, {
    headers: { Cookie: await cookieHeader(context) },
  });
  check("signed out: GET /api/v1/me is 401", after.status === 401, `${after.status}`);
  const left = (await context.cookies(PUBLIC)).find((c) => c.name === SESSION_COOKIE);
  check("session cookie gone", left === undefined);
}

main().catch((error) => {
  console.error(`homelab smoke: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
});
