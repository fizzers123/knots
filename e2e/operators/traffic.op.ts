import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { expect, test, type BrowserContext, type Page } from "@playwright/test";

import { API_URL, WEB_URL } from "../src/env";
import { mainNav, openAllGroups } from "../src/nav";
import { type Json, type JsonObject, list, num, obj, str } from "../src/notebooks";
import {
  ReadGuard,
  decisionsByCandidate,
  decisionsOf,
  REQUEST_DOMAINS,
  trafficRose,
  foreignKinds,
  guardedBrowser,
  hoursOf,
  readablePaths,
  roundFailure,
  roundsFrom,
  shadowLine,
  ticketPaths,
  type ShadowLine,
  type TrafficDay,
} from "../src/readGuard";
import { blocking, dayVerdict, roleState, workRole } from "../src/roles";
import { DEMO_USERS, type DemoUser } from "../src/users";
import { VAR_DIR } from "./files";
import { isLogin, signIn, type Login } from "./session";

/**
 * Read traffic for a shadow window (AN-053). An idle demo host makes few access decisions,
 * so a version in TEST never reaches the decisions its shadow window needs
 * (`VIBESOAR_CONFIG_SHADOW_MIN_DECISIONS`, 1000 outside the e2e stacks). Here every demo
 * person of DEMO_USERS signs in with the operators' `signIn` (it switches on a work role
 * only where the stack's sign-in left none active) and opens what they would read on a
 * working day: every page of their sidebar (their queues, the feed, their reports, their
 * menu pages) and a few work items of each queue. Nothing is clicked that changes anything
 * and no form is submitted; the guard (`../src/readGuard.ts`) fails the run on any request
 * that is not GET or HEAD outside the sign-in and the role activation.
 *
 * Before and after, auditor1 prints what each running shadow evaluation counted (ids,
 * decisions and hours only) and the promotion gate's shadow check of each version in TEST.
 * At the end, auditor1 reads the audit records the round's people wrote since it began:
 * only sign-ins, role activations and reads of sensitive data may be there.
 *
 * A person who reads no page fails the run, unless they have no business role under the
 * active rbac version (`noBusinessRole` in ../src/roles.ts; on rbac version 1, HR's and
 * Legal's case people): they are named ("nothing to read under the active version") and the
 * round goes on (AN-055). A round in which nobody reads a page fails (`roundFailure`).
 *
 *   TRAFFIC_ROUNDS=<n> (1 to 50, default 1), TRAFFIC_TICKETS=<n> work items per queue (3),
 *   TRAFFIC_FLUSH_WAIT_SECONDS=<s> how long to wait for the counts to arrive (360: the API
 *   adds them every VIBESOAR_CONFIG_SHADOW_FLUSH_SECONDS, at most 300)
 *   pnpm --filter @vibesoar/e2e exec playwright test -c operators/playwright.config.ts traffic.op.ts
 *
 * The homelab: `make homelab-traffic ROUNDS=<n>` (scripts/homelab/traffic.sh). Report:
 * var/demo-traffic-report.json (logins, counts, ids and action names only).
 */
const REPORT = resolve(VAR_DIR, "demo-traffic-report.json");
const READER: Login = "auditor1";
const ROUNDS = roundsFrom(process.env["TRAFFIC_ROUNDS"]);
const TICKETS = Math.min(Math.max(Number(process.env["TRAFFIC_TICKETS"] ?? "3") || 3, 1), 10);
/**
 * The API adds the counts every flush interval; the run waits until each candidate's rose.
 * Only the access rules count request decisions (REQUEST_DOMAINS).
 */
const FLUSH_WAIT_MS =
  Math.min(Math.max(Number(process.env["TRAFFIC_FLUSH_WAIT_SECONDS"] ?? "360") || 360, 0), 900) *
  1000;

interface PersonReport {
  login: string;
  roles: string[];
  pages: number;
  workItems: number;
  unreadable: number;
  /**
   * The work role left inactive (an active role conflicts with it): reads with the rest.
   * The sign-in helpers switch the work role on only where it is not on and nothing active
   * conflicts with it (AN-045); on an older stack the person reads with the old default.
   */
  workRoleInactive?: { role: string; conflictsWith: string[] };
  /** AN-055: read no page and has no business role under the active rbac version. */
  nothingToRead?: string;
}

const NOTHING_TO_READ = "nothing to read under the active version";

/** A page of its own, served by route handlers inside this browser: nothing leaves. */
const GUARD_CHECK_SITE = "https://guard-check.invalid";

interface GateLine {
  domain: string;
  version: number;
  passed: boolean;
  refusal: string;
  decisions: number;
  hours: number;
}

function log(line: string): void {
  process.stdout.write(`${line}\n`);
}

test("the guard fails a run that clicks a mutating control", async ({ browser }) => {
  const site = GUARD_CHECK_SITE;
  const guard = new ReadGuard(site);
  const context = await guardedBrowser(browser, guard).newContext();
  try {
    await context.route(`${site}/**`, (route) => {
      if (route.request().method() === "GET") {
        return route.fulfill({
          contentType: "text/html",
          body:
            '<!doctype html><title>Guard check</title><main><button type="button" ' +
            "onclick=\"fetch('/api/v1/tickets/SEC-INC-48213/comments',{method:'POST',body:'{}'})\">" +
            "Comment</button></main>",
        });
      }
      return route.fulfill({ status: 204 });
    });
    const page = await context.newPage();
    await page.goto(`${site}/tickets/SEC-INC-48213`);
    expect(() => {
      guard.assertReadOnly();
    }).not.toThrow();
    const posted = page.waitForRequest((r) => r.method() === "POST");
    await page.getByRole("button", { name: "Comment" }).click();
    await posted;
    expect(() => {
      guard.assertReadOnly();
    }).toThrow(/POST https:\/\/guard-check\.invalid\/api\/v1\/tickets\/SEC-INC-48213\/comments/);
    const samePostWhileSigningIn = new ReadGuard(site);
    await samePostWhileSigningIn.during("sign-in", () => {
      samePostWhileSigningIn.record("POST", `${site}/api/v1/tickets/SEC-INC-48213/comments`);
      return Promise.resolve();
    });
    expect(samePostWhileSigningIn.violations).toHaveLength(1);
  } finally {
    await context.close();
  }
});

test("read traffic for the shadow windows", async ({ browser }) => {
  test.setTimeout((30 + ROUNDS * 30) * 60_000 + FLUSH_WAIT_MS);
  const guard = new ReadGuard([API_URL, WEB_URL]);
  const guarded = guardedBrowser(browser, guard);
  const contexts = new Map<Login, BrowserContext>();
  const people = new Map<string, PersonReport>();
  const skipped: string[] = [];
  const nothingToRead: string[] = [];
  const report: JsonObject = {};
  const write = () => {
    mkdirSync(dirname(REPORT), { recursive: true });
    const body = {
      ...report,
      rounds: ROUNDS,
      people: [...people.values()].map((p) => ({ ...p })),
      skipped,
      nothingToRead,
      requests: guard.requests.length,
      refused: guard.violations.map((v) => `${v.method} ${v.where} (${v.phase})`),
    };
    writeFileSync(REPORT, `${JSON.stringify(body, null, 2)}\n`);
  };

  /** The person's window, signed in again when the session ended (15 min idle, 8 h). */
  const context = async (login: Login): Promise<BrowserContext> => {
    const known = contexts.get(login);
    if (known !== undefined) {
      const me = await read(known, "/me");
      if (me !== null && str(obj(obj(me)["user"])["id"]) === login) return known;
      await known.close();
      contexts.delete(login);
    }
    const fresh = await guard.during("sign-in", () => signIn(guarded, login));
    contexts.set(login, fresh);
    return fresh;
  };

  /** A read with the window's own session; `null` for 401, 403 and 404. */
  const read = async (from: BrowserContext, path: string): Promise<Json | null> => {
    const url = `${API_URL}/api/v1${path}`;
    guard.record("GET", url);
    const response = await from.request.get(url);
    if ([401, 403, 404].includes(response.status())) return null;
    if (!response.ok())
      throw new Error(`GET ${path.split("?")[0] ?? path}: HTTP ${String(response.status())}`);
    return (await response.json()) as Json;
  };

  const shadow = async (): Promise<{ lines: ShadowLine[]; gates: GateLine[] }> => {
    const reader = await context(READER);
    const lines: ShadowLine[] = [];
    const gates: GateLine[] = [];
    const now = Date.now();
    for (const domain of list(await read(reader, "/config/domains")).map(obj)) {
      const inTest = obj(domain["test"]);
      const version = num(inTest["version"]);
      if (version === 0) continue;
      const name = str(domain["domain"]);
      const base = `/config/${name}/versions/${String(version)}`;
      for (const e of list(await read(reader, `${base}/shadow-evaluation`)).map(obj)) {
        const status = str(e["status"]);
        const counts = obj(e["counts"]);
        lines.push({
          domain: name,
          version,
          prodVersion: num(e["prodVersion"]),
          evaluationId: str(e["id"]),
          status,
          decisions: decisionsOf(counts),
          hours: hoursOf(str(e["startedAt"]), status === "running" ? null : str(e["endedAt"]), now),
        });
      }
      const gate = obj(await read(reader, `${base}/promotion-gate`));
      const check = list(gate["checks"])
        .map(obj)
        .find((c) => str(c["name"]) === "shadow");
      if (check !== undefined) {
        gates.push({
          domain: name,
          version,
          passed: check["passed"] === true,
          refusal: str(check["refusal"]),
          decisions: num(check["shadowDecisions"]),
          hours: num(check["shadowHours"]),
        });
      }
    }
    return { lines, gates };
  };

  const print = (label: string, found: { lines: ShadowLine[]; gates: GateLine[] }) => {
    if (found.lines.length === 0) log(`traffic: ${label}: no version is in TEST`);
    for (const line of found.lines) log(shadowLine(label, line));
    for (const g of found.gates) {
      log(
        `traffic: ${label} gate ${g.domain} v${String(g.version)} shadow check: ` +
          `${g.passed ? "passed" : `refused (${g.refusal})`}, ${String(g.decisions)} decisions` +
          ` and ${g.hours.toFixed(1)} h in completed windows`,
      );
    }
  };

  /** The newest audit sequence number now (the auditor's own search included). */
  const auditHead = async (): Promise<number> => {
    const page = obj(await read(await context(READER), "/audit/records?limit=1"));
    return num(obj(list(page["items"])[0])["seq"]);
  };

  /** The actions of `login`'s audit records after `from`, newest first. */
  const actionsSince = async (login: string, from: number): Promise<string[]> => {
    const reader = await context(READER);
    const out: string[] = [];
    let cursor = "";
    for (let pages = 0; pages < 100; pages += 1) {
      const query = `actorId=${encodeURIComponent(login)}&limit=200${cursor === "" ? "" : `&cursor=${encodeURIComponent(cursor)}`}`;
      const page = obj(await read(reader, `/audit/records?${query}`));
      let older = false;
      for (const record of list(page["items"]).map(obj)) {
        if (num(record["seq"]) <= from) {
          older = true;
          break;
        }
        out.push(str(record["action"]));
      }
      cursor = str(page["nextCursor"]);
      if (older || cursor === "") break;
    }
    return out;
  };

  /** Opens `path` like a person following a link, and waits until the page has settled. */
  const visit = async (page: Page, path: string): Promise<boolean> => {
    try {
      const response = await page.goto(path);
      await expect(page.getByRole("main")).toBeVisible({ timeout: 20_000 });
      await page.waitForLoadState("networkidle", { timeout: 10_000 }).catch(() => undefined);
      return response === null || response.ok();
    } catch {
      return false;
    }
  };

  const hrefs = (page: Page, where: "nav" | "main") =>
    (where === "nav" ? mainNav(page) : page.getByRole("main"))
      .getByRole("link")
      .evaluateAll((links) => links.map((a) => a.getAttribute("href") ?? ""));

  const workDay = async (user: DemoUser, login: Login): Promise<TrafficDay> => {
    const window = await context(login);
    const state = await roleState(window.request);
    guard.record("GET", `${API_URL}/api/v1/me`);
    const entry = people.get(user) ?? {
      login: user,
      roles: [],
      pages: 0,
      workItems: 0,
      unreadable: 0,
    };
    entry.roles = [...state.active].sort();
    const work = workRole(state);
    if (work !== undefined && !state.active.includes(work)) {
      entry.workRoleInactive = { role: work, conflictsWith: blocking(state, work) };
      log(
        `traffic: ${user} reads with ${entry.roles.join(", ")}; work role ${work} not active` +
          (entry.workRoleInactive.conflictsWith.length > 0
            ? ` (conflicts with ${entry.workRoleInactive.conflictsWith.join(", ")})`
            : ""),
      );
    }
    people.set(user, entry);
    const pagesBefore = entry.pages;
    const page = await window.newPage();
    try {
      if (!(await visit(page, "/"))) entry.unreadable += 1;
      await expect(mainNav(page)).toBeVisible();
      await openAllGroups(page);
      for (const path of readablePaths(await hrefs(page, "nav"), WEB_URL)) {
        if (!(await visit(page, path))) {
          entry.unreadable += 1;
          continue;
        }
        entry.pages += 1;
        if (!path.startsWith("/queues/")) continue;
        for (const item of ticketPaths(await hrefs(page, "main"), WEB_URL, TICKETS)) {
          if (await visit(page, item)) entry.workItems += 1;
          else entry.unreadable += 1;
        }
      }
    } finally {
      await page.close();
    }
    const day: TrafficDay = { login: user, verdict: dayVerdict(state, entry.pages - pagesBefore) };
    const readNoPageWithABusinessRole = day.verdict === "no_page";
    if (readNoPageWithABusinessRole) throw new Error(`${user} read no page of the sidebar`);
    if (day.verdict === "nothing_to_read") {
      entry.nothingToRead = NOTHING_TO_READ;
      if (!nothingToRead.includes(user)) nothingToRead.push(user);
      log(
        `traffic: ${user}: ${NOTHING_TO_READ} (active roles: ` +
          `${entry.roles.length > 0 ? entry.roles.join(", ") : "none"})`,
      );
    }
    return day;
  };

  try {
    const before = await shadow();
    print("before", before);
    report["before"] = {
      evaluations: before.lines.map((l) => ({ ...l })),
      gates: before.gates.map((g) => ({ ...g })),
    };
    const start = await auditHead();

    for (let round = 1; round <= ROUNDS; round += 1) {
      const began = Date.now();
      const days: TrafficDay[] = [];
      for (const user of DEMO_USERS) {
        if (!isLogin(user)) {
          if (!skipped.includes(user)) skipped.push(user);
          continue;
        }
        days.push(await workDay(user, user));
        guard.assertReadOnly();
      }
      const failure = roundFailure(days);
      if (failure !== null) throw new Error(`round ${String(round)}: ${failure}`);
      const seconds = Math.round((Date.now() - began) / 1000);
      log(
        `traffic: round ${String(round)} of ${String(ROUNDS)} read by ` +
          `${String(days.filter((d) => d.verdict === "read").length)} of ${String(days.length)} people in ${String(seconds)} s`,
      );
    }
    if (skipped.length > 0) {
      log(`traffic: not signed in (no operator login): ${skipped.join(", ")}`);
    }
    if (nothingToRead.length > 0) {
      log(`traffic: ${NOTHING_TO_READ}: ${nothingToRead.join(", ")}`);
    }

    const was = decisionsByCandidate(before.lines);
    const requestDecisionsCount = before.lines.some((l) => REQUEST_DOMAINS.includes(l.domain));
    let after = await shadow();
    const until = Date.now() + FLUSH_WAIT_MS;
    while (requestDecisionsCount && !trafficRose(before.lines, after.lines) && Date.now() < until) {
      await new Promise((done) => setTimeout(done, 15_000));
      after = await shadow();
    }
    print("after", after);
    report["after"] = {
      evaluations: after.lines.map((l) => ({ ...l })),
      gates: after.gates.map((g) => ({ ...g })),
    };
    for (const [key, n] of decisionsByCandidate(after.lines)) {
      log(`traffic: ${key}: ${String(n - (was.get(key) ?? 0))} decisions more`);
    }

    const otherThanSignInsAndReadsSinceStart: Record<string, Record<string, number>> = {};
    for (const user of people.keys()) {
      const kinds = foreignKinds(await actionsSince(user, start));
      if (Object.keys(kinds).length > 0) otherThanSignInsAndReadsSinceStart[user] = kinds;
    }
    report["auditFrom"] = start;
    report["foreignAuditKinds"] = otherThanSignInsAndReadsSinceStart;
    guard.assertReadOnly();
    if (Object.keys(otherThanSignInsAndReadsSinceStart).length > 0) {
      throw new Error(
        `audit records other than sign-ins and reads: ${JSON.stringify(otherThanSignInsAndReadsSinceStart)}`,
      );
    }
    if (requestDecisionsCount && !trafficRose(before.lines, after.lines)) {
      throw new Error(
        `the decision counts did not rise within ${String(FLUSH_WAIT_MS / 1000)} s ` +
          "(VIBESOAR_CONFIG_SHADOW_FLUSH_SECONDS; TRAFFIC_FLUSH_WAIT_SECONDS)",
      );
    }
    log(`traffic: ${String(guard.requests.length)} requests, all reads`);
  } finally {
    write();
    for (const window of contexts.values()) await window.close();
  }
});
