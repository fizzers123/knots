import type { Browser, BrowserContext, BrowserContextOptions } from "@playwright/test";

import type { DayVerdict } from "./roles";

/**
 * The read-only guard of the homelab traffic (AN-053, e2e/operators/traffic.op.ts). Every
 * request a guarded browser window makes is logged from the browser itself
 * (`context.on("request")`, attached before the window's first request), and a run fails if
 * any of them is not GET or HEAD. Two phases allow more, each only for its own requests:
 *
 * - `sign-in`, while the operators' `signIn` runs: the identity provider's form posts
 *   (`POST /realms/vibesoar/login-actions/...`, password, one-time code, step-up) and the
 *   role activation (`POST /api/v1/me/roles`, with its step-up);
 * - `read`, everything after: GET and HEAD only.
 *
 * Nothing the web app sends on a read-only page is ever allowed: such a request fails the
 * run and is named (method, origin and path, never the query or a body). The guard also
 * keeps the reads the operator makes itself through a window's API context (`record`),
 * which the browser's log does not show.
 */
export type GuardPhase = "sign-in" | "read";

export interface SeenRequest {
  method: string;
  /** Origin and path only: the query may hold search terms. */
  where: string;
  phase: GuardPhase;
}

/** What `context.on("request")` hands over (Playwright's `Request`). */
export interface RequestLike {
  method(): string;
  url(): string;
}

/** A browser context as far as the guard needs it. */
export interface Watchable {
  on(event: "request", listener: (request: RequestLike) => void): unknown;
}

const READ_METHODS: readonly string[] = ["GET", "HEAD"];
const IDP_FORM = /^\/realms\/vibesoar\/login-actions\//;
const ROLE_ACTIVATION = "/api/v1/me/roles";

/** Origin and path of a URL, without its query and fragment. */
export function where(url: string): string {
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "data:" || parsed.protocol === "blob:") return `${parsed.protocol}`;
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return "(not a URL)";
  }
}

/**
 * Whether one request is allowed in `phase`. `app` names the app's origins (the API's and
 * the web app's, which proxies the API on some stacks): a role activation counts only
 * there.
 */
export function allowed(
  method: string,
  url: string,
  phase: GuardPhase,
  app: string | readonly string[],
): boolean {
  const verb = method.toUpperCase();
  if (READ_METHODS.includes(verb)) return true;
  if (phase !== "sign-in" || verb !== "POST") return false;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (IDP_FORM.test(parsed.pathname)) return true;
  const origins = (typeof app === "string" ? [app] : app).map((u) => new URL(u).origin);
  return origins.includes(parsed.origin) && parsed.pathname === ROLE_ACTIVATION;
}

export class ReadGuard {
  private current: GuardPhase = "read";
  private readonly log: SeenRequest[] = [];
  private readonly refused: SeenRequest[] = [];
  private readonly watched = new WeakSet<object>();

  /** `app`: the app's origins (the API and the web app), see `allowed`. */
  constructor(private readonly app: string | readonly string[]) {}

  get phase(): GuardPhase {
    return this.current;
  }

  /** Every request seen so far, in order. */
  get requests(): readonly SeenRequest[] {
    return this.log;
  }

  /** The requests the guard refused. */
  get violations(): readonly SeenRequest[] {
    return this.refused;
  }

  /** Logs every request of `context` from now on (once per context). */
  watch(context: Watchable): void {
    if (this.watched.has(context)) return;
    this.watched.add(context);
    context.on("request", (request) => {
      this.see(request.method(), request.url());
    });
  }

  /** A request the operator makes itself through a window's API context. */
  record(method: string, url: string): void {
    this.see(method, url);
  }

  private see(method: string, url: string): void {
    const seen = { method: method.toUpperCase(), where: where(url), phase: this.current };
    this.log.push(seen);
    if (!allowed(method, url, this.current, this.app)) this.refused.push(seen);
  }

  /** Runs `work` in `phase`, then back in the phase before, whatever happens. */
  async during<T>(phase: GuardPhase, work: () => Promise<T>): Promise<T> {
    const before = this.current;
    this.current = phase;
    try {
      return await work();
    } finally {
      this.current = before;
    }
  }

  /** Throws naming every refused request (method and path), else nothing. */
  assertReadOnly(): void {
    if (this.refused.length === 0) return;
    const named = this.refused.map((r) => `${r.method} ${r.where} (${r.phase})`);
    const unique = [...new Set(named)];
    throw new Error(
      `the read-only guard refused ${String(this.refused.length)} request(s): ${unique.join("; ")}`,
    );
  }
}

type NewContext = (options?: BrowserContextOptions) => Promise<BrowserContext>;

/**
 * `browser` whose new windows are watched by `guard` before their first request, with
 * service workers blocked (every request then goes through the window's own log).
 * `newPage` is refused: a page without a context of its own would escape nothing, but the
 * operators never use it, so it is not offered.
 */
export function guardedBrowser(browser: Browser, guard: ReadGuard): Browser {
  const newContext: NewContext = async (options) => {
    const context = await browser.newContext({ ...options, serviceWorkers: "block" });
    guard.watch(context);
    return context;
  };
  return new Proxy(browser, {
    get(target, property) {
      if (property === "newContext") return newContext;
      if (property === "newPage") {
        return () => Promise.reject(new Error("the guarded browser opens windows with newContext"));
      }
      const value: unknown = Reflect.get(target, property, target);
      return typeof value === "function" ? (value as () => unknown).bind(target) : value;
    },
  });
}

/**
 * The paths of the sidebar links worth opening: same origin as the web app, a page of the
 * app (not the API, not the sign-out), each once, in order.
 */
export function readablePaths(hrefs: readonly string[], webUrl: string): string[] {
  const origin = new URL(webUrl).origin;
  const out: string[] = [];
  for (const href of hrefs) {
    let url: URL;
    try {
      url = new URL(href, webUrl);
    } catch {
      continue;
    }
    if (url.origin !== origin) continue;
    const path = `${url.pathname}${url.search}`;
    if (url.pathname.startsWith("/api/") || /sign-?out|logout/i.test(url.pathname)) continue;
    if (!out.includes(path)) out.push(path);
  }
  return out;
}

/** Ticket ids linked from a page (`/tickets/<id>`), each once, at most `max`. */
export function ticketPaths(hrefs: readonly string[], webUrl: string, max: number): string[] {
  const origin = new URL(webUrl).origin;
  const out: string[] = [];
  for (const href of hrefs) {
    let url: URL;
    try {
      url = new URL(href, webUrl);
    } catch {
      continue;
    }
    if (url.origin !== origin || !/^\/tickets\/[A-Z]+-[A-Z]+-[0-9]+$/.test(url.pathname)) continue;
    if (!out.includes(url.pathname)) out.push(url.pathname);
    if (out.length >= max) break;
  }
  return out;
}

/**
 * Sign-ins and role activations: the only writes a round may cause. `auth.session_expired`
 * is the sign-in's too: a cached session that idled out (15 min) is recorded as expired
 * when the operator finds it at the next sign-in, and the person signs in again.
 */
const SIGN_IN_KINDS: readonly string[] = [
  "auth.login_succeeded",
  "auth.step_up_succeeded",
  "auth.session_expired",
  "role.activated",
];

/**
 * The audit log's own reads (`record_read` of `audit_log`): its search, and the chain
 * check the auditor's audit page runs when it opens.
 */
const AUDIT_LOG_OWN_READS: readonly string[] = ["audit_log.searched", "audit_log.verified"];

/**
 * Whether an audit record of a round's person is of an allowed kind: a sign-in, a role
 * activation, or a read of sensitive data (`<resource>.read`, `..._read`, the audit log's
 * own `searched` and `verified`). Everything else (a ticket, a comment, an approval, a role ended, a
 * refused sign-in) is not.
 */
export function readKind(action: string): boolean {
  if (SIGN_IN_KINDS.includes(action)) return true;
  if (/(^|[._])read$/.test(action)) return true;
  return AUDIT_LOG_OWN_READS.includes(action);
}

/** The actions of `records` that are not of an allowed kind, with their counts. */
export function foreignKinds(actions: readonly string[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const action of actions) {
    if (!readKind(action)) out[action] = (out[action] ?? 0) + 1;
  }
  return out;
}

export interface ShadowLine {
  domain: string;
  version: number;
  prodVersion: number;
  evaluationId: string;
  status: string;
  decisions: number;
  hours: number;
}

/**
 * The decisions of a `ShadowCounts` as the API sends it: `same`, `newlyAllowed` and
 * `newlyDenied` (the contract's `decisions` is a property and not part of the JSON).
 */
export function decisionsOf(counts: Readonly<Record<string, unknown>>): number {
  let total = 0;
  for (const key of ["same", "newlyAllowed", "newlyDenied"]) {
    const n = counts[key];
    if (typeof n === "number" && Number.isInteger(n) && n >= 0) total += n;
  }
  return total;
}

/** One line per evaluation: ids, the count and the hours, nothing else. */
export function shadowLine(label: string, s: ShadowLine): string {
  return (
    `traffic: ${label} ${s.domain} v${String(s.version)} against v${String(s.prodVersion)}` +
    ` evaluation ${s.evaluationId} ${s.status}: ${String(s.decisions)} decisions,` +
    ` ${s.hours.toFixed(1)} h`
  );
}

/** Hours from `startedAt` to `endedAt`, or to `now` while it runs. */
export function hoursOf(startedAt: string, endedAt: string | null, now: number): number {
  const start = Date.parse(startedAt);
  const end = endedAt === null ? now : Date.parse(endedAt);
  if (Number.isNaN(start) || Number.isNaN(end)) return 0;
  return Math.max(0, (end - start) / 3_600_000);
}

/**
 * Decisions counted per candidate (domain and version) over the evaluations of `lines`:
 * a window that closed during the round and the one that opened after it both count.
 */
export function decisionsByCandidate(lines: readonly ShadowLine[]): Map<string, number> {
  const out = new Map<string, number>();
  for (const s of lines) {
    const key = `${s.domain} v${String(s.version)}`;
    out.set(key, (out.get(key) ?? 0) + s.decisions);
  }
  return out;
}

/**
 * The domains whose shadow windows count the API's request decisions: the access rules.
 * The others are filled elsewhere (detection: the worker's suppressions sweep,
 * `config_runtime/core/loader.py` `_refresh_candidate`), so read traffic does not move them.
 */
export const REQUEST_DOMAINS: readonly string[] = ["rbac"];

/**
 * Whether every candidate of a request domain that ran before counted more after
 * (`false` when none ran: there is nothing the traffic could have raised).
 */
export function trafficRose(before: readonly ShadowLine[], after: readonly ShadowLine[]): boolean {
  const ours = (lines: readonly ShadowLine[]) =>
    decisionsByCandidate(lines.filter((l) => REQUEST_DOMAINS.includes(l.domain)));
  const was = ours(before);
  const now = ours(after);
  return was.size > 0 && [...was].every(([key, n]) => (now.get(key) ?? 0) > n);
}

/** One person's working day of a traffic round (`dayVerdict` in `./roles`). */
export interface TrafficDay {
  login: string;
  verdict: DayVerdict;
}

/**
 * AN-055: why a traffic round fails, or `null`. A person with a business role who read no
 * page of the sidebar fails it (the first one, by name), and so does a round in which
 * nobody read a page, even when every person in it had nothing to read under the active
 * version. People with nothing to read are named by the run, not failed.
 */
export function roundFailure(days: readonly TrafficDay[]): string | null {
  const blind = days.find((d) => d.verdict === "no_page");
  if (blind !== undefined) return `${blind.login} read no page of the sidebar`;
  if (!days.some((d) => d.verdict === "read")) return "nobody read a page in this round";
  return null;
}

/** `TRAFFIC_ROUNDS`: a whole number from 1 to 50 (default 1). */
export function roundsFrom(value: string | undefined): number {
  if (value === undefined || value === "") return 1;
  if (!/^[0-9]+$/.test(value))
    throw new Error("TRAFFIC_ROUNDS must be a whole number from 1 to 50");
  const n = Number(value);
  if (n < 1 || n > 50) throw new Error("TRAFFIC_ROUNDS must be a whole number from 1 to 50");
  return n;
}
