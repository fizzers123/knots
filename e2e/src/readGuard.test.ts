import type { Browser, BrowserContext, BrowserContextOptions } from "@playwright/test";
import { describe, expect, it } from "vitest";

import {
  ReadGuard,
  allowed,
  decisionsByCandidate,
  decisionsOf,
  trafficRose,
  foreignKinds,
  guardedBrowser,
  hoursOf,
  readKind,
  readablePaths,
  roundFailure,
  roundsFrom,
  shadowLine,
  ticketPaths,
  type RequestLike,
  type Watchable,
} from "./readGuard";

/**
 * AN-053: the read-only guard of the homelab traffic. A deliberate POST from a page fails
 * the run in every phase but the sign-in's own requests; the browser's windows are watched
 * before their first request.
 */
const API = "https://knots.example";
const WEB = "https://knots.example";
const IDP = "https://auth.knots.example";

/** A browser context that hands its requests to the listeners, like Playwright's. */
class FakeContext implements Watchable {
  private readonly listeners: ((request: RequestLike) => void)[] = [];
  options: BrowserContextOptions | undefined;

  on(_event: "request", listener: (request: RequestLike) => void): this {
    this.listeners.push(listener);
    return this;
  }

  send(method: string, url: string): void {
    for (const listener of this.listeners) listener({ method: () => method, url: () => url });
  }
}

describe("allowed", () => {
  it("lets GET and HEAD through in every phase", () => {
    for (const phase of ["read", "sign-in"] as const) {
      expect(allowed("GET", `${API}/api/v1/tickets/SEC-INC-48213`, phase, API)).toBe(true);
      expect(allowed("head", `${API}/api/v1/me`, phase, API)).toBe(true);
    }
  });

  it("refuses every other method while reading, the sign-in's own included", () => {
    for (const method of ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"]) {
      expect(allowed(method, `${API}/api/v1/tickets/SEC-INC-48213/comments`, "read", API)).toBe(
        false,
      );
    }
    expect(allowed("POST", `${IDP}/realms/vibesoar/login-actions/authenticate`, "read", API)).toBe(
      false,
    );
    expect(allowed("POST", `${API}/api/v1/me/roles`, "read", API)).toBe(false);
  });

  it("takes the role activation on the web app's origin too, where it proxies the API", () => {
    const web = "http://127.0.0.1:21473";
    const app = [`${API}`, web];
    expect(allowed("POST", `${web}/api/v1/me/roles`, "sign-in", app)).toBe(true);
    expect(allowed("POST", `${web}/api/v1/me/roles`, "read", app)).toBe(false);
    expect(allowed("POST", `${web}/api/v1/me/roles`, "sign-in", API)).toBe(false);
    expect(allowed("POST", "http://127.0.0.1:9999/api/v1/me/roles", "sign-in", app)).toBe(false);
    expect(allowed("POST", `${web}/api/v1/tickets/SEC-INC-48213/comments`, "sign-in", app)).toBe(
      false,
    );
  });

  it("allows only the identity provider's forms and the role activation while signing in", () => {
    expect(
      allowed("POST", `${IDP}/realms/vibesoar/login-actions/authenticate?x=1`, "sign-in", API),
    ).toBe(true);
    expect(allowed("POST", `${API}/api/v1/me/roles`, "sign-in", API)).toBe(true);
    expect(allowed("POST", `${API}/api/v1/me/roles?x=1`, "sign-in", API)).toBe(true);
  });

  it("refuses the role ending, another origin's /me/roles and a comment while signing in", () => {
    expect(allowed("DELETE", `${API}/api/v1/me/roles/soc_lead`, "sign-in", API)).toBe(false);
    expect(allowed("POST", `https://other.example/api/v1/me/roles`, "sign-in", API)).toBe(false);
    expect(allowed("POST", `${API}/api/v1/tickets/SEC-INC-48213/comments`, "sign-in", API)).toBe(
      false,
    );
    expect(
      allowed("PUT", `${IDP}/realms/vibesoar/login-actions/authenticate`, "sign-in", API),
    ).toBe(false);
    expect(allowed("POST", `${IDP}/realms/master/login-actions/authenticate`, "sign-in", API)).toBe(
      false,
    );
  });
});

describe("ReadGuard", () => {
  it("fails a run with a deliberate POST, naming it without its query", () => {
    const guard = new ReadGuard(API);
    const context = new FakeContext();
    guard.watch(context);
    context.send("GET", `${WEB}/queues/mine`);
    context.send("POST", `${API}/api/v1/tickets/SEC-INC-48213/comments?draft=secret-term`);
    expect(guard.requests).toHaveLength(2);
    expect(guard.violations).toEqual([
      {
        method: "POST",
        where: `${API}/api/v1/tickets/SEC-INC-48213/comments`,
        phase: "read",
      },
    ]);
    expect(() => {
      guard.assertReadOnly();
    }).toThrow(/POST https:\/\/knots\.example\/api\/v1\/tickets\/SEC-INC-48213\/comments \(read\)/);
    expect(() => {
      guard.assertReadOnly();
    }).not.toThrow(/secret-term/);
  });

  it("passes a run of reads only, and the sign-in's own posts during the sign-in, a context watched twice counted once", async () => {
    const guard = new ReadGuard(API);
    const context = new FakeContext();
    guard.watch(context);
    guard.watch(context);
    await guard.during("sign-in", () => {
      context.send("GET", `${API}/api/v1/auth/login?returnTo=%2F`);
      context.send("POST", `${IDP}/realms/vibesoar/login-actions/authenticate`);
      context.send("POST", `${API}/api/v1/me/roles`);
      return Promise.resolve();
    });
    expect(guard.phase).toBe("read");
    context.send("GET", `${WEB}/tickets/SEC-INC-48213`);
    guard.record("GET", `${API}/api/v1/config/domains`);
    expect(guard.requests).toHaveLength(5);
    expect(() => {
      guard.assertReadOnly();
    }).not.toThrow();
  });

  it("is back in the read phase after a failed sign-in", async () => {
    const guard = new ReadGuard(API);
    await expect(
      guard.during("sign-in", () => Promise.reject(new Error("refused"))),
    ).rejects.toThrow("refused");
    expect(guard.phase).toBe("read");
  });

  it("counts a request the operator makes itself", () => {
    const guard = new ReadGuard(API);
    guard.record("DELETE", `${API}/api/v1/me/roles/soc_lead`);
    expect(() => {
      guard.assertReadOnly();
    }).toThrow(/DELETE/);
  });
});

describe("guardedBrowser", () => {
  it("watches every new window before handing it out, with service workers blocked", async () => {
    const made: FakeContext[] = [];
    const fake = {
      newContext: (options?: BrowserContextOptions) => {
        const context = new FakeContext();
        context.options = options;
        made.push(context);
        return Promise.resolve(context as unknown as BrowserContext);
      },
      version: () => "fake",
    };
    const guard = new ReadGuard(API);
    const browser = guardedBrowser(fake as unknown as Browser, guard);
    await browser.newContext({ locale: "en-US" });
    expect(made[0]?.options).toEqual({ locale: "en-US", serviceWorkers: "block" });
    made[0]?.send("POST", `${API}/api/v1/approvals/x/decision`);
    expect(guard.violations).toHaveLength(1);
    expect(browser.version()).toBe("fake");
    await expect(browser.newPage()).rejects.toThrow(/newContext/);
  });
});

describe("what a round reads", () => {
  it("opens the app's own pages once, never the API or the sign-out", () => {
    expect(
      readablePaths(
        [
          "/queues/mine",
          `${WEB}/queues/soc-l2`,
          "/queues/mine",
          "/reports?range=7d",
          "https://elsewhere.example/queues/mine",
          "/api/v1/audit/export",
          "/sign-out",
          "/auth/logout",
        ],
        WEB,
      ),
    ).toEqual(["/queues/mine", "/queues/soc-l2", "/reports?range=7d"]);
  });

  it("opens at most a few tickets of a page", () => {
    expect(
      ticketPaths(
        [
          "/tickets/SEC-INC-48213",
          "/tickets/SEC-INC-48213",
          "/tickets/FW-REQ-31402",
          "/tickets/SEC-INC-48213/activity",
          "/tickets/ACC-REQ-48230",
          "/tickets/SVC-REQ-48231",
        ],
        WEB,
        3,
      ),
    ).toEqual(["/tickets/SEC-INC-48213", "/tickets/FW-REQ-31402", "/tickets/ACC-REQ-48230"]);
  });
});

describe("the audit check", () => {
  it("allows sign-ins, role activations and reads of sensitive data only", () => {
    for (const action of [
      "auth.login_succeeded",
      "auth.step_up_succeeded",
      "auth.session_expired",
      "role.activated",
      "ticket.read",
      "activity.read",
      "config.read",
      "insider.case_read",
      "audit_log.searched",
      "audit_log.verified",
    ]) {
      expect(readKind(action)).toBe(true);
    }
    for (const action of [
      "ticket.created",
      "ticket.updated",
      "comment.added",
      "approval.decided",
      "role.deactivated",
      "auth.login_rejected",
      "auth.logout",
      "access_session.requested",
      "breach_register.exported",
      "audit_log.exported",
    ]) {
      expect(readKind(action)).toBe(false);
    }
  });

  it("counts what is not allowed", () => {
    expect(
      foreignKinds(["ticket.read", "ticket.created", "ticket.created", "role.deactivated"]),
    ).toEqual({ "ticket.created": 2, "role.deactivated": 1 });
  });
});

describe("the counts", () => {
  it("adds same, newly allowed and newly denied (the API sends no decisions field)", () => {
    expect(decisionsOf({ same: 250, newlyAllowed: 3, newlyDenied: 5 })).toBe(258);
    expect(decisionsOf({ same: 7 })).toBe(7);
    expect(decisionsOf({ decisions: 99 })).toBe(0);
    expect(decisionsOf({ same: -1, newlyAllowed: "3", newlyDenied: 1.5 })).toBe(0);
  });

  it("prints ids, decisions and hours only", () => {
    const line = shadowLine("before", {
      domain: "rbac",
      version: 2,
      prodVersion: 1,
      evaluationId: "0b0c2a54-1111-4222-8333-944455556666",
      status: "running",
      decisions: 193,
      hours: 27.04,
    });
    expect(line).toBe(
      "traffic: before rbac v2 against v1 evaluation 0b0c2a54-1111-4222-8333-944455556666 " +
        "running: 193 decisions, 27.0 h",
    );
  });

  it("measures hours to the end, or to now while it runs", () => {
    const start = "2026-11-19T21:39:00Z";
    expect(hoursOf(start, "2026-11-20T21:39:00Z", 0)).toBe(24);
    expect(hoursOf(start, null, Date.parse("2026-11-20T00:39:00Z"))).toBe(3);
    expect(hoursOf("not a time", null, 0)).toBe(0);
  });

  it("adds a window that closed and the one that opened after it", () => {
    const base = { domain: "rbac", version: 2, prodVersion: 1, hours: 1 };
    const sums = decisionsByCandidate([
      { ...base, evaluationId: "a", status: "completed", decisions: 1000 },
      { ...base, evaluationId: "b", status: "running", decisions: 40 },
      { ...base, version: 3, evaluationId: "c", status: "running", decisions: 7 },
    ]);
    expect([...sums]).toEqual([
      ["rbac v2", 1040],
      ["rbac v3", 7],
    ]);
  });

  it("asks only the request domains to rise (detection is the worker's)", () => {
    const line = (domain: string, id: string, status: string, decisions: number) => ({
      domain,
      version: 2,
      prodVersion: 1,
      evaluationId: id,
      status,
      decisions,
      hours: 1,
    });
    const before = [line("rbac", "a", "running", 1), line("detection", "d", "running", 54)];
    const rbacWindowRolledOverDetectionStayed = [
      line("rbac", "b", "running", 253),
      line("rbac", "a", "completed", 3),
      line("detection", "d", "running", 54),
    ];
    expect(trafficRose(before, rbacWindowRolledOverDetectionStayed)).toBe(true);
    expect(
      trafficRose(before, [
        line("rbac", "a", "running", 1),
        ...rbacWindowRolledOverDetectionStayed.slice(2),
      ]),
    ).toBe(false);
    const detectionAloneRose = [
      line("rbac", "a", "running", 1),
      line("detection", "d", "running", 99),
    ];
    expect(trafficRose(before, detectionAloneRose)).toBe(false);
    expect(trafficRose([line("detection", "d", "running", 54)], [])).toBe(false);
  });

  it("takes 1 to 50 rounds", () => {
    expect(roundsFrom(undefined)).toBe(1);
    expect(roundsFrom("")).toBe(1);
    expect(roundsFrom("12")).toBe(12);
    for (const bad of ["0", "51", "-1", "2.5", "1e1", "two", " 3"]) {
      expect(() => roundsFrom(bad)).toThrow(/1 to 50/);
    }
  });
});

describe("roundFailure goes on past a person with nothing to read under the active version (AN-055)", () => {
  it("passes a round with readers and people who had nothing to read", () => {
    expect(
      roundFailure([
        { login: "rkeller", verdict: "read" },
        { login: "hbaer", verdict: "nothing_to_read" },
        { login: "ylang", verdict: "nothing_to_read" },
      ]),
    ).toBeNull();
  });

  it("fails on a person with a business role who read no page, named", () => {
    expect(
      roundFailure([
        { login: "hbaer", verdict: "nothing_to_read" },
        { login: "rkeller", verdict: "no_page" },
        { login: "avogel", verdict: "read" },
      ]),
    ).toBe("rkeller read no page of the sidebar");
  });

  it("fails a round in which nobody read a page", () => {
    expect(
      roundFailure([
        { login: "hbaer", verdict: "nothing_to_read" },
        { login: "mkessler", verdict: "nothing_to_read" },
      ]),
    ).toBe("nobody read a page in this round");
    expect(roundFailure([])).toBe("nobody read a page in this round");
  });
});
