import { describe, expect, it } from "vitest";

import {
  APPROVER,
  AT_THE_CAP,
  CASE_CAP_DAYS,
  EXTENSION_DAYS,
  KEPT_WORKABLE,
  REQUESTER,
  WORKABLE_AHEAD_DAYS,
  keepInsiderCasesWorkable,
  planReview,
  type CaseReview,
  type ReviewDriver,
} from "./insiderReviews";

const DAY_MS = 86_400_000;
const OPENED = new Date("2026-10-28T10:00:00Z");
const SEEDED_REVIEW = new Date(OPENED.getTime() + 30 * DAY_MS);

function days(from: Date, n: number): Date {
  return new Date(from.getTime() + n * DAY_MS);
}

interface Extension {
  id: string;
  requestedBy: string;
  days: number;
  status: "requested" | "approved";
  approvedBy: string | null;
}

interface FakeCase {
  state: string;
  openedAt: Date;
  reviewAt: Date;
  extensions: Extension[];
}

/**
 * The product's rules of an extension (ADR 0029 IR6, `insider_cases.service`): the owning
 * team asks, Legal decides and never the requester, each by at most the review period, and
 * the review date never past 365 days after the opening.
 */
class FakeProduct implements ReviewDriver {
  readonly cases = new Map<string, FakeCase>();
  readonly calls: string[] = [];
  private next = 0;

  constructor(
    private readonly readable = true,
    seeded: Partial<FakeCase> = {},
  ) {
    for (const kept of KEPT_WORKABLE) {
      this.cases.set(kept.caseId, {
        state: "investigating",
        openedAt: OPENED,
        reviewAt: SEEDED_REVIEW,
        extensions: [],
        ...seeded,
      });
    }
  }

  private found(caseId: string): FakeCase {
    const c = this.cases.get(caseId);
    if (c === undefined) throw new Error(`no case ${caseId}`);
    return c;
  }

  read(login: string, caseId: string): Promise<CaseReview | null> {
    this.calls.push(`read ${login} ${caseId}`);
    if (!this.readable) return Promise.resolve(null);
    const c = this.found(caseId);
    return Promise.resolve({
      caseId,
      state: c.state,
      openedAt: c.openedAt,
      reviewAt: c.reviewAt,
      pending: c.extensions
        .filter((e) => e.status === "requested")
        .map((e) => ({ id: e.id, requestedBy: e.requestedBy, days: e.days })),
    });
  }

  request(login: string, caseId: string, n: number, reason: string): Promise<string> {
    this.calls.push(`request ${login} ${caseId} ${String(n)}`);
    if (login !== REQUESTER) throw new Error("only the owning team asks");
    if (n < 1 || n > EXTENSION_DAYS) throw new Error("extension_too_long");
    if (reason.trim().length < 20) throw new Error("reason too short");
    const c = this.found(caseId);
    if (days(c.reviewAt, n).getTime() > days(c.openedAt, CASE_CAP_DAYS).getTime()) {
      throw new Error("case_too_long");
    }
    this.next += 1;
    const id = `ext-${String(this.next)}`;
    c.extensions.push({ id, requestedBy: login, days: n, status: "requested", approvedBy: null });
    return Promise.resolve(id);
  }

  approve(login: string, caseId: string, extensionId: string, note: string): Promise<void> {
    this.calls.push(`approve ${login} ${caseId} ${extensionId}`);
    const c = this.found(caseId);
    const e = c.extensions.find((x) => x.id === extensionId);
    if (e === undefined || e.status !== "requested") throw new Error("request_decided");
    if (login === e.requestedBy) throw new Error("self_approval");
    if (login !== APPROVER) throw new Error("not_eligible_approver");
    if (note.trim() === "" || note.includes("\n")) throw new Error("note is not one line");
    e.status = "approved";
    e.approvedBy = login;
    c.reviewAt = days(c.reviewAt, e.days);
    return Promise.resolve();
  }

  approved(caseId: string): Extension[] {
    return this.found(caseId).extensions.filter((e) => e.status === "approved");
  }
}

function requests(product: FakeProduct): string[] {
  return product.calls.filter((c) => c.startsWith("request"));
}

describe("planReview", () => {
  const review = (reviewAt: Date): CaseReview => ({
    caseId: "SEC-ITP-48203",
    state: "investigating",
    openedAt: OPENED,
    reviewAt,
    pending: [],
  });

  it("asks for nothing while the review date is a week or more ahead", () => {
    const now = days(SEEDED_REVIEW, -WORKABLE_AHEAD_DAYS);
    expect(planReview(review(SEEDED_REVIEW), now)).toEqual({ kind: "workable" });
  });

  it("asks for the days the product allows per request once the week ahead is reached", () => {
    const now = days(SEEDED_REVIEW, -WORKABLE_AHEAD_DAYS + 1);
    expect(planReview(review(SEEDED_REVIEW), now)).toEqual({
      kind: "extend",
      days: EXTENSION_DAYS,
    });
  });

  it("shortens the last request to the 365-day ceiling", () => {
    const reviewAt = days(OPENED, CASE_CAP_DAYS - 5);
    expect(planReview(review(reviewAt), days(reviewAt, -6))).toEqual({ kind: "extend", days: 5 });
  });

  it("is blocked when even the ceiling is less than a week ahead", () => {
    const now = days(OPENED, CASE_CAP_DAYS - WORKABLE_AHEAD_DAYS + 1);
    expect(planReview(review(days(OPENED, 300)), now)).toEqual({
      kind: "blocked",
      reason: AT_THE_CAP,
    });
  });

  it("leaves a closed case alone", () => {
    expect(planReview({ ...review(SEEDED_REVIEW), state: "closed" }, days(OPENED, 200))).toEqual({
      kind: "closed",
    });
  });
});

describe("keepInsiderCasesWorkable", () => {
  it("asks for no extension while the cases are workable", async () => {
    const product = new FakeProduct();
    const now = days(OPENED, 1);
    const results = await keepInsiderCasesWorkable(product, { rulesInProd: true, now: () => now });
    expect(requests(product)).toEqual([]);
    expect(results.map((r) => [r.caseId, r.status, r.extended])).toEqual(
      KEPT_WORKABLE.map((k) => [k.caseId, "skipped", 0]),
    );
  });

  it.each([
    { label: "on the seeded review date", at: 30, expected: 1 },
    { label: "two months after the opening", at: 60, expected: 2 },
    { label: "half a year after the opening", at: 182, expected: 6 },
    { label: "eleven months after the opening", at: 340, expected: 11 },
  ])(
    "extends an overdue case $label with the fewest four-eyes extensions ($expected)",
    async ({ at, expected }) => {
      const product = new FakeProduct();
      const now = days(OPENED, at);
      const results = await keepInsiderCasesWorkable(product, {
        rulesInProd: true,
        now: () => now,
      });
      for (const kept of KEPT_WORKABLE) {
        const approved = product.approved(kept.caseId);
        expect(approved).toHaveLength(expected);
        for (const e of approved) {
          expect(e.requestedBy).toBe(REQUESTER);
          expect(e.approvedBy).toBe(APPROVER);
          expect(e.approvedBy).not.toBe(e.requestedBy);
        }
        const reviewAt = product.cases.get(kept.caseId)?.reviewAt ?? new Date(0);
        expect(reviewAt.getTime()).toBeGreaterThanOrEqual(days(now, WORKABLE_AHEAD_DAYS).getTime());
        expect(reviewAt.getTime()).toBeLessThanOrEqual(days(OPENED, CASE_CAP_DAYS).getTime());
      }
      expect(results.map((r) => [r.status, r.extended])).toEqual(
        KEPT_WORKABLE.map(() => ["done", expected]),
      );
    },
  );

  it("needs the shortened last request to reach the ceiling a year after the opening", async () => {
    const product = new FakeProduct();
    const now = days(OPENED, CASE_CAP_DAYS - WORKABLE_AHEAD_DAYS);
    await keepInsiderCasesWorkable(product, { rulesInProd: true, now: () => now });
    for (const kept of KEPT_WORKABLE) {
      expect(product.approved(kept.caseId).map((e) => e.days)).toEqual([
        ...Array<number>(11).fill(EXTENSION_DAYS),
        5,
      ]);
      expect(product.cases.get(kept.caseId)?.reviewAt).toEqual(days(OPENED, CASE_CAP_DAYS));
    }
  });

  it("reports a case at its cap blocked and never asks", async () => {
    const product = new FakeProduct();
    const now = days(OPENED, CASE_CAP_DAYS - 2);
    const results = await keepInsiderCasesWorkable(product, { rulesInProd: true, now: () => now });
    expect(requests(product)).toEqual([]);
    expect(results.map((r) => [r.status, r.note])).toEqual(
      KEPT_WORKABLE.map(() => ["blocked", AT_THE_CAP]),
    );
  });

  it("approves a request still waiting from an earlier run instead of asking again", async () => {
    const product = new FakeProduct();
    const waiting = product.cases.get("SEC-ITP-48203");
    waiting?.extensions.push({
      id: "ext-left",
      requestedBy: REQUESTER,
      days: EXTENSION_DAYS,
      status: "requested",
      approvedBy: null,
    });
    const now = days(OPENED, 30);
    await keepInsiderCasesWorkable(product, { rulesInProd: true, now: () => now });
    expect(product.approved("SEC-ITP-48203").map((e) => e.id)).toEqual(["ext-left"]);
    expect(requests(product).filter((r) => r.includes("SEC-ITP-48203"))).toEqual([]);
  });

  it("skips the cases inside demo-play while the insider rules are not in PROD", async () => {
    const product = new FakeProduct(false);
    const results = await keepInsiderCasesWorkable(product, {
      rulesInProd: false,
      now: () => days(OPENED, 60),
    });
    expect(results.map((r) => r.status)).toEqual(KEPT_WORKABLE.map(() => "skipped"));
    expect(requests(product)).toEqual([]);
  });

  it("fails a case nobody may read once the insider rules are in PROD", async () => {
    const product = new FakeProduct(false);
    const results = await keepInsiderCasesWorkable(product, {
      rulesInProd: true,
      now: () => days(OPENED, 60),
    });
    expect(results.map((r) => r.status)).toEqual(KEPT_WORKABLE.map(() => "failed"));
  });

  it("fails, never loops, when an approval does not move the review date", async () => {
    const product = new FakeProduct();
    const approve = product.approve.bind(product);
    product.approve = async (login, caseId, id, note) => {
      const before = product.cases.get(caseId)?.reviewAt;
      await approve(login, caseId, id, note);
      const c = product.cases.get(caseId);
      if (c !== undefined && before !== undefined) c.reviewAt = before;
    };
    const results = await keepInsiderCasesWorkable(product, {
      rulesInProd: true,
      now: () => days(OPENED, 60),
    });
    expect(results.map((r) => r.status)).toEqual(KEPT_WORKABLE.map(() => "failed"));
    expect(product.approved("SEC-ITP-48203")).toHaveLength(1);
  });

  it("keeps the two cases the stories work, never the closed or the overdue one", () => {
    expect(KEPT_WORKABLE.map((k) => k.caseId)).toEqual(["SEC-ITP-48203", "SEC-ITP-48201"]);
    for (const kept of KEPT_WORKABLE) {
      expect(kept.reason.length).toBeGreaterThanOrEqual(20);
      expect(kept.note).not.toContain("\n");
    }
  });
});
