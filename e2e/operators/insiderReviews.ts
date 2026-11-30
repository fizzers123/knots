export const REQUESTER = "pfrei";
export const APPROVER = "mkessler";

/** `review.maxExtensionDays` of `config/insider/guardrails.yaml` version 1, the reset's PROD. */
export const EXTENSION_DAYS = 30;
/** IR6: the total case duration is at most 365 days after the opening (a ceiling in code). */
export const CASE_CAP_DAYS = 365;
/** A case is workable for a demo while its review date is at least this far ahead. */
export const WORKABLE_AHEAD_DAYS = 7;

const DAY_MS = 86_400_000;

export const AT_THE_CAP = "case at its 365-day cap, re-seed the demo";

export interface KeptCase {
  caseId: string;
  /** Why the investigation needs more time: the requester's reason (no subject named). */
  reason: string;
  /** Legal's one-line note on the approval. */
  note: string;
}

/** The seeded cases a story works (`vibesoar_db.seed.demo.insider`): 48153 is closed and 48199 overdue on purpose. */
export const KEPT_WORKABLE: readonly KeptCase[] = [
  {
    caseId: "SEC-ITP-48203",
    reason:
      "The investigation for Legal's request LEG-REQ-2026-031 is ongoing: the review of the account activity of September is not finished.",
    note: "Legal's request is still open; the investigation continues within the case ceiling.",
  },
  {
    caseId: "SEC-ITP-48201",
    reason:
      "The investigation of the whistleblowing report WB-2026-0042 is ongoing: Legal's start decision and the review of the report's facts are pending.",
    note: "The report is still being assessed; the case continues within the case ceiling.",
  },
];

export interface PendingExtension {
  id: string;
  requestedBy: string;
  days: number;
}

/** What the operators read of a case: the facts that decide an extension. */
export interface CaseReview {
  caseId: string;
  state: string;
  openedAt: Date;
  reviewAt: Date;
  pending: PendingExtension[];
}

export type ReviewPlan =
  | { kind: "workable" }
  | { kind: "closed" }
  | { kind: "extend"; days: number }
  | { kind: "blocked"; reason: string };

function plusDays(moment: Date, days: number): Date {
  return new Date(moment.getTime() + days * DAY_MS);
}

/**
 * The next extension a case needs at `now`, if any: none while the review date is at least
 * `WORKABLE_AHEAD_DAYS` ahead; the days the product allows per request otherwise, shortened
 * to the case's ceiling; blocked when even the ceiling is too close to be workable.
 */
export function planReview(review: CaseReview, now: Date): ReviewPlan {
  if (review.state === "closed") return { kind: "closed" };
  const workableFrom = plusDays(now, WORKABLE_AHEAD_DAYS);
  if (review.reviewAt.getTime() >= workableFrom.getTime()) return { kind: "workable" };
  const cap = plusDays(review.openedAt, CASE_CAP_DAYS);
  if (cap.getTime() < workableFrom.getTime()) return { kind: "blocked", reason: AT_THE_CAP };
  const daysToCap = Math.floor((cap.getTime() - review.reviewAt.getTime()) / DAY_MS);
  const days = Math.min(EXTENSION_DAYS, daysToCap);
  if (days < 1) return { kind: "blocked", reason: AT_THE_CAP };
  return { kind: "extend", days };
}

/** How the operators reach the product, as the named person (the web app, or a fake in tests). */
export interface ReviewDriver {
  /** `null` when the person may not read the case (the insider rules are not in PROD). */
  read(login: string, caseId: string): Promise<CaseReview | null>;
  /** Asks Legal for an extension; the id of the new request. */
  request(login: string, caseId: string, days: number, reason: string): Promise<string>;
  approve(login: string, caseId: string, extensionId: string, note: string): Promise<void>;
}

export interface ReviewResult {
  caseId: string;
  status: "done" | "skipped" | "blocked" | "failed";
  /** Extensions approved in this run. */
  extended: number;
  reviewAt: string | null;
  note: string;
  error?: string;
}

/** More than a full year of extensions: a loop past it is a product that does not move the date. */
const MAX_ROUNDS = Math.ceil(CASE_CAP_DAYS / EXTENSION_DAYS) + 1;

export interface KeepOptions {
  /** `false` inside demo-play: a case nobody may read yet (no insider rules in PROD) is skipped. */
  rulesInProd: boolean;
  now: () => Date;
  cases?: readonly KeptCase[];
}

async function keepOne(
  driver: ReviewDriver,
  kept: KeptCase,
  options: KeepOptions,
): Promise<ReviewResult> {
  let extended = 0;
  let previous: Date | null = null;
  for (let round = 0; round < MAX_ROUNDS; round += 1) {
    const review = await driver.read(REQUESTER, kept.caseId);
    if (review === null) {
      if (options.rulesInProd) throw new Error(`${REQUESTER} cannot read ${kept.caseId}`);
      return {
        caseId: kept.caseId,
        status: "skipped",
        extended,
        reviewAt: null,
        note: "the insider rules are not in PROD yet (make demo-breaches plays this step)",
      };
    }
    if (previous !== null && review.reviewAt.getTime() <= previous.getTime()) {
      throw new Error(`${kept.caseId}: the approved extension did not move the review date`);
    }
    const plan = planReview(review, options.now());
    const reviewAt = review.reviewAt.toISOString();
    if (plan.kind === "blocked") {
      return { caseId: kept.caseId, status: "blocked", extended, reviewAt, note: plan.reason };
    }
    if (plan.kind === "closed" || plan.kind === "workable") {
      return {
        caseId: kept.caseId,
        status: extended > 0 ? "done" : "skipped",
        extended,
        reviewAt,
        note:
          plan.kind === "closed"
            ? "the case is closed"
            : extended > 0
              ? `${String(extended)} extension(s) by ${REQUESTER}, approved by ${APPROVER}`
              : "workable: no extension needed",
      };
    }
    previous = review.reviewAt;
    const waiting = review.pending.find((p) => p.requestedBy === REQUESTER);
    const id =
      waiting?.id ?? (await driver.request(REQUESTER, kept.caseId, plan.days, kept.reason));
    await driver.approve(APPROVER, kept.caseId, id, kept.note);
    extended += 1;
  }
  throw new Error(`${kept.caseId}: still not workable after ${String(MAX_ROUNDS)} extensions`);
}

function message(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).split("\n")[0] ?? "";
}

/**
 * AN-103: the demo's insider cases that a story works stay workable on the day of a demo.
 *
 * The seed fixes every time (`DEMO_DAY` 2026-10-30), so a seeded case's review date passes
 * as the real clock moves on, and a case past its review date takes no new evidence
 * (`review_overdue`, ADR 0029 IR6). Before any story works SEC-ITP-48203 or SEC-ITP-48201,
 * the operators extend their review the way the bank would: P. Frei (Insider Risk, the
 * owning team) asks for an extension with a reason naming the ongoing investigation, and
 * M. Kessler (Legal, never the requester) approves it. Each request is a real four-eyes
 * approval of the product, with its audit record and its activity notes; nothing is
 * written past the product. Only as far as needed: no request while the review date is at
 * least `WORKABLE_AHEAD_DAYS` ahead, and never past the 365-day ceiling of the case
 * (IR6): a case that would need it is reported blocked, never given a date.
 *
 * Every case of `KEPT_WORKABLE`, one after the other. A failure is reported for its case
 * and the next case is still tried; a failed request is never repeated blindly (a request
 * that still waits is approved on the next run, not asked again).
 */
export async function keepInsiderCasesWorkable(
  driver: ReviewDriver,
  options: KeepOptions,
): Promise<ReviewResult[]> {
  const results: ReviewResult[] = [];
  for (const kept of options.cases ?? KEPT_WORKABLE) {
    try {
      results.push(await keepOne(driver, kept, options));
    } catch (error) {
      results.push({
        caseId: kept.caseId,
        status: "failed",
        extended: 0,
        reviewAt: null,
        note: "",
        error: message(error),
      });
    }
  }
  return results;
}
