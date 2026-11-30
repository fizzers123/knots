import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

import { test } from "@playwright/test";

import { type CtiReleased, ensureCtiSourceInProd } from "../src/ctiSource";
import { type Client } from "../src/notebooks";
import { OPERATOR_DIR, PLAN_FILE, PLAY_REPORT } from "./files";
import { writeHandovers, type HandoverResult } from "./handovers";
import { keepInsiderCasesWorkable, type ReviewResult } from "./insiderReviews";
import { InsiderReviewUi } from "./insiderUi";
import { readPlan, type PlanItem } from "./plan";
import { Blocked, Engine, isCreating, type StepResult } from "./steps";
import { Cast } from "./world";

/** A person of the Cast as the life-cycle helpers call the API (`via: api`). */
function client(cast: Cast, login: string): Client {
  return {
    who: login,
    get: async (path) => cast.get(login, path),
    post: async (path, data) => cast.apiWrite(login, "POST", path, data),
  };
}

interface StepReport extends StepResult {
  index: number;
  action: string;
  actor: string;
  at: string;
  seconds: number;
  error?: string;
}

interface ItemReport {
  position: number;
  item: string;
  ticketId: string | null;
  story: string | null;
  stage: string;
  done: number;
  skipped: number;
  failed: number;
  blocked: number;
  steps: StepReport[];
}

const FAILURES = `${OPERATOR_DIR}/failures`;

function log(line: string): void {
  process.stdout.write(`${line}\n`);
}

interface Queued {
  item: PlanItem;
  index: number;
  at: number;
}

/** Every step that is not a creation (the reset's turns did those), in one timeline. */
function timeline(items: readonly PlanItem[]): Queued[] {
  const queue: Queued[] = [];
  for (const item of items) {
    let last = Number.NEGATIVE_INFINITY;
    item.steps.forEach((step, index) => {
      if (isCreating(step)) return;
      last = Math.max(last, step.afterSeconds);
      queue.push({ item, index, at: last });
    });
  }
  return queue.sort(
    (a, b) => a.at - b.at || a.item.position - b.item.position || a.index - b.index,
  );
}

async function takeScreenshot(cast: Cast, login: string, name: string): Promise<void> {
  const page = await cast.page(login);
  mkdirSync(FAILURES, { recursive: true });
  await page.screenshot({ path: `${FAILURES}/${name}.png`, fullPage: true });
}

/**
 * The person's window at the failure, for the one who fixes it (var/operators/failures).
 * A screenshot is a help, never a reason to stop: one that fails is dropped.
 */
async function shoot(cast: Cast, login: string, name: string): Promise<void> {
  await takeScreenshot(cast, login, name).catch(() => undefined);
}

interface TargetCheck {
  item: string;
  ticketId: string | null;
  stage: string;
  /** Fields where the work item differs from the plan's target and stage (names only). */
  differs: string[];
}

/** Every item against the plan's `stage` and `target` (team, assignee, priority, title). */
async function compareTargets(engine: Engine, items: readonly PlanItem[]): Promise<TargetCheck[]> {
  const checks: TargetCheck[] = [];
  for (const item of items) {
    const id = engine.idOf(item);
    const seen = id === null ? null : await engine.cast.ticket("auditor1", id);
    const differs: string[] = [];
    if (seen === null) differs.push("missing");
    else {
      if (seen.state !== item.stage) differs.push("state");
      if (item.target.team !== null && seen.assignmentGroupId !== item.target.team)
        differs.push("team");
      if (seen.assigneeId !== item.target.assignee) differs.push("assignee");
      if (seen.priority !== item.target.priority) differs.push("priority");
      if (seen.title !== item.target.title) differs.push("title");
    }
    checks.push({ item: item.seedTicketId, ticketId: id, stage: item.stage, differs });
  }
  return checks;
}

function reviewLine(r: ReviewResult): string {
  return (
    `[${r.caseId}] review date: ${r.status}` +
    (r.reviewAt === null ? "" : ` (review ${r.reviewAt})`) +
    (r.note === "" ? "" : `, ${r.note}`) +
    (r.error === undefined ? "" : `: ${r.error}`)
  );
}

/** Playwright messages carry the call log; the first lines name what failed. */
const LINES_NAMING_THE_FAILURE = 4;

function errorText(error: unknown): string {
  const text = error instanceof Error ? error.message : String(error);
  return text.split("\n").slice(0, LINES_NAMING_THE_FAILURE).join(" ").slice(0, 600);
}

/**
 * demo-play (LV-022): after the reset, the demo people work every story and extra of the
 * plan to its stage, in one global order (by the steps' `afterSeconds`, compressed: no
 * waiting between steps), then write the shift handovers. Each step is first checked
 * against what the UI shows, so a second run skips what is done. The report lists every
 * step per item as done, skipped or failed (`var/demo-play-report.json`); a failed step
 * fails the run, with its item and step named. AN-045: the people who sign in with no role
 * (approvers, the auditor, the admins, the SOC lead K. Zimmermann) get their work role
 * switched on with the step-up by the Cast's sign-in (session.ts, WORK_ROLES). Last, the
 * demo's CTI source (AN-090, src/ctiSource.ts): S. Brunner approves the writer
 * taxii-cti-publish as the owner team and admin2 promotes what the reset left in TEST.
 * AN-103: first of all, the seeded insider cases a story works get their review extended
 * as far as needed, by P. Frei and approved by M. Kessler (`insiderReviews.ts`).
 */
const DEMO_PLAY = "demo-play";

test(DEMO_PLAY, async ({ browser }) => {
  const started = Date.now();
  const plan = readPlan(PLAN_FILE);
  const cast = new Cast(browser);
  const engine = new Engine(cast, plan, log);
  const items = plan.items.filter((i) => i.kind !== "history" && i.steps.length > 0);
  const reports = new Map<string, ItemReport>();
  for (const item of items) {
    reports.set(item.seedTicketId, {
      position: item.position,
      item: item.seedTicketId,
      ticketId: engine.idOf(item),
      story: item.storyId,
      stage: item.stage,
      done: 0,
      skipped: 0,
      failed: 0,
      blocked: 0,
      steps: [],
    });
  }
  const broken = new Set<string>();
  const blocked = new Set<string>();
  let handovers: HandoverResult[] = [];
  let failure: string | undefined;
  let targets: TargetCheck[] = [];
  let cti: CtiReleased[] = [];
  let ctiError: string | undefined;
  let insiderReviews: ReviewResult[] = [];
  try {
    insiderReviews = await keepInsiderCasesWorkable(new InsiderReviewUi(cast), {
      rulesInProd: false,
      now: () => new Date(),
    });
    for (const r of insiderReviews) log(reviewLine(r));
    for (const { item, index } of timeline(items)) {
      const step = item.steps[index];
      const report = reports.get(item.seedTicketId);
      if (step === undefined || report === undefined) continue;
      const t0 = Date.now();
      let result: StepResult;
      let error: string | undefined;
      if (broken.has(item.seedTicketId)) {
        result = {
          status: "skipped",
          via: "none",
          note: blocked.has(item.seedTicketId)
            ? "after a blocked step of this item"
            : "after a failed step of this item",
        };
      } else {
        try {
          result = await engine.run(item, index);
        } catch (failure) {
          if (failure instanceof Blocked) {
            result = { status: "blocked", via: "none", note: failure.message };
            if (failure.stopsItem) {
              broken.add(item.seedTicketId);
              blocked.add(item.seedTicketId);
            }
            report.blocked += 1;
            report.steps.push({
              index: index + 1,
              action: step.action,
              actor: step.actor,
              at: new Date().toISOString(),
              seconds: 0,
              ...result,
            });
            log(
              `[${report.ticketId ?? item.seedTicketId}] step ${index + 1} ${step.action} (${step.actor}): blocked, ${failure.message}`,
            );
            continue;
          }
          error = errorText(failure);
          await shoot(cast, step.actor, `${item.seedTicketId}-${String(index + 1)}`);
          result = { status: "failed", via: "none" };
          broken.add(item.seedTicketId);
        }
      }
      report[result.status] += 1;
      report.steps.push({
        index: index + 1,
        action: step.action,
        actor: step.actor,
        at: new Date().toISOString(),
        seconds: Math.round((Date.now() - t0) / 100) / 10,
        ...result,
        ...(error === undefined ? {} : { error }),
      });
      report.ticketId = engine.idOf(item);
      log(
        `[${report.ticketId ?? item.seedTicketId}] step ${index + 1} ${step.action} (${step.actor}): ${result.status}` +
          (result.via === "none" ? "" : ` via ${result.via}`) +
          (result.note === undefined ? "" : `, ${result.note}`) +
          (error === undefined ? "" : `: ${error}`),
      );
    }
    handovers = await writeHandovers(engine, plan.handovers, log);
    try {
      cti = await ensureCtiSourceInProd(client(cast, "sbrunner"), client(cast, "admin2"));
      for (const c of cti) log(`[cti] ${c.id}: ${c.done}`);
    } catch (problem) {
      ctiError = errorText(problem);
      log(`[cti] the demo's CTI source: ${ctiError}`);
    }
    targets = await compareTargets(
      engine,
      plan.items.filter((i) => i.kind !== "history"),
    );
    for (const t of targets.filter((x) => x.differs.length > 0)) {
      log(`[target ${t.ticketId ?? t.item}] differs in ${t.differs.join(", ")}`);
    }
  } finally {
    const failed = [...reports.values()].filter((r) => r.failed > 0);
    const out = {
      plan: plan.generatedAt,
      startedAt: new Date(started).toISOString(),
      finishedAt: new Date().toISOString(),
      durationSeconds: Math.round((Date.now() - started) / 1000),
      items: [...reports.values()].sort((a, b) => a.position - b.position),
      handovers,
      cti: { released: cti, ...(ctiError === undefined ? {} : { error: ctiError }) },
      insiderReviews,
      targets,
      blocked: [...reports.values()]
        .filter((r) => r.blocked > 0)
        .map((r) => ({
          item: r.item,
          story: r.story,
          why: r.steps.find((s) => s.status === "blocked")?.note ?? "",
        }))
        .concat(
          insiderReviews
            .filter((r) => r.status === "blocked")
            .map((r) => ({ item: r.caseId, story: null, why: r.note })),
        ),
      failed: failed.map((r) => ({
        item: r.item,
        story: r.story,
        steps: r.steps.filter((s) => s.status === "failed").map((s) => `${s.index} ${s.action}`),
      })),
    };
    mkdirSync(dirname(PLAY_REPORT), { recursive: true });
    writeFileSync(PLAY_REPORT, `${JSON.stringify(out, null, 2)}\n`);
    await cast.close();
    log(`demo-play: ${String(out.durationSeconds)} s, report ${PLAY_REPORT}`);
    const handoverFailures = handovers.filter((h) => h.status === "failed");
    const reviewFailures = insiderReviews.filter((r) => r.status === "failed");
    if (
      failed.length > 0 ||
      handoverFailures.length > 0 ||
      reviewFailures.length > 0 ||
      ctiError !== undefined
    ) {
      const names = [
        ...failed.map(
          (r) =>
            `${r.story ?? r.item} (${r.steps
              .filter((s) => s.status === "failed")
              .map((s) => `step ${String(s.index)} ${s.action}`)
              .join(", ")})`,
        ),
        ...handoverFailures.map((h) => `handover ${h.team} by ${h.author}`),
        ...reviewFailures.map((r) => `the review date of ${r.caseId} (${r.error ?? ""})`),
        ...(ctiError === undefined ? [] : [`the demo's CTI source (${ctiError})`]),
      ];
      failure = `demo-play failed: ${names.join("; ")}`;
    }
  }
  if (failure !== undefined) throw new Error(failure);
});
