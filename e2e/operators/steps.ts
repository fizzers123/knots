import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { expect, type Locator, type Page } from "@playwright/test";

import { zurichDay } from "../src/time";
import { OPERATOR_DIR } from "./files";
import type { JsonObject, Plan, PlanItem, Step } from "./plan";
import { ticketOf } from "./plan";
import * as ui from "./ui";
import { ApiError, type Cast, type TicketView } from "./world";

/**
 * The step engine of the operators: for each step of a story or an extra, "is it done
 * already?" (read from what the UI shows: the work item, its activity feed, its runs and
 * reporting duty) and, if not, the person does it in the web app. A step the web app has
 * no control for yet goes through the same API call with the person's own session and is
 * reported as `via: "api"` with the reason. Nothing here touches the database.
 */
export type Via = "ui" | "api" | "none";

/** States that end a work item's life cycle: nothing is played on top of them. */
const CLOSED_STATES: ReadonlySet<string> = new Set([
  "resolved",
  "closed",
  "rejected",
  "not_applicable",
  "converted",
]);

/** The product cannot do this step for anyone with a login (reported, not a failure). */
export class Blocked extends Error {
  /** `true`: the item's later steps depend on this one and are not tried. */
  constructor(
    message: string,
    readonly stopsItem = true,
  ) {
    super(message);
  }
}

const RISK_ORDER = ["low", "medium", "high", "critical"];

/**
 * The roles' highest risk class (vibesoar_policy ROLE_MAX_RISK), as an index of
 * RISK_ORDER: an L1 analyst does not request a high-risk action; the API refuses it with
 * risk_too_high.
 */
function highestRiskIndex(roles: readonly string[]): number {
  return Math.max(-1, ...roles.map((r) => RISK_ORDER.indexOf(ROLE_MAX_RISK[r] ?? "")));
}

/**
 * The targets are listed at once; the confirmation comes when the connector has finished
 * the dry run. High-risk actions ask to confirm the targets; others are ready once listed.
 */
async function reviewDryRun(page: Page, run: Locator, actionId: string): Promise<void> {
  const confirm = run.getByRole("checkbox", { name: /^I reviewed the/ });
  const none = run.getByText("The dry run found no targets. There is nothing to run.");
  const failed = run.getByText("The dry run failed. Nothing was executed.");
  const ready = run
    .getByRole("button", { name: /^(Request approval|Run action)$/ })
    .and(page.locator(":enabled"));
  await expect(confirm.or(none).or(failed).or(ready).first()).toBeVisible({
    timeout: 120_000,
  });
  if (await failed.isVisible()) throw new Error(`the dry run of ${actionId} failed`);
  if (await none.isVisible()) throw new Error(`the dry run of ${actionId} found no targets`);
  if (await confirm.isVisible()) await confirm.check();
}

/**
 * An advisory's applicability check reads its criteria from the text (CVE, service:,
 * tag:, product:); the analyst writes them down, as the threat intel feed did.
 */
function withAdvisoryCriteria(descriptionMd: string, def: JsonObject | null): string {
  const advisory = def?.["details"];
  const criteria =
    typeof advisory === "object" && advisory !== null && !Array.isArray(advisory)
      ? advisory["advisory"]
      : undefined;
  if (
    typeof criteria === "object" &&
    criteria !== null &&
    !Array.isArray(criteria) &&
    Array.isArray(criteria["criteria"])
  ) {
    const names = criteria["criteria"].filter((c): c is string => typeof c === "string");
    if (names.length > 0)
      return `${descriptionMd}\n\n- **Criteria:** ${names.map((c) => `\`${c}\``).join(", ")}`;
  }
  return descriptionMd;
}

/** A report closes on its Triage panel, with a reason the requester is told. */
const REPORT_CLOSE_REASON = "Already handled";

/** `vibesoar_policy.engine.ROLE_MAX_RISK`. */
const ROLE_MAX_RISK: Record<string, string> = {
  analyst_l1: "medium",
  analyst_l2: "high",
  incident_responder: "critical",
  soc_lead: "high",
};

export interface StepResult {
  status: "done" | "skipped" | "failed" | "blocked";
  via: Via;
  note?: string;
}

/** Short names as the activity feed writes them (`activity/notes.py`, `short_name`). */
const NAMES: Record<string, string> = {
  rkeller: "R. Keller",
  avogel: "A. Vogel",
  msteiner: "M. Steiner",
  rhuber: "R. Huber",
  pfrei: "P. Frei",
  kzimmermann: "K. Zimmermann",
  jmeier: "J. Meier",
  tmeyer: "T. Meyer",
  droth: "D. Roth",
  nammann: "N. Ammann",
  sbrunner: "S. Brunner",
  bfrei: "B. Frei",
  lhofer: "L. Hofer",
  ulehmann: "U. Lehmann",
};

/** Who stands in for an actor without a login or without the right to create the type. */
const SYSTEM_CREATOR = "kzimmermann";

/** Reads with the auditor's global read (CID masked): what the work item shows. */
const OBSERVER = "auditor1";

/** Types the create form offers per role (`apps/web/src/create/creatable.ts`). */
const CASES = ["incident", "threat_hunt", "problem"];
const FORM_TYPES: Record<string, string[]> = {
  analyst_l1: CASES,
  analyst_l2: [...CASES, "vulnerability"],
  incident_responder: [...CASES, "vulnerability"],
  soc_lead: [...CASES, "vulnerability", "threat_advisory", "security_exception"],
  approver: ["firewall_request", "firewall_change", "access_request", "service_request", "finding"],
};

/** Roles that may change a work item of their team (`ticket.update`, `ticket.transition`). */
const WORKING_ROLES = new Set(["analyst_l1", "analyst_l2", "incident_responder", "soc_lead"]);

const CREATING = new Set(["create", "portal_report", "convert"]);

export function isCreating(step: Step): boolean {
  return CREATING.has(step.action);
}

function humanState(state: string): string {
  return state.replace(/_/g, " ");
}

function clean(text: string): string {
  return text.replace(/\\/g, "").replace(/\s+/g, " ").trim();
}

export class Engine {
  private groupNames: Record<string, string> | undefined;
  private groupMembers: Record<string, string[]> = {};
  private regimes:
    { id: string; name: string; criteria: { id: string; description: string }[] }[] | undefined;
  private actions:
    { id: string; title: string; riskClass: string; supportsDryRun: boolean }[] | undefined;
  /** Seed IDs of extras to the IDs they got in this world (portal and create pages). */
  readonly created = new Map<string, string>();
  /** Steps done in a way the feed cannot show (an assignee given at creation). */
  readonly doneByCreation = new Set<string>();

  constructor(
    readonly cast: Cast,
    readonly plan: Plan,
    private readonly log: (line: string) => void,
  ) {
    this.load();
  }

  private static readonly FILE = resolve(OPERATOR_DIR, "created.json");

  /**
   * What earlier operator processes created (var/operators/created.json). A file of
   * another reset is ignored, and on the first run of this reset there is none.
   */
  private load(): void {
    try {
      const raw = JSON.parse(readFileSync(Engine.FILE, "utf8")) as {
        plan?: string;
        created?: Record<string, string>;
        doneByCreation?: string[];
      };
      const writtenByAnotherReset = raw.plan !== this.plan.generatedAt;
      if (writtenByAnotherReset) return;
      for (const [seed, id] of Object.entries(raw.created ?? {})) this.created.set(seed, id);
      for (const key of raw.doneByCreation ?? []) this.doneByCreation.add(key);
    } catch {
      return;
    }
  }

  save(): void {
    mkdirSync(OPERATOR_DIR, { recursive: true });
    writeFileSync(
      Engine.FILE,
      JSON.stringify({
        plan: this.plan.generatedAt,
        created: Object.fromEntries(this.created),
        doneByCreation: [...this.doneByCreation],
      }),
    );
  }

  item(seedId: string): PlanItem | undefined {
    return this.plan.items.find((i) => i.seedTicketId === seedId || i.creates.includes(seedId));
  }

  /** The ID of the work item the steps of `item` act on. */
  idOf(item: PlanItem): string | null {
    return item.ticketId ?? this.created.get(item.seedTicketId) ?? ticketOf(item);
  }

  async teamName(id: string): Promise<string> {
    if (this.groupNames === undefined) {
      const raw = await this.cast.get("avogel", "/assignment-groups");
      this.groupNames = {};
      for (const g of Array.isArray(raw) ? raw : []) {
        if (typeof g === "object" && g !== null && !Array.isArray(g)) {
          const gid = g["id"];
          const name = g["name"];
          if (typeof gid === "string" && typeof name === "string") this.groupNames[gid] = name;
          const members = g["members"];
          if (typeof gid === "string" && Array.isArray(members)) {
            this.groupMembers[gid] = members.filter((m): m is string => typeof m === "string");
          }
        }
      }
    }
    return ui.label(this.groupNames, id);
  }

  async members(id: string | null): Promise<string[]> {
    if (id === null) return [];
    if (this.groupNames === undefined) await this.teamName(id).catch(() => "");
    return this.groupMembers[id] ?? [];
  }

  async regime(id: string) {
    if (this.regimes === undefined) {
      const raw = await this.cast.get("avogel", "/reporting/regimes");
      this.regimes = (Array.isArray(raw) ? raw : []).flatMap((r) => {
        if (typeof r !== "object" || r === null || Array.isArray(r)) return [];
        const criteria = Array.isArray(r["criteria"]) ? r["criteria"] : [];
        return [
          {
            id: String(r["id"]),
            name: String(r["name"]),
            criteria: criteria.flatMap((c) =>
              typeof c === "object" && c !== null && !Array.isArray(c)
                ? [{ id: String(c["id"]), description: String(c["description"]) }]
                : [],
            ),
          },
        ];
      });
    }
    const found = this.regimes.find((r) => r.id === id);
    if (found === undefined) throw new Error(`no reporting regime ${id}`);
    return found;
  }

  async action(id: string) {
    if (this.actions === undefined) {
      const raw = await this.cast.get("pfrei", "/actions");
      this.actions = (Array.isArray(raw) ? raw : []).flatMap((a) =>
        typeof a === "object" && a !== null && !Array.isArray(a)
          ? [
              {
                id: String(a["id"]),
                title: String(a["title"]),
                riskClass: String(a["riskClass"]),
                supportsDryRun: a["supportsDryRun"] === true,
              },
            ]
          : [],
      );
    }
    const found = this.actions.find((a) => a.id === id);
    if (found === undefined) throw new Error(`no action ${id} in the catalog`);
    return found;
  }

  private async observe(id: string): Promise<TicketView | null> {
    return this.cast.ticket(OBSERVER, id);
  }

  /** How often the steps before and including `index` do the same as `step` (`same`). */
  private countUpTo(item: PlanItem, index: number, same: (s: Step) => boolean): number {
    return item.steps.slice(0, index + 1).filter(same).length;
  }

  private isLast(item: PlanItem, index: number, same: (s: Step) => boolean): boolean {
    return !item.steps.slice(index + 1).some(same);
  }

  /** Whether the effect of step `index` of `item` is already visible. */
  async isDone(item: PlanItem, index: number): Promise<boolean> {
    const step = item.steps[index];
    if (step === undefined) return true;
    const key = `${item.seedTicketId}#${index}`;
    if (this.doneByCreation.has(key)) return true;
    if (isCreating(step)) {
      const id = this.creatingId(item, step);
      if (id === null || (await this.observe(id)) === null) return false;
      if (step.action !== "convert") return true;
      const report = this.created.get(step.str("ticketId") ?? "") ?? step.str("ticketId") ?? "";
      return (await this.observe(report))?.state === "converted";
    }
    const id = this.idOf(item);
    if (id === null) return false;
    const ticket = await this.observe(id);
    if (ticket === null) return false;
    switch (step.action) {
      case "transition": {
        const state = step.str("state") ?? "";
        const feed = await this.cast.activity(OBSERVER, id);
        const seen = feed.filter(
          (e) =>
            e.kind === "system" &&
            clean(e.textMd).endsWith(`to ${humanState(state)}`) &&
            clean(e.textMd).includes("changed the state"),
        ).length;
        const wanted = this.countUpTo(
          item,
          index,
          (s) => s.action === "transition" && s.str("state") === state,
        );
        return (
          seen >= wanted ||
          (ticket.state === state && this.isLast(item, index, (s) => s.action === "transition"))
        );
      }
      case "assign": {
        const assignee = step.str("assignee");
        const team = step.str("team");
        if (this.isLast(item, index, (s) => s.action === "assign")) {
          const teamOk = team === undefined || ticket.assignmentGroupId === team;
          const personOk = assignee === undefined || ticket.assigneeId === assignee;
          if (teamOk && personOk) return true;
        }
        if (assignee === undefined) return ticket.assignmentGroupId === team;
        const feed = await this.cast.activity(OBSERVER, id);
        const name = NAMES[assignee] ?? assignee;
        const seen = feed.filter(
          (e) => e.kind === "system" && clean(e.textMd).includes(`assigned this ticket to ${name}`),
        ).length;
        const wanted = this.countUpTo(
          item,
          index,
          (s) => s.action === "assign" && s.str("assignee") === assignee,
        );
        return seen >= wanted;
      }
      case "update": {
        const title = step.str("title");
        const priority = step.str("priority");
        if (title !== undefined) return ticket.title === title;
        if (priority !== undefined) return ticket.priority === priority;
        return true;
      }
      case "comment": {
        const text = clean(step.str("textMd") ?? "");
        const feed = await this.cast.activity(OBSERVER, id);
        return feed.some((e) => e.kind === "comment" && clean(e.textMd) === text);
      }
      case "run_action": {
        const actionId = step.str("actionId") ?? "";
        const runs = await this.cast.runs(step.actor, id);
        return runs.some(
          (r) =>
            r.actionId === actionId &&
            !r.dryRun &&
            ["succeeded", "running", "queued"].includes(r.status),
        );
      }
      case "reporting_decision": {
        const obligation = (await this.cast.obligations(OBSERVER, id)).find(
          (o) => o.regimeId === step.str("regime"),
        );
        return obligation !== undefined && obligation.applies === step.bool("applies");
      }
      case "reporting_submission": {
        const obligation = (await this.cast.obligations(OBSERVER, id)).find(
          (o) => o.regimeId === step.str("regime"),
        );
        return (
          obligation?.submissions.some((s) => s.authorityReference === step.str("reference")) ??
          false
        );
      }
      case "note":
        return (await this.cast.maybe(step.actor, `/advisories/${id}/applicability`)) !== null;
      case "approve":
      case "reject":
        return this.decided(step, ticket);
      default:
        return false;
    }
  }

  /** Decided when the feed says so: "U. Lehmann approved approval step 1 of 2". */
  private async decided(step: Step, ticket: TicketView): Promise<boolean> {
    if (ticket.state !== "waiting_for_approval") return true;
    const feed = await this.cast.activity(OBSERVER, ticket.id);
    const name = NAMES[step.actor] ?? step.actor;
    const index = step.int("step") ?? 1;
    return feed.some(
      (e) =>
        e.kind === "system" &&
        new RegExp(
          `^${name.replace(".", "\\.")} (approved|rejected) approval step ${String(index)} `,
        ).test(clean(e.textMd)),
    );
  }

  /**
   * A work item someone already closed beyond the item's stage (the e2e suite resolves
   * SEC-INC-48213 before demo-play in the CI job, LV-030): its remaining steps are not
   * played, since they would reopen or change a closed case. Null for every other item.
   */
  private async closedPastStage(item: PlanItem, step: Step): Promise<string | null> {
    if (isCreating(step) || CLOSED_STATES.has(item.stage)) return null;
    const id = this.idOf(item);
    if (id === null) return null;
    const ticket = await this.observe(id);
    if (ticket === null || !CLOSED_STATES.has(ticket.state)) return null;
    return `${id} is already ${humanState(ticket.state)}, past its stage ${humanState(item.stage)}`;
  }

  /** The work item a creating step makes (its seed ID, or the one it got). */
  creatingId(item: PlanItem, step: Step): string | null {
    if (step.action === "portal_report") return step.str("ticketId") ?? null;
    if (item.ticketId === null) return this.created.get(item.seedTicketId) ?? item.createdTicketId;
    if (step.action === "convert" || step.action === "create") return item.ticketId;
    return null;
  }

  async run(item: PlanItem, index: number): Promise<StepResult> {
    const step = item.steps[index];
    if (step === undefined) return { status: "skipped", via: "none" };
    this.cast.story = item.storyId ?? item.seedTicketId;
    const past = await this.closedPastStage(item, step);
    if (past !== null) return { status: "skipped", via: "none", note: past };
    if (await this.isDone(item, index))
      return { status: "skipped", via: "none", note: "already done" };
    const result = await this.perform(item, index, step);
    return { status: result.via === "none" ? "skipped" : "done", ...result };
  }

  private async perform(
    item: PlanItem,
    index: number,
    step: Step,
  ): Promise<{ via: Via; note?: string }> {
    switch (step.action) {
      case "create":
        return this.create(item, index, step);
      case "portal_report":
        return this.portalReport(item, step);
      case "convert":
        return this.convert(item, step);
      default:
        break;
    }
    const id = this.idOf(item);
    if (id === null) throw new Error(`${item.seedTicketId} was not created`);
    const actor = await this.actorFor(item, step, id);
    if (actor === null) {
      return {
        via: "none",
        note: `${step.actor} may not ${step.action} on ${id} (policy); left out`,
      };
    }
    const page = await this.cast.page(actor);
    const done = await this.act(page, id, step.actor === actor ? step : step.as(actor), item);
    return actor === step.actor
      ? done
      : {
          ...done,
          note: [`${actor} for ${step.actor}, who may not change this ${id} now`, done.note]
            .filter((n) => n !== undefined)
            .join("; "),
        };
  }

  /** Whether `login` works the ticket (its team or its assignee), as `vibesoar_policy`. */
  private async works(login: string, ticket: TicketView): Promise<boolean> {
    const me = await this.cast.me(login).catch(() => null);
    if (me === null || !me.roles.some((r) => WORKING_ROLES.has(r))) return false;
    return (
      (ticket.assignmentGroupId !== null && me.groupIds.includes(ticket.assignmentGroupId)) ||
      ticket.assigneeId === login
    );
  }

  /** The colleague takes it: only within the team it is in now. */
  private async inItsTeamNow(login: string, ticket: TicketView): Promise<boolean> {
    const me = await this.cast.me(login).catch(() => null);
    return (
      me !== null &&
      ticket.assignmentGroupId !== null &&
      me.groupIds.includes(ticket.assignmentGroupId)
    );
  }

  /**
   * Who does the step: its actor, if the policy lets them; otherwise (the seed had people
   * act outside their team, for example SOC L1 renaming a case routed straight to SOC L2)
   * the person the step assigns, then the assignee, then the story's people who work it.
   * Comments and approvals are never done by someone else (`null`: left out). The current
   * team hands it over (SOC L1 assigns a case to SOC L2), else its people.
   */
  private async actorFor(item: PlanItem, step: Step, id: string): Promise<string | null> {
    const ticket = await this.observe(id);
    if (ticket === null) return step.actor;
    const workSteps = [
      "assign",
      "update",
      "transition",
      "run_action",
      "reporting_decision",
      "reporting_submission",
      "note",
    ];
    if (step.action === "comment") {
      const involved = (await this.works(step.actor, ticket)) || ticket.requesterId === step.actor;
      return involved ? step.actor : null;
    }
    if (!workSteps.includes(step.action) || (await this.works(step.actor, ticket)))
      return step.actor;
    const team = await this.members(ticket.assignmentGroupId);
    const candidates = [step.str("assignee"), ticket.assigneeId, ...item.operators, ...team].filter(
      (c): c is string => typeof c === "string" && c !== step.actor,
    );
    for (const candidate of candidates) {
      if (step.action === "assign" && candidate === step.str("assignee")) {
        if (await this.inItsTeamNow(candidate, ticket)) return candidate;
        continue;
      }
      if (await this.works(candidate, ticket)) return candidate;
    }
    return null;
  }

  /** The feed shows the comment (the server's copy, not the composer's). */
  private async untilInTheFeed(id: string, textMd: string): Promise<void> {
    await expect
      .poll(
        async () =>
          (await this.cast.activity(OBSERVER, id)).some(
            (e) => e.kind === "comment" && clean(e.textMd) === clean(textMd),
          ),
        { timeout: 20_000 },
      )
      .toBe(true);
  }

  private async act(
    page: Page,
    id: string,
    step: Step,
    item: PlanItem,
  ): Promise<{ via: Via; note?: string }> {
    const actor = step.actor;
    switch (step.action) {
      case "transition": {
        const state = step.str("state") ?? "";
        if (state === "closed" && (await this.observe(id))?.type === "security_report") {
          await ui.closeReport(page, id, REPORT_CLOSE_REASON);
          return { via: "ui", note: "closed on the Triage panel (reason: already handled)" };
        }
        await ui.moveTo(page, id, state, step.str("note"));
        return { via: "ui" };
      }
      case "assign":
        return this.assign(page, id, step);
      case "update": {
        const priority = step.str("priority");
        const title = step.str("title");
        if (priority !== undefined) {
          await ui.changeSeverity(
            page,
            id,
            priority,
            "Re-rated after triage: no successful sign-in from the source range.",
          );
          return { via: "ui" };
        }
        if (title !== undefined) {
          await this.cast.apiWrite(actor, "PATCH", `/tickets/${id}`, { title });
          return { via: "api", note: "the ticket page has no title control (updateTicket title)" };
        }
        return { via: "none" };
      }
      case "comment": {
        const textMd = step.str("textMd") ?? "";
        if (await ui.comment(page, id, textMd)) {
          await this.untilInTheFeed(id, textMd);
          return { via: "ui" };
        }
        await this.cast.apiWrite(actor, "POST", `/tickets/${id}/comments`, { textMd });
        return {
          via: "api",
          note: "no comment box for this role (apps/web activity/ticketSlots.tsx COMMENTING_ROLES lacks soc_lead)",
        };
      }
      case "run_action":
        return this.runAction(page, id, step);
      case "reporting_decision": {
        const regime = await this.regime(step.str("regime") ?? "");
        const wanted = step.strs("criteria");
        await ui.reportingDecision(
          page,
          id,
          regime.id,
          step.bool("applies") === true,
          regime.criteria.filter((c) => wanted.includes(c.id)).map((c) => c.description),
          regime.criteria.map((c) => c.description),
          step.str("rationale") ?? "",
        );
        return { via: "ui" };
      }
      case "reporting_submission": {
        const regime = await this.regime(step.str("regime") ?? "");
        await ui.reportingSubmission(
          page,
          id,
          regime.id,
          step.str("rule") ?? "initial",
          step.str("reference") ?? "",
        );
        const reference = step.str("reference") ?? "";
        await expect
          .poll(
            async () =>
              (await this.cast.obligations(OBSERVER, id))
                .find((o) => o.regimeId === step.str("regime"))
                ?.submissions.some((x) => x.authorityReference === reference) ?? false,
            { timeout: 20_000 },
          )
          .toBe(true);
        return { via: "ui" };
      }
      case "note":
        await this.advisoryCheck(page, id);
        return { via: "ui" };
      case "approve":
      case "reject":
        return this.decide(item, page, id, step);
      default:
        throw new Error(`unknown step ${step.action}`);
    }
  }

  private async assign(page: Page, id: string, step: Step): Promise<{ via: Via; note?: string }> {
    const assignee = step.str("assignee");
    const team = step.str("team");
    const ticket = await this.observe(id);
    const sameTeam = team === undefined || ticket?.assignmentGroupId === team;
    if (assignee === step.actor && sameTeam) {
      const me = await this.cast.me(step.actor);
      if (ticket?.assignmentGroupId != null && me.groupIds.includes(ticket.assignmentGroupId)) {
        await ui.assignToMe(page, id);
        return { via: "ui" };
      }
    }
    const body: Record<string, string> = {};
    if (team !== undefined) body["assignmentGroupId"] = team;
    if (assignee !== undefined) body["assigneeId"] = assignee;
    await this.cast.apiWrite(step.actor, "POST", `/tickets/${id}/assignment`, body);
    return {
      via: "api",
      note: "the web app assigns only to the caller (no team or colleague picker)",
    };
  }

  private async advisoryCheck(page: Page, id: string): Promise<void> {
    await ui.openTicket(page, id);
    const region = page.getByRole("region", { name: "Applicability" });
    await region.getByRole("button", { name: "Run check" }).click();
    await expect(region.getByText("Check finished.")).toBeVisible({ timeout: 30_000 });
  }

  /**
   * LV-020 writes every decision as "reject" (live.py compares with "approved"); the
   * seed's notes are approvals, so a decision is an approval unless the item ends rejected.
   * A leaver only removes access and needs no approval in KNOTS: IAM records the
   * decision with the state control.
   */
  private async decide(
    item: PlanItem,
    page: Page,
    id: string,
    step: Step,
  ): Promise<{ via: Via; note?: string }> {
    const approve = step.action === "approve" || item.stage !== "rejected";
    const waiting = await ui.openInbox(page);
    const card = ui.inboxCard(waiting, id);
    await expect(
      card
        .or(waiting.getByText(/^(\d+ requests?|Nothing is waiting for your decision\.)$/))
        .first(),
    ).toBeVisible();
    if ((await card.count()) === 0) {
      const ticket = await this.observe(id);
      if (ticket?.type === "leaver") {
        for (const member of await this.members(ticket.assignmentGroupId)) {
          if (!(await this.works(member, ticket))) continue;
          await ui.moveTo(await this.cast.page(member), id, approve ? "approved" : "rejected");
          return {
            via: "ui",
            note: `a leaver needs no approval; ${member} moved it to ${approve ? "Approved" : "Rejected"}`,
          };
        }
      }
      throw new Blocked(
        `${id} is in nobody's Approvals inbox (${ticket?.type ?? "?"}: its approval steps need a data owner or approver with a login)`,
      );
    }
    const note = step.str("note") ?? "Approved.";
    await ui.decideCard(page, card, approve ? "approve" : "reject", note);
    return { via: "ui" };
  }

  private async runAction(
    page: Page,
    id: string,
    step: Step,
  ): Promise<{ via: Via; note?: string }> {
    const action = await this.action(step.str("actionId") ?? "");
    const params = step.obj("params");
    const me = await this.cast.me(step.actor);
    const allowed = highestRiskIndex(me.roles);
    if (RISK_ORDER.indexOf(action.riskClass) > allowed) {
      throw new Blocked(
        `${step.actor} (${me.roles.join(", ")}) may request at most ${RISK_ORDER[allowed] ?? "no"} risk; ${action.id} is ${action.riskClass}`,
        false,
      );
    }
    const stillWaitingFromAnEarlierRun = (await this.cast.runs(step.actor, id)).find(
      (r) => r.actionId === action.id && !r.dryRun && r.status === "waiting_for_approval",
    );
    if (stillWaitingFromAnEarlierRun !== undefined) {
      const approvers = await this.approveRun(id, action.title, step.actor);
      await this.finished(step.actor, id, action.id);
      return { via: "ui", note: `the earlier request approved by ${approvers}` };
    }
    await ui.openTicket(page, id);
    const actions = page.getByRole("region", { name: "Actions", exact: true });
    await actions.getByRole("button", { name: "All actions…" }).click();
    await page
      .getByRole("dialog", { name: "All actions" })
      .getByRole("button", { name: new RegExp(`^${action.title}`) })
      .first()
      .click();
    const run = page.getByRole("region", { name: `Run: ${action.title}` });
    await expect(run).toBeVisible();
    for (const [name, value] of Object.entries(params)) {
      const field = run.getByLabel(new RegExp(`^${PARAM_LABELS[name] ?? name}`)).first();
      const tag = await field.evaluate((el) => el.tagName.toLowerCase());
      if (tag === "select") await field.selectOption(String(value));
      else if (Array.isArray(value)) await field.fill(value.map(String).join("\n"));
      else await field.fill(String(value));
    }
    const preview = run.getByRole("button", { name: "Preview targets (dry run)" });
    if (await preview.isVisible().catch(() => false)) {
      await preview.click();
      await reviewDryRun(page, run, action.id);
    }
    const request = run.getByRole("button", { name: "Request approval" });
    const runNow = run.getByRole("button", { name: "Run action" });
    await expect(request.or(runNow).first()).toBeEnabled({ timeout: 30_000 });
    let note = "";
    if (await request.isVisible()) {
      await request.click();
      const approver = await this.approveRun(id, action.title, step.actor);
      note = `approved by ${approver}`;
    } else {
      await runNow.click();
    }
    await this.finished(step.actor, id, action.id);
    return note === "" ? { via: "ui" } : { via: "ui", note };
  }

  private async finished(actor: string, id: string, actionId: string): Promise<void> {
    const status = async () =>
      (await this.cast.runs(actor, id)).find((r) => r.actionId === actionId && !r.dryRun)?.status ??
      "none";
    await expect
      .poll(status, { timeout: 120_000, intervals: [1000, 2000] })
      .toMatch(/^(succeeded|failed|rejected|cancelled)$/);
    const final = await status();
    if (final !== "succeeded") throw new Error(`${actionId} ended ${final}`);
  }

  /**
   * The four-eyes decision in the Approvals inbox: each step by another person (a
   * critical action or one above its blast radius needs two).
   */
  private async approveRun(id: string, title: string, requester: string): Promise<string> {
    const approvers: string[] = [];
    for (const approver of ["msteiner", "pfrei", "kzimmermann", "rkeller", "sbrunner"]) {
      if (approver === requester) continue;
      const page = await this.cast.page(approver);
      const waiting = await ui.openInbox(page);
      const card = ui.inboxCard(waiting, id, title).first();
      if ((await card.count()) === 0) continue;
      await ui.approveCard(page, card, `Four-eyes: ${title} on ${id} checked.`);
      approvers.push(approver);
      const runs = await this.cast.runs(requester, id);
      if (!runs.some((r) => r.status === "waiting_for_approval")) break;
    }
    if (approvers.length === 0) throw new Error(`nobody could approve ${title} on ${id}`);
    return approvers.join(" and ");
  }

  /**
   * Opens the work item of a creating step. The first assign step after it may be the
   * creator taking it, which needs membership of the team (`selfAssign`).
   */
  private async create(
    item: PlanItem,
    index: number,
    step: Step,
  ): Promise<{ via: Via; note?: string }> {
    const def = item.definition;
    const field = (key: string): string | undefined =>
      step.str(key) ??
      (def !== null && typeof def[key] === "string" ? (def[key] as string) : undefined);
    const type = field("type") ?? item.target.type;
    const title = field("title") ?? item.target.title;
    const priority = field("priority") ?? item.target.priority;
    const classification = field("classification") ?? item.target.classification;
    const team = field("team") ?? item.target.team ?? "";
    const parentId = field("parentId") ?? null;
    const descriptionMd = withAdvisoryCriteria(field("descriptionMd") ?? "", def);
    const services =
      def !== null && Array.isArray(def["services"])
        ? def["services"].filter((s): s is string => typeof s === "string")
        : [];
    const dueAt = field("dueAt");
    let actor = step.actor;
    let note: string | undefined;

    if (
      type === "security_report" ||
      (["access_request", "firewall_request"].includes(type) &&
        item.target.requester !== null &&
        def?.["source"] === "portal")
    ) {
      return this.portalExtra(item, step, type);
    }
    if (actor === "vibesoar" || (await this.cast.me(actor).catch(() => null)) === null) {
      note = `${actor} stands for the threat intel feed; ${SYSTEM_CREATOR} registers it`;
      actor = SYSTEM_CREATOR;
    }
    let me = await this.cast.me(actor);
    if (me.roles.length === 1 && me.roles[0] === "employee") {
      note = `${actor} has no ticket.create (employee); ${SYSTEM_CREATOR} opens it for them`;
      actor = SYSTEM_CREATOR;
      me = await this.cast.me(actor);
    }
    const page = await this.cast.page(actor);
    const formTypes = new Set(me.roles.flatMap((r) => FORM_TYPES[r] ?? []));
    const nextAssign = item.steps.findIndex((s, i) => i > index && s.action === "assign");
    const assignStep = nextAssign >= 0 ? item.steps[nextAssign] : undefined;
    const selfAssign =
      assignStep !== undefined &&
      assignStep.actor === actor &&
      assignStep.str("assignee") === actor &&
      !me.groupIds.includes(team);
    const dueDate = dueAt === undefined ? undefined : dueAt.slice(0, 10);
    if (formTypes.has(type) && parentId === null && !selfAssign) {
      const id = await ui.createByForm(page, {
        type,
        title,
        descriptionMd,
        priority,
        classification,
        teamName: await this.teamName(team),
        ...(dueDate !== undefined && type !== "threat_advisory" ? { dueDate } : {}),
        services,
      });
      this.remember(item, id);
      return note === undefined ? { via: "ui" } : { via: "ui", note };
    }
    const reasons: string[] = [];
    if (!formTypes.has(type)) reasons.push(`the create form does not offer ${type} to ${actor}`);
    if (parentId !== null) reasons.push("the create form has no parent field");
    if (selfAssign) reasons.push(`${actor} takes it in a team he is not in`);
    const body: Record<string, string | string[]> = {
      type,
      title,
      descriptionMd,
      priority,
      classification,
      assignmentGroupId: team,
    };
    if (parentId !== null) body["parentId"] = parentId;
    if (selfAssign) body["assigneeId"] = actor;
    if (dueAt !== undefined) body["dueAt"] = dueAt;
    if (services.length > 0) body["serviceIds"] = services;
    const created = await this.cast.apiWrite(actor, "POST", "/tickets", body);
    const id =
      typeof created === "object" && created !== null && !Array.isArray(created)
        ? created["id"]
        : null;
    if (typeof id !== "string") throw new Error("createTicket answered without an ID");
    this.remember(item, id);
    if (selfAssign) {
      this.doneByCreation.add(`${item.seedTicketId}#${nextAssign}`);
      this.save();
    }
    return { via: "api", note: [note, ...reasons].filter((n) => n !== undefined).join("; ") };
  }

  private remember(item: PlanItem, id: string): void {
    this.created.set(item.seedTicketId, id);
    this.save();
    this.log(
      `  created ${id}${item.ticketId !== null && item.ticketId !== id ? ` (planned ${item.ticketId})` : ""}`,
    );
  }

  private async portalReport(item: PlanItem, step: Step): Promise<{ via: Via; note?: string }> {
    const page = await this.cast.page(step.actor);
    const id = await portalReportForm(page, {
      category:
        step.str("category") === "phishing" ? "phishing_mail" : (step.str("category") ?? "other"),
      affected: ["My mailbox"],
      description: quoted(step.str("descriptionMd") ?? step.str("title") ?? ""),
    });
    if (id !== step.str("ticketId"))
      this.log(`  portal report ${id} (planned ${step.str("ticketId") ?? "?"})`);
    this.created.set(step.str("ticketId") ?? item.seedTicketId, id);
    this.save();
    return { via: "ui" };
  }

  /**
   * An extra the requester files on the portal. The portal names the item itself; the
   * reset finds an extra by its seed title, so the team that works it renames it (read
   * with its own session, once it shows). The portal sets the priority by its routing
   * rules; triage sets the seed's.
   */
  private async portalExtra(
    item: PlanItem,
    step: Step,
    type: string,
  ): Promise<{ via: Via; note?: string }> {
    const def = item.definition ?? {};
    const description = quoted(
      typeof def["descriptionMd"] === "string" ? def["descriptionMd"] : item.target.title,
    );
    const page = await this.cast.page(step.actor);
    let id: string;
    if (type === "security_report") {
      const report = REPORTS[item.seedTicketId] ?? {
        category: "other",
        affected: ["Nothing that I know of"],
      };
      id = await portalReportForm(page, { ...report, description });
    } else if (type === "access_request") {
      const access = ACCESS[item.seedTicketId];
      if (access === undefined) throw new Error(`no portal form data for ${item.seedTicketId}`);
      id = await portalAccessForm(page, { ...access, justification: description });
    } else {
      const firewall = FIREWALL[item.seedTicketId];
      if (firewall === undefined) throw new Error(`no portal form data for ${item.seedTicketId}`);
      id = await portalFirewallForm(page, { ...firewall, justification: description });
    }
    this.remember(item, id);
    const renamer = RENAMERS[type] ?? "avogel";
    let shown: TicketView | null = null;
    for (let i = 0; i < 10 && shown === null; i += 1) {
      shown = await this.cast.ticket(renamer, id);
      if (shown === null) await page.waitForTimeout(1000);
    }
    if (shown === null) throw new Error(`${renamer} cannot see ${id} to rename it`);
    const notes: string[] = [];
    if (shown.title !== item.target.title) {
      await this.cast.apiWrite(renamer, "PATCH", `/tickets/${id}`, { title: item.target.title });
      notes.push(
        `${renamer} renamed the portal's title to the seed title (via api; LV-020's reset finds extras by title)`,
      );
    }
    if (shown.priority !== item.target.priority && (await this.works(renamer, shown))) {
      await ui.changeSeverity(
        await this.cast.page(renamer),
        id,
        item.target.priority,
        "Triage: set to the priority this report needs.",
      );
      notes.push(`${renamer} set the priority at triage`);
    }
    if (notes.length > 0) return { via: "ui", note: notes.join("; ") };
    return { via: "ui" };
  }

  /**
   * A. Vogel triages the report: she opens the incident with her write-up on the create
   * form (its number is the planned one, and enrichment reads the entities in its
   * description; the conversion dialog's new incident has no description), then joins the
   * report to it on the report's Triage panel ("Join an existing incident").
   */
  private async convert(item: PlanItem, step: Step): Promise<{ via: Via; note?: string }> {
    const reportId = this.created.get(step.str("ticketId") ?? "") ?? step.str("ticketId") ?? "";
    const page = await this.cast.page(step.actor);
    let incidentId = this.created.get(item.seedTicketId);
    if (incidentId === undefined || (await this.observe(incidentId)) === null) {
      incidentId = await ui.createByForm(page, {
        type: "incident",
        title: step.str("title") ?? item.target.title,
        descriptionMd: step.str("descriptionMd") ?? "",
        priority: step.str("priority") ?? item.target.priority,
        classification: step.str("classification") ?? item.target.classification,
        teamName: await this.teamName(step.str("team") ?? item.target.team ?? "soc-l1"),
      });
      this.remember(item, incidentId);
    }
    await ui.openTicket(page, reportId);
    const triage = page.getByRole("region", { name: "Triage" });
    await triage.getByRole("button", { name: "Convert to incident" }).click();
    await triage.getByRole("radio", { name: "Join an existing incident" }).check();
    await triage.getByLabel("Incident ID").fill(incidentId);
    await triage
      .getByLabel("Internal note")
      .fill(`Converted into ${incidentId}: same campaign, see there.`);
    await triage.getByRole("button", { name: "Convert to incident" }).last().click();
    await expect(
      triage.getByRole("status").filter({ hasText: "The report joined the incident" }),
    ).toBeVisible({ timeout: 30_000 });
    return { via: "ui", note: `the incident from the create form, the report joined to it` };
  }
}

const PARAM_LABELS: Record<string, string> = {
  deviceIds: "Devices",
  isolationType: "Isolation type",
  comment: "Comment",
  ipAddresses: "IP addresses",
  messageIds: "Mails",
  purgeType: "Purge type",
  sender: "Sender",
  note: "Note",
  reason: "Reason",
};

/** Who renames a portal item to its seed title, per type (works the team it goes to). */
const RENAMERS: Record<string, string> = {
  security_report: "avogel",
  access_request: "lhofer",
  firewall_request: "bfrei",
};

/** The text the person typed: the quoted lines of the seed's description, if any. */
function quoted(markdown: string): string {
  const lines = markdown
    .split("\n")
    .filter((l) => l.startsWith("> "))
    .map((l) => l.slice(2));
  return (lines.length > 0 ? lines.join("\n") : markdown).trim();
}

const REPORTS: Record<string, { category: string; affected: string[] }> = {
  "SEC-RPT-48216": { category: "lost_badge", affected: ["Access to a building"] },
  "SEC-RPT-48266": {
    category: "suspicious_call",
    affected: ["My phone", "My account or password"],
  },
  "SEC-RPT-48268": { category: "other", affected: ["Nothing that I know of"] },
};

/** Start and end in days from today (Zurich): the portal refuses a start in the past and
 * a privileged period over one year, so fixed dates expire with the calendar. */
const ACCESS: Record<
  string,
  { search: string; entitlement: RegExp; forName?: string; start: number; end?: number }
> = {
  "ACC-REQ-48246": {
    search: "Finance",
    entitlement: /^GG-ZH-Finance/,
    forName: "Tim Meyer",
    start: 0,
  },
  "ACC-REQ-48258": {
    search: "payments",
    entitlement: /Payments Hub: release payments/,
    start: 0,
    end: 362,
  },
};

/** FW-REQ-48265: the seed names Regulatory Reporting PROD (AT-1441), which the CMDB mock
 * does not have; the employees' catalog offers the Finance server zone, the closest. */
const FIREWALL: Record<
  string,
  { environment: string; service: string; source: string; destination: string }
> = {
  "FW-REQ-48265": {
    environment: "PROD (production)",
    service: "sftp",
    source: "Srv-Finance",
    destination: "Internet",
  },
};

const CATEGORY_LABELS: Record<string, string> = {
  phishing_mail: "Suspicious mail (phishing)",
  suspicious_call: "Suspicious call or message",
  malware: "Malware or unusual device behaviour",
  lost_device: "Lost or stolen device",
  lost_badge: "Lost or stolen badge",
  account_compromise: "My account may be compromised",
  data_leak: "Data sent or shown to the wrong people",
  other: "Other",
};

async function next(page: Page): Promise<void> {
  await ui.main(page).getByRole("button", { name: "Continue" }).click();
}

async function confirmedId(page: Page, prefix: string): Promise<string> {
  const link = ui.main(page).getByRole("link", { name: new RegExp(`^${prefix}-\\d+$`) });
  await expect(link).toBeVisible({ timeout: 30_000 });
  return ((await link.textContent()) ?? "").trim();
}

export async function portalReportForm(
  page: Page,
  report: { category: string; affected: string[]; description: string },
): Promise<string> {
  await page.goto("/portal/report");
  const m = ui.main(page);
  await expect(m.getByRole("heading", { level: 1, name: "Report a security issue" })).toBeVisible();
  await m
    .getByRole("radio", {
      name: new RegExp(`^${ui.label(CATEGORY_LABELS, report.category).replace(/[()]/g, "\\$&")}`),
    })
    .check();
  const date = m.getByLabel("Date", { exact: true });
  if ((await date.inputValue()) === "") await date.fill(zurichDay(0));
  await next(page);
  for (const affected of report.affected) await m.getByRole("checkbox", { name: affected }).check();
  await next(page);
  await m.getByLabel("Description").fill(report.description.slice(0, 2000));
  await next(page);
  await m.getByRole("button", { name: "Send the security report" }).click();
  await expect(
    m.getByRole("heading", { level: 1, name: "Your security report has been sent" }),
  ).toBeVisible({ timeout: 30_000 });
  return confirmedId(page, "SEC-RPT");
}

async function portalFirewallForm(
  page: Page,
  rule: {
    environment: string;
    service: string;
    source: string;
    destination: string;
    justification: string;
  },
): Promise<string> {
  await page.goto("/portal/firewall");
  const m = ui.main(page);
  await expect(m.getByRole("heading", { level: 1, name: "Request a firewall rule" })).toBeVisible();
  await m.getByRole("radio", { name: rule.environment }).check();
  await m.getByLabel("Service (port and protocol)").selectOption(rule.service);
  await next(page);
  for (const [side, zone] of [
    ["Source", rule.source],
    ["Destination", rule.destination],
  ] as const) {
    const group = m.getByRole("group", { name: side, exact: true });
    await group.getByRole("radio", { name: "Zone", exact: true }).check();
    const select = group.getByLabel("Zone name");
    await expect(select.locator("option", { hasText: zone })).toHaveCount(1);
    await select.selectOption({ label: zone });
  }
  await next(page);
  const permanent = m.getByRole("radio", { name: "Permanent" });
  if ((await permanent.count()) > 0) await permanent.check();
  await next(page);
  await m.getByLabel("Justification").fill(rule.justification.slice(0, 2000));
  await next(page);
  await m.getByRole("button", { name: "Send the firewall request" }).click();
  await expect(
    m.getByRole("heading", { level: 1, name: "Your firewall request has been sent" }),
  ).toBeVisible({ timeout: 30_000 });
  return confirmedId(page, "FW-REQ");
}

async function portalAccessForm(
  page: Page,
  access: {
    search: string;
    entitlement: RegExp;
    forName?: string;
    start: number;
    end?: number;
    justification: string;
  },
): Promise<string> {
  await page.goto("/portal/access");
  const m = ui.main(page);
  await expect(m.getByRole("heading", { level: 1, name: "Request access" })).toBeVisible();
  if (access.forName !== undefined) {
    await m.getByRole("radio", { name: /^A person I manage/ }).check();
    await m.getByRole("combobox").first().selectOption({ label: access.forName });
    await next(page);
  }
  await m.getByLabel("Search the catalog").fill(access.search);
  await m.getByRole("radio", { name: access.entitlement }).first().check();
  await next(page);
  await m.getByLabel("Start").fill(zurichDay(access.start));
  if (access.end !== undefined) await m.getByLabel("End").fill(zurichDay(access.end));
  await next(page);
  await m.getByLabel("Justification").fill(access.justification.slice(0, 2000));
  await next(page);
  await m.getByRole("button", { name: "Send the access request" }).click();
  await expect(
    m.getByRole("heading", { level: 1, name: "Your access request has been sent" }),
  ).toBeVisible({ timeout: 30_000 });
  return confirmedId(page, "ACC-REQ");
}

export { ApiError };
