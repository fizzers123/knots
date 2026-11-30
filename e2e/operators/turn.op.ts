import { test } from "@playwright/test";

import { PLAN_FILE } from "./files";
import { readPlan, type PlanItem } from "./plan";
import { Engine, isCreating } from "./steps";
import { Cast } from "./world";

function log(line: string): void {
  process.stdout.write(`${line}\n`);
}

/** A parent outside the plan's items is history: it exists and its people are done. */
async function prepareParent(engine: Engine, parentId: string, creator: string): Promise<void> {
  const parent = engine.item(parentId);
  if (parent === undefined) return;
  const ready = async (): Promise<boolean> => {
    const seen = await engine.cast.ticket(creator, parentId);
    if (seen === null) return false;
    return parent.target.type !== "threat_advisory" || seen.state === "applicable";
  };
  for (let index = 0; index < parent.steps.length; index += 1) {
    const step = parent.steps[index];
    if (step === undefined || isCreating(step)) continue;
    if (await ready()) return;
    const result = await engine.run(parent, index);
    log(
      `  ${parentId} step ${index + 1} ${step.action} (${step.actor}): ${result.status} via ${result.via}${result.note === undefined ? "" : `, ${result.note}`}`,
    );
  }
  if (!(await ready())) throw new Error(`${parentId} is not ready for ${creator}`);
}

function creatorOf(item: PlanItem, actor: string): string {
  return actor === "vibesoar" ? "kzimmermann" : actor;
}

/**
 * One operator turn inside the reset (`OPERATOR_COMMAND`): the reset has set the number
 * sequence and waits for the work items of one plan item (`KNOTS_PLAN_POSITION`). The
 * item's creator opens them in the web app now, so they get their planned numbers. If a
 * creation needs its parent worked first (a hunt of an incident that SOC L1 has not
 * handed to SOC L2 yet, a child of an advisory that is not Applicable yet), the parent's
 * earlier steps run first, as they would have in the real day.
 */
const OPERATOR_TURN = "operator turn";

test(OPERATOR_TURN, async ({ browser }) => {
  const plan = readPlan(PLAN_FILE);
  const position = Number(process.env["KNOTS_PLAN_POSITION"] ?? "");
  const item = plan.items.find((i) => i.position === position);
  if (item === undefined) throw new Error(`no plan item at position ${String(position)}`);
  const cast = new Cast(browser);
  cast.story = item.storyId ?? item.seedTicketId;
  const engine = new Engine(cast, plan, log);
  log(`operator turn ${String(position)}: ${item.seedTicketId} (${item.kind})`);
  try {
    for (let index = 0; index < item.steps.length; index += 1) {
      const step = item.steps[index];
      if (step === undefined || !isCreating(step)) continue;
      const parentId =
        step.str("parentId") ??
        (typeof item.definition?.["parentId"] === "string"
          ? item.definition["parentId"]
          : undefined);
      if (parentId !== undefined)
        await prepareParent(engine, parentId, creatorOf(item, step.actor));
      const result = await engine.run(item, index);
      log(
        `  step ${index + 1} ${step.action} (${step.actor}): ${result.status} via ${result.via}${result.note === undefined ? "" : `, ${result.note}`}`,
      );
    }
  } finally {
    await cast.close();
  }
});
