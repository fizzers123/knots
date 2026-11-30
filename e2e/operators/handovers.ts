import { expect } from "@playwright/test";

import { OPERATOR_DIR } from "./files";
import type { Handover, Json } from "./plan";
import type { Engine } from "./steps";
import { main } from "./ui";

export interface HandoverResult {
  team: string;
  author: string;
  status: "done" | "skipped" | "failed";
  acknowledgedBy: string | null;
  error?: string;
}

interface Written {
  id: string;
  author: string;
  notesMd: string;
  acknowledgedBy: string | null;
}

async function written(engine: Engine, team: string, reader: string): Promise<Written[]> {
  const raw = await engine.cast.get(reader, `/shift-handovers?team=${team}`);
  const items: Json[] =
    typeof raw === "object" && raw !== null && !Array.isArray(raw) && Array.isArray(raw["items"])
      ? raw["items"]
      : [];
  return items.flatMap((entry) =>
    typeof entry === "object" && entry !== null && !Array.isArray(entry)
      ? [
          {
            id: String(entry["id"]),
            author: String(entry["author"]),
            notesMd: String(entry["notesMd"]),
            acknowledgedBy:
              typeof entry["acknowledgedBy"] === "string" ? entry["acknowledgedBy"] : null,
          },
        ]
      : [],
  );
}

function plainStart(markdown: string): string {
  return markdown.replace(/[*_`]/g, "").slice(0, 30);
}

/**
 * Open cases are picked by KNOTS. A watch item or decision on a work item the author
 * cannot read is refused (another team's case): the author leaves it out.
 */
async function readableManualItems(
  engine: Engine,
  handover: Handover,
): Promise<{ ticketId: string; kind: string; note: string }[]> {
  const manual: { ticketId: string; kind: string; note: string }[] = [];
  for (const item of handover.items.filter((i) => i.kind !== "open_case")) {
    const id = engine.created.get(item.ticketId) ?? item.ticketId;
    if ((await engine.cast.ticket(handover.author, id)) !== null)
      manual.push({ ...item, ticketId: id });
  }
  return manual;
}

async function write(engine: Engine, handover: Handover): Promise<void> {
  const page = await engine.cast.page(handover.author);
  await page.goto(`/shift-handovers?team=${handover.team}`);
  await expect(
    main(page).getByRole("heading", { level: 1, name: "Shift handovers" }),
  ).toBeVisible();
  await main(page).getByRole("button", { name: "Write handover" }).click();
  await main(page).getByRole("textbox", { name: "Handover notes" }).fill(handover.notesMd);
  const manual = await readableManualItems(engine, handover);
  for (const [n, item] of manual.entries()) {
    await main(page).getByRole("button", { name: "Add watch item or decision" }).click();
    const row = main(page).getByRole("group", { name: `Item ${String(n + 1)}` });
    await row.getByLabel("Work item ID").fill(item.ticketId);
    await row.getByLabel("Kind").selectOption(item.kind);
    if (item.note !== "") await row.getByLabel("Note (optional)").fill(item.note);
  }
  await main(page).getByRole("button", { name: "Publish handover" }).click();
  await expect(
    main(page)
      .getByRole("status")
      .filter({ hasText: /published|Published/ })
      .first(),
  ).toBeVisible({ timeout: 20_000 });
}

async function acknowledge(engine: Engine, handover: Handover, who: string): Promise<void> {
  const page = await engine.cast.page(who);
  await page.goto(`/shift-handovers?team=${handover.team}`);
  const card = main(page)
    .getByRole("article")
    .filter({ hasText: plainStart(handover.notesMd) })
    .first();
  await expect(card).toBeVisible();
  await card.getByRole("button", { name: "Acknowledge handover" }).click();
  await expect(
    card
      .getByText("Handover acknowledged.")
      .or(card.getByText(/^Acknowledged by/))
      .first(),
  ).toBeVisible();
}

async function screenshotOfAuthor(engine: Engine, handover: Handover): Promise<void> {
  await (
    await engine.cast.page(handover.author)
  ).screenshot({
    path: `${OPERATOR_DIR}/failures/handover-${handover.team}-${handover.author}.png`,
    fullPage: true,
  });
}

/** The author's window at a failure is only a help: a screenshot that fails is dropped. */
async function screenshotIfPossible(engine: Engine, handover: Handover): Promise<void> {
  await screenshotOfAuthor(engine, handover).catch(() => undefined);
}

/**
 * The shift handovers of the plan (the seed's 10-27 to 10-29 handovers that name live
 * work items): the author writes each one on /shift-handovers for the shift that just
 * ended (the form's default), with the plan's notes, watch items and decisions; open
 * cases are picked by KNOTS itself. The person named acknowledges it. A handover with the
 * same author and notes is already written (a second demo-play skips it).
 */
export async function writeHandovers(
  engine: Engine,
  handovers: readonly Handover[],
  log: (line: string) => void,
): Promise<HandoverResult[]> {
  const results: HandoverResult[] = [];
  for (const handover of handovers) {
    engine.cast.story = `shift handover of ${handover.team}`;
    const result: HandoverResult = {
      team: handover.team,
      author: handover.author,
      status: "done",
      acknowledgedBy: handover.acknowledgedBy,
    };
    try {
      const before = await written(engine, handover.team, handover.author);
      const found = before.find(
        (w) => w.author === handover.author && w.notesMd === handover.notesMd,
      );
      if (found === undefined) await write(engine, handover);
      else result.status = "skipped";
      let after: Written | undefined;
      for (let i = 0; i < 10 && after === undefined; i += 1) {
        after = (await written(engine, handover.team, handover.author)).find(
          (w) => w.author === handover.author && w.notesMd === handover.notesMd,
        );
        if (after === undefined) await new Promise((done) => setTimeout(done, 1000));
      }
      if (after === undefined) throw new Error("the handover is not listed after publishing");
      if (handover.acknowledgedBy !== null && after.acknowledgedBy === null) {
        await acknowledge(engine, handover, handover.acknowledgedBy);
        result.status = "done";
      }
    } catch (error) {
      await screenshotIfPossible(engine, handover);
      result.status = "failed";
      result.error = (error instanceof Error ? error.message : String(error))
        .split("\n")
        .slice(0, 3)
        .join(" ");
    }
    log(
      `[handover ${handover.team} ${handover.author}] ${result.status}${result.error === undefined ? "" : `: ${result.error}`}`,
    );
    results.push(result);
  }
  return results;
}
