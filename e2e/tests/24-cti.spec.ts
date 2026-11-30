import { expect, test, type Page } from "@playwright/test";

import { signIn } from "../operators/session";
import { ensureCtiSourceInProd } from "../src/ctiSource";
import { API_URL } from "../src/env";
import { pageClient } from "../src/notebooks";
import { cast } from "../src/people";
import { changesWorld } from "../src/world";

/**
 * AN-036 (ADR 0030): the CTI pages against the mock world's TAXII 2.1 server (`cti-mock`).
 * Written against the mock, not run in AN-036; AN-090 proves it on its slot.
 *
 *  1. R. Keller (SOC L2) opens the C2 203.0.113.47 of SEC-INC-48213 in the entity drawer:
 *     "Threat intelligence" names the CTI source cti-mock, the producer, the confidence, the
 *     TLP and "Active".
 *  2. On SEC-INC-48213 she reports a sighting of the C2's indicator: the preview shows the
 *     exact JSON (the bank's identity and one sighting, `where_sighted_refs` the bank, no
 *     observed data, no internal name), she confirms it with a justification, and the
 *     sighting waits for one approver who is not her. Nothing has left the bank.
 *  3. M. Steiner (approver) approves it in the inbox. The worker sends it with the writer
 *     identity and reads it back: the sighting turns "Published".
 *  4. The advisory KNOTS created from the mock's 7-Zip report (CVE-2025-0411) shows its CTI
 *     source: cti-mock, its collection and the producer; the applicability message stays as
 *     the API returns it.
 *  5. K. Zimmermann (SOC lead) opens CTI sources: cti-mock with its read collection
 *     (reports become advisories) and its publish collection. The read collection shows the
 *     last read's counts exactly as the API records them (`cti.ingested`, AN-050), or "No
 *     run recorded yet" before the first scheduled read; the publish collection is "Not
 *     read". R. Keller is refused the page.
 *
 * Needs from the demo (AN-090): demo content version 2 of `connectors` promoted (the
 * `taxii-cti` instance `cti-mock` and its writer `taxii-cti-publish`), and the optional
 * definitions `taxii-cti` and `taxii-cti-publish` in PROD: the reset's finish
 * (`scripts/demo_connectors.py --optional`) brings both to TEST and promotes `taxii-cti`;
 * the `beforeAll` below has S. Brunner (CISO office) approve the writer as the owner team
 * and admin2 promote it (`src/ctiSource.ts`, also a step of demo-play). The sighting's id is a UUIDv5 of the incident, the indicator and the instance,
 * so a second run of this file finds the sighting of the first one and checks it instead
 * of requesting it again (FT-003).
 */
const INCIDENT = "SEC-INC-48213";
const C2 = "203.0.113.47";
const C2_REF = `ip:${C2}`;
const JUSTIFICATION = "e2e AN-036: the stealer's C2 was seen at the proxy";
const MINUTE = 60_000;

const people = cast();

test.describe.configure({ mode: "serial" });
changesWorld(
  "a sighting of the C2 indicator of SEC-INC-48213 published to the mock's knots-sightings collection (once: its id is fixed)",
);
test.afterAll(() => people.close());

test.beforeAll(async ({ browser }) => {
  test.setTimeout(5 * MINUTE);
  /**
   * S. Brunner holds only `approver`, outside the cast of DEMO_USERS: signed in as 22 and
   * 23 sign him in; his work role is switched on with the step-up (AN-045).
   */
  const context = await signIn(browser, "sbrunner");
  try {
    const owner = pageClient(await context.newPage(), "sbrunner");
    const promoter = pageClient(await people.page(browser, "admin2"), "admin2");
    await ensureCtiSourceInProd(owner, promoter);
  } finally {
    await context.close();
  }
});

interface Json {
  [key: string]: unknown;
}

async function json(page: Page, path: string): Promise<unknown> {
  const response = await page.request.get(`${API_URL}/api/v1${path}`);
  expect(response.ok(), `${path}: ${String(response.status())}`).toBe(true);
  return response.json();
}

/** The sighting runs of the incident (the action and its key prefix of AN-034). */
async function sightingRuns(page: Page): Promise<Json[]> {
  const runs = (await json(page, `/tickets/${INCIDENT}/action-runs`)) as Json[];
  return runs.filter(
    (r) =>
      r["actionId"] === "cti.publish_objects" &&
      String(r["idempotencyKey"]).startsWith("cti-sighting:"),
  );
}

function panel(page: Page) {
  return page.getByRole("region", { name: "CTI sightings" });
}

test("R. Keller reads the C2's CTI indicator in the entity drawer", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto(`/tickets/${INCIDENT}?entity=${encodeURIComponent(C2_REF)}`);
  const view = page.getByRole("region", { name: "Threat intelligence" });
  await expect(view).toBeVisible({ timeout: MINUTE });
  await expect(view).toContainText("CTI source cti-mock");
  await expect(view).toContainText("Matches an active indicator");
  await expect(view).toContainText(/TLP:(AMBER|GREEN|CLEAR)/);
  await expect(view).toContainText(/\d+ of 100/);
});

test("R. Keller previews and requests a sighting of the C2", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto(`/tickets/${INCIDENT}`);
  const cti = panel(page);
  await expect(cti).toBeVisible({ timeout: MINUTE });
  const indicators = cti.getByRole("list", { name: "Indicators on this incident" });
  const row = indicators.getByRole("listitem").filter({ hasText: C2 }).first();
  await expect(row).toBeVisible();

  const requestedByAnEarlierRunOfThisFile = (await sightingRuns(page)).length > 0;
  if (requestedByAnEarlierRunOfThisFile) {
    await expect(cti.getByRole("list", { name: "Sightings" }).getByRole("listitem")).toHaveCount(
      (await sightingRuns(page)).length,
    );
    return;
  }

  await row.getByRole("button", { name: /^Report sighting of indicator--/ }).click();
  const preview = cti.getByRole("group", { name: "Preview of the sighting" });
  const exact = preview.getByLabel("The exact JSON that will leave the bank");
  await expect(exact).toBeVisible({ timeout: MINUTE });
  const sent = JSON.parse((await exact.textContent()) ?? "{}") as { objects: Json[] };
  const types = sent.objects.map((o) => o["type"]);
  expect(types.sort()).toEqual(["identity", "sighting"]);
  const sighting = sent.objects.find((o) => o["type"] === "sighting") ?? {};
  const bank = sent.objects.find((o) => o["type"] === "identity") ?? {};
  expect(sighting["where_sighted_refs"]).toEqual([bank["id"]]);
  expect(sighting["created_by_ref"]).toBe(bank["id"]);
  expect(sighting).not.toHaveProperty("observed_data_refs");
  const text = JSON.stringify(sent).toLowerCase();
  for (const internal of ["laptop-zh-0412", "jmeier", "example-privatbank.example"]) {
    expect(text, `no internal value (${internal}) leaves`).not.toContain(internal);
  }
  expect(text).not.toContain('"marking-definition"');

  await preview.getByLabel("Justification").fill(JUSTIFICATION);
  await preview.getByRole("checkbox", { name: /it may leave the bank once approved/ }).check();
  await preview.getByRole("button", { name: "Request sighting" }).click();
  await expect(cti.getByRole("status")).toContainText("waits for one approver who is not you");
  const item = cti.getByRole("list", { name: "Sightings" }).getByRole("listitem").first();
  await expect(item).toContainText("Waiting for approval");
  await expect(item).toContainText("Requested by rkeller");
});

test("M. Steiner approves it and the sighting is published after the read-back", async ({
  browser,
}) => {
  test.setTimeout(5 * MINUTE);
  const requester = await people.page(browser, "rkeller");
  const [run] = await sightingRuns(requester);
  expect(run, "the sighting of the step before").toBeDefined();
  if (run?.["status"] === "waiting_for_approval") {
    const approver = await people.page(browser, "msteiner");
    await approver.goto("/approvals");
    const card = approver
      .getByRole("region", { name: "Waiting for a decision" })
      .getByRole("article")
      .filter({ hasText: INCIDENT })
      .filter({ hasText: /TAXII|sighting/i })
      .first();
    await expect(card).toBeVisible({ timeout: MINUTE });
    const note = card.getByRole("textbox", { name: /^Note/ });
    if ((await note.count()) > 0) await note.fill("e2e AN-036: no internal value, AMBER.");
    await card.getByRole("button", { name: /^Approve/ }).click();
    await expect(approver.getByRole("status").filter({ hasText: "You approved" })).toBeVisible();
  }

  await expect
    .poll(async () => (await sightingRuns(requester))[0]?.["status"], { timeout: 3 * MINUTE })
    .toBe("succeeded");
  await requester.goto(`/tickets/${INCIDENT}`);
  const item = panel(requester).getByRole("list", { name: "Sightings" }).getByRole("listitem");
  await expect(item.first()).toContainText("Published", { timeout: MINUTE });
  await expect(item.first()).toContainText("read the sighting back");
});

test("the 7-Zip advisory shows its CTI source", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  const found = (await json(page, "/search?q=7-Zip")) as Json[];
  const advisory = found.find(
    (i) => typeof i["id"] === "string" && String(i["id"]).startsWith("SEC-ADV-"),
  );
  expect(advisory, "the advisory of the mock's 7-Zip report").toBeDefined();
  await page.goto(`/tickets/${String(advisory?.["id"])}`);
  const source = page.getByRole("region", { name: "CTI source" });
  await expect(source).toBeVisible({ timeout: MINUTE });
  await expect(source).toContainText("cti-mock");
  await expect(page.getByRole("region", { name: "Applicability" })).toContainText("CVE-2025-0411");
});

test("K. Zimmermann reads the CTI sources; R. Keller may not", async ({ browser }) => {
  const lead = await people.page(browser, "kzimmermann");
  await lead.goto("/cti/instances");
  await expect(lead.getByRole("heading", { name: "Instance cti-mock" })).toBeVisible();
  const table = lead.getByRole("table", { name: "Collections of cti-mock" });
  await expect(table).toContainText("Reports become advisories");
  await expect(table).toContainText("Publish");
  await expect(lead.getByText("Configured")).toBeVisible();
  /**
   * AN-050: the read collection shows what the API recorded for its last read, the page
   * loaded after the API answered, so a read recorded in between shows on the next load.
   */
  const instances = (await json(lead, "/cti/instances")) as Json[];
  const mock = instances.find((i) => i["instanceId"] === "cti-mock");
  expect(mock, "the instance cti-mock").toBeDefined();
  const collections = (mock?.["collections"] ?? []) as Json[];
  const read = collections.find((c) => (c["directions"] as string[]).includes("read"));
  const publish = collections.find((c) => !(c["directions"] as string[]).includes("read"));
  expect(read, "a read collection").toBeDefined();
  expect(publish, "a publish-only collection").toBeDefined();
  await lead.reload();
  const readRow = table.getByRole("row").filter({ hasText: String(read?.["collectionId"]) });
  const run = (read?.["lastRun"] ?? null) as Json | null;
  if (run === null) {
    await expect(readRow).toContainText("No run recorded yet");
  } else {
    const counts = `${String(run["read"])} read, ${String(run["accepted"])} accepted, ${String(run["context"] ?? 0)} context`;
    await expect(readRow).toContainText(counts);
    expect(Number(run["accepted"])).toBeLessThanOrEqual(Number(run["read"]));
    const refused = (run["refused"] ?? {}) as Record<string, number>;
    if ((refused["tlp_red_refused"] ?? 0) > 0) await expect(readRow).toContainText("TLP:RED");
    if (Object.keys(refused).length === 0) await expect(readRow).toContainText("None refused");
  }
  const publishRow = table.getByRole("row").filter({ hasText: String(publish?.["collectionId"]) });
  await expect(publishRow).toContainText("Not read");

  const analyst = await people.page(browser, "rkeller");
  await analyst.goto("/cti/instances");
  await expect(analyst.getByRole("alert")).toContainText(
    "Only platform admins, SOC leads and auditors",
  );
});
