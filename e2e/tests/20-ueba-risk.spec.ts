import { expect, test, type Page } from "@playwright/test";

import { signIn } from "../operators/session";
import { ensureC14InProd, signedInWhenAsked } from "../src/config";
import { cast, person } from "../src/people";

/**
 * FT-020: the UEBA risk page of the demo user with the highest score, the departing
 * relationship manager u10227 (SEC-INC-48198), to the people allowed to see it.
 *
 *  1. A. Vogel (SOC L1) opens the user's entity page, follows "Open the risk page" and reads
 *     the story: the score of KNOTS Simple UEBA, the factors with their weights and evidence
 *     (off-hours sign-ins, bulk reads, unusual places, each against the peer group), the
 *     score over time, the linked work items and entities. The HR factor exists and is
 *     masked: no value anywhere on the page or in the API's answer.
 *  2. P. Frei (Insider Risk) reads the HR factor exactly when the API unmasks it for him
 *     (after the demo change C14 of 13-config): the page never shows more than the API's
 *     masking, and never less.
 *  3. P. Frei reports a possible account compromise from the page (ADR 0029 IR9, Q6 decided
 *     A; AN-023): a confidential incident for SOC L2, the first detection team, never for
 *     Insider Risk and never an insider risk case, whose context is the public factors only.
 *     The page offers no "open insider case" action.
 *
 * Needs the live reset (docs/runbook.md 2.1): u10227 is scored by the UEBA worker. C14 is
 * put in PROD first (`ensureC14InProd`, FT-094) when no earlier file did, so the file
 * passes alone on a fresh reset: up to 80 minutes then, for the shadow evaluation.
 */
const USER = "u10227";
const INCIDENT = "SEC-INC-48198";
const ENTITY = `user:${USER}`;
const RISK_PATH = `/ueba/users/${USER}`;
const HR_VALUES = /in notice period|role change in the last/i;

const MINUTE = 60_000;
const people = cast();
test.afterAll(() => people.close());

test.beforeAll(async ({ browser }) => {
  test.setTimeout(90 * MINUTE);
  /**
   * The people the impact report should name sign in first: the directory facts come with
   * a sign-in (src/config.ts). Their own cast: the wait outlasts an idle session, so the
   * steps below sign in again when theirs has ended.
   */
  const first = cast();
  await first.page(browser, "pfrei");
  await first.page(browser, "avogel");
  await first.close();
  const owner = signedInWhenAsked("sbrunner", async () =>
    (await signIn(browser, "sbrunner")).newPage(),
  );
  const promoter = signedInWhenAsked("admin2", async () => (await person(browser, "admin2")).page);
  try {
    await ensureC14InProd(owner.page, promoter.page);
  } finally {
    await owner.close();
    await promoter.close();
  }
});

interface Factor {
  id: string;
  status: string;
  points?: number | null;
}
interface Score {
  provider: string;
  score: number;
  factors: Factor[];
  restricted?: { masked: boolean; scoreWithRestricted?: number | null } | null;
}
interface Risk {
  displayName: string;
  scores: Score[];
  tickets: { id: string; via: string[] }[];
}

async function risk(page: Page): Promise<Risk> {
  const response = await page.request.get(`/api/v1${RISK_PATH}/risk`);
  expect(response.status(), await response.text()).toBe(200);
  return (await response.json()) as Risk;
}

function builtin(found: Risk): Score {
  const score = found.scores.find((s) => s.provider === "builtin");
  if (score === undefined) throw new Error("u10227 has no score of KNOTS Simple UEBA");
  return score;
}

test("SOC L1 follows the drawer to the risk page and reads the story, HR masked", async ({
  browser,
}) => {
  const page = await people.page(browser, "avogel");
  await page.goto(`/entities/${encodeURIComponent(ENTITY)}`);
  await page.getByRole("link", { name: "Open the risk page" }).click();
  await expect(page).toHaveURL(new RegExp(`${RISK_PATH}$`));

  const answer = await risk(page);
  const score = builtin(answer);
  expect(score.restricted?.masked).toBe(true);
  expect(JSON.stringify(answer)).not.toMatch(HR_VALUES);

  const main = page.getByRole("main");
  await expect(main.getByRole("heading", { level: 1 })).toHaveText(answer.displayName);
  const window = main.getByRole("region", { name: "Score: KNOTS Simple UEBA" });
  await expect(window).toContainText(`${String(score.score)} of 100`);
  await expect(window).toContainText(/restricted factor \(hr need-to-know\)/);
  for (const factor of [
    "Off-hours activity",
    "Bulk downloads or staging",
    "Unusual sign-in location",
    "Malware on own device",
  ]) {
    await expect(main.getByRole("list", { name: "Factors" })).toContainText(factor);
  }
  await expect(main.locator('[data-factor="off_hours_activity"]')).toContainText(
    "Peer group median",
  );
  await expect(main.locator('[data-factor="hr_signals"]')).toContainText(
    "Restricted (HR need-to-know)",
  );
  await expect(main.getByRole("region", { name: "Score over time" })).toBeVisible();
  await expect(main.getByRole("region", { name: "Linked work items" })).toBeVisible();
  await expect(main.getByRole("region", { name: "Linked entities" })).toBeVisible();
  await expect(main).not.toContainText(HR_VALUES);
});

test("Insider Risk reads the HR factor exactly when the API unmasks it", async ({ browser }) => {
  const page = await people.page(browser, "pfrei");
  const answer = await risk(page);
  const score = builtin(answer);
  const hr = score.factors.find((f) => f.id === "hr_signals");
  expect(hr).toBeDefined();

  await test.step("FT-094: the cid incident about the user shows no entity reference to his clearance", async () => {
    /**
     * FT-094: the history story's incident names the user it is about (its creation note's
     * entityRef is user:u10227; packages/db tests). It is `cid` and P. Frei's clearance is
     * `confidential`: he reads it masked, so its activity shows him no entity reference, and
     * the risk page lists work items only up to the reader's clearance (FT-020).
     */
    const activity = await page.request.get(`/api/v1/tickets/${INCIDENT}/activity`);
    expect(activity.status(), await activity.text()).toBe(200);
    const refs = ((await activity.json()) as { items: { entityRef?: string | null }[] }).items.map(
      (entry) => entry.entityRef,
    );
    expect(refs).not.toContain(ENTITY);
    expect(answer.tickets.map((t) => t.id)).not.toContain(INCIDENT);
  });

  await page.goto(RISK_PATH);
  const main = page.getByRole("main");
  await expect(main.getByRole("region", { name: "Linked work items" })).toBeVisible();
  await expect(main.getByRole("region", { name: "Linked work items" })).not.toContainText(INCIDENT);
  const factor = main.locator('[data-factor="hr_signals"]');
  if (score.restricted?.masked === false) {
    expect(hr?.status).not.toBe("restricted");
    await expect(main).toContainText("With the restricted factors");
    await expect(factor).not.toContainText("Restricted (HR need-to-know)");
  } else {
    expect(hr?.status).toBe("restricted");
    await expect(factor).toContainText("Restricted (HR need-to-know)");
    await expect(main).not.toContainText(HR_VALUES);
  }
});

test("the risk page opens a possible account compromise incident for SOC L2, public factors only", async ({
  browser,
}) => {
  const page = await people.page(browser, "pfrei");
  await page.goto(RISK_PATH);
  const main = page.getByRole("main");
  await test.step("ADR 0029 IRG1: the risk page offers no way to open an insider risk case", async () => {
    await expect(main.getByRole("button", { name: /insider/i })).toHaveCount(0);
    await expect(main.getByRole("link", { name: /insider/i })).toHaveCount(0);
  });
  await main.getByRole("button", { name: "Report a possible account compromise" }).click();
  const form = main.getByRole("region", { name: "Possible account compromise of this user" });
  await form
    .getByLabel("Why the account may be compromised")
    .fill("e2e FT-020: sign-ins from an unusual place after the bulk export.");
  await form.getByRole("button", { name: "Open the incident" }).click();

  await expect(page).toHaveURL(/\/tickets\/SEC-INC-\d+$/);
  const ticketId = page.url().split("/").pop() ?? "";
  const ticket = (await (await page.request.get(`/api/v1/tickets/${ticketId}`)).json()) as {
    type: string;
    classification: string;
    assignmentGroupId: string;
    title: string;
    descriptionMd: string;
  };
  expect(ticket.type).toBe("incident");
  expect(ticket.type).not.toBe("insider_case");
  expect(ticket.classification).toBe("confidential");
  expect(ticket.assignmentGroupId).toBe("soc-l2");
  expect(ticket.assignmentGroupId).not.toBe("insider-risk");
  expect(ticket.title).toMatch(
    /^UEBA risk: possible account compromise of .*, scores \d+ of 100 \((low|medium|high)\)$/,
  );
  expect(ticket.descriptionMd).toContain("possible account compromise");
  expect(ticket.descriptionMd).toContain("| Bulk downloads or staging |");
  expect(ticket.descriptionMd).toContain("| HR signals | restricted | 24 |");
  expect(ticket.descriptionMd).not.toMatch(HR_VALUES);
});
