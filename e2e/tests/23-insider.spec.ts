import { expect, test, type Page } from "@playwright/test";

import { signIn } from "../operators/session";
import { ensureBreachRulesInProd } from "../src/breachRules";
import { signedInWhenAsked } from "../src/config";
import { API_URL } from "../src/env";
import { cast, person, runId } from "../src/people";
import { changesWorld } from "../src/world";

const TRIGGER = "SEC-INC-48198";
/** The subject of the DLP alert (the seed's `insider.SUBJECT`); never shown on a page. */
const SUBJECT = "user:u10227";
/** The seeded whistleblowing case, `open` until Legal approves its start (AN-044). */
const WHISTLEBLOWING_CASE = "SEC-ITP-48201";
/** The demo's UEBA-only incident (an `openUserRiskCase` incident, seeded by AN-026). */
const UEBA_INCIDENT = process.env.KNOTS_E2E_UEBA_INCIDENT ?? "SEC-INC-48202";
const MINUTE = 60_000;
/**
 * Every name of SEC-INC-48198's subject and their device the directory knows, as AN-022's
 * property test uses them (`vibesoar_db.seed.demo.insider.SUBJECT_ALIASES`).
 */
const KNOWN_ALIASES = [
  "u10227",
  "u10227@privatbank.example",
  "Demo Employee C",
  "Demo Employee C (u10227)",
  "user:u10227",
  "LAPTOP-ZH-0322",
  "laptop-zh-0322.corp.privatbank.example",
];
/** The case's pseudonym: "Subject" and one or two letters, random per case (IR4). */
const PSEUDONYM_RE = /Subject [A-Z]{1,2}\b/;

/**
 * AN-025 (ADR 0029): the insider case pages, against the demo. Written in AN-025; AN-026
 * completed it against its people and stories, AN-047 against its investigator; AN-090
 * proves it on its slot.
 *
 *  1. E. Sutter (Insider Risk, the `cid`-cleared investigator, AN-047) opens SEC-INC-48198
 *     (the DLP incident, `cid`) and "Open insider case": the reference is prefilled, the
 *     classification offered is `cid` only (never below the trigger's, ADR 0029 IR1), and
 *     neither a subject nor the DLP kind is offered: her `cid` counts on the cases only, so
 *     she reads none of the `cid` incident's signals. Through the API a `confidential` case
 *     is refused (422 `classification_below_trigger`), P. Frei (`confidential`) opens none
 *     (403 `classification`), and E. Sutter opens it as `cid` with the `dlp_incident`
 *     trigger and the DLP alert's user. The new case SEC-ITP-… shows its pseudonym
 *     ("Subject <letter>", random per case), the trigger and the review date, and no alias
 *     of the subject anywhere on the page.
 *  2. She starts the investigation and asks HR and Legal to reveal the subject to her for
 *     14 days. She is offered no decision of her own. P. Frei reads the case masked and is
 *     offered no work on it.
 *  3. R. Keller (SOC L2) sees the case in his team queue as a stub row ("Insider risk case",
 *     team, state, dates) and, opening it, the stub only: no trigger, no subject, no alias.
 *  4. H. Baer (HR, hr-er) decides the HR step without the identity; Y. Lang (Legal) the
 *     Legal step. Neither sees the subject.
 *  5. E. Sutter now reads the banner "Revealed to you until … by … and …" with the
 *     identity, and nowhere else of the page.
 *  6. Y. Lang orders the legal hold LH-… (Legal's reference LH-2026-019) over the case and
 *     its trigger, adds the external hold "mailbox" and confirms it with the product's
 *     reference. P. Frei sees the hold banner on SEC-INC-48198, E. Sutter on the case.
 *     Y. Lang asks for a release; she is offered no decision (four-eyes), M. Kessler keeps
 *     the hold.
 *  7. A UEBA-only incident cannot be the trigger (IRG1): the API refuses with
 *     `trigger_ueba_not_allowed`, and its page offers no subject to open a case about (an
 *     `openUserRiskCase` incident has no signal); the risk page offers no insider case at all
 *     (spec 20).
 *  8. AN-044's whistleblowing start: P. Frei asks Legal on SEC-ITP-48201 (the seeded
 *     whistleblowing case, `confidential` like its report; a rerun after the first opens a
 *     new whistleblowing case through the API, the report's classification declared), Y. Lang
 *     approves with a note, and P. Frei starts the investigation.
 *  9. E. Sutter refers the DLP case to HR with HR's reference: "Referred", outcome
 *     "Referred to HR".
 *
 * From the demo (AN-026, AN-047): H. Baer (`hbaer`, `hr_case_officer`, hr-er), Y. Lang
 * (`ylang`, `legal_counsel`, legal), M. Kessler (`mkessler`, `legal_counsel`, legal) and
 * E. Sutter (`esutter`, `analyst_l2`, insider-risk, clearance `cid`) in the realm and
 * `DEMO_USERS`; the analyst `rbac` version (`config/rbac/next/`, rbac demo version 3: the
 * breach and the insider rules) promoted live after C14 (the `beforeAll` below, AN-015's
 * `ensureBreachRulesInProd`), and the `insider` version 1 that the reset activates; P. Frei
 * in `insider-risk` with `analyst_l2` at `confidential`; SEC-INC-48198's DLP signal naming
 * its subject; the seeded UEBA-only incident SEC-INC-48202 (`vibesoar_db.seed.demo.insider`;
 * `KNOTS_E2E_UEBA_INCIDENT` overrides it). The demo's own cases (SEC-ITP-48153, 48199,
 * 48201, 48203) are seeded; each run opens one new case (its summary carries the run id),
 * so a rerun never meets the last run's state (FT-003). `/legal-holds` is reached by URL
 * here; it has a menu entry since AN-041 (spec 07 checks the menu).
 */
const people = cast();
let caseId = "";
let subjectRef = "";
let pseudonym = "";

test.describe.configure({ mode: "serial" });
changesWorld("one new insider case from SEC-INC-48198, revealed, held (LH-…), referred to HR");
test.afterAll(() => people.close());

test.beforeAll(async ({ browser }) => {
  test.setTimeout(170 * MINUTE);
  /** The people the impact report names sign in first (the directory knows their teams). */
  const first = cast();
  for (const login of [
    "hbaer",
    "ylang",
    "mkessler",
    "nmarti",
    "abrunold",
    "lschmit",
    "pwagner",
    "pfrei",
    "esutter",
    "auditor1",
  ] as const) {
    await first.page(browser, login);
  }
  await first.close();
  /**
   * The analyst rbac version (rbac demo version 3, `config/rbac/next/`: the breach and the
   * insider rules) in PROD, whoever made it so: after spec 22 in a full run it is there
   * already, after a fresh reset this plays C14 and its own shadow window first (up to 160
   * minutes on the e2e stacks). Never `ensureC14InProd` on its own: it fails once version 3
   * runs.
   */
  const owner = signedInWhenAsked("sbrunner", async () =>
    (await signIn(browser, "sbrunner")).newPage(),
  );
  const promoter = signedInWhenAsked("admin2", async () => (await person(browser, "admin2")).page);
  try {
    await ensureBreachRulesInProd(owner.page, promoter.page);
  } finally {
    await owner.close();
    await promoter.close();
  }
});

/** Every alias of the subject in the page's markup: the login, the entity, the names. */
async function aliasesOnPage(page: Page): Promise<string[]> {
  const html = (await page.content()).toLowerCase();
  const login = subjectRef.replace(/^user:/, "");
  return [subjectRef, login, ...KNOWN_ALIASES].filter(
    (alias) => alias !== "" && html.includes(alias.toLowerCase()),
  );
}

async function openCase(page: Page) {
  await page.goto(`/insider-cases/${caseId}`);
  await expect(page.getByTestId("insider-case")).toBeVisible({ timeout: MINUTE });
}

test("E. Sutter opens a cid insider case from the DLP incident", async ({ browser }) => {
  const page = await people.page(browser, "esutter");
  await page.goto(`/tickets/${TRIGGER}`);
  const panel = page.getByTestId("open-insider-case");
  await expect(panel).toBeVisible({ timeout: MINUTE });
  await panel.getByRole("button", { name: "Open insider case" }).click();
  const form = panel.getByRole("form", { name: "Open insider case" });
  await test.step("the page suggests the kind from the signals the reader sees: none here, so the general kind (the API checks the DLP source in system scope, IR2)", async () => {
    await expect(form.getByLabel("Trigger")).toHaveValue("security_incident");
  });
  await expect(form.getByLabel("Incident", { exact: true })).toHaveValue(TRIGGER);
  /** Never below the trigger's classification: the `cid` incident offers `cid` only. */
  const classification = form.getByLabel("Classification");
  await expect(classification).toHaveValue("cid");
  await expect(classification.locator("option")).toHaveCount(1);
  await expect(form.getByRole("status")).toContainText(
    "No user is named in this incident's signals.",
    { timeout: MINUTE },
  );
  await expect(form.getByLabel(/Subject/)).toHaveCount(0);
  expect(await aliasesOnPage(page)).toEqual([]);

  subjectRef = SUBJECT;
  /**
   * Step 1 opens the case through the API. SEC-INC-48198 is `cid`, a signal is read at the
   * higher of its own and its ticket's class (`vibesoar_policy.signals.signal_resource`), and
   * E. Sutter's `cid` counts on insider cases only (ADR 0029 IR3 amendment): she reads no
   * signal of the incident, so the form names no subject (deny by default, shown here). The
   * server checks the subject against the trigger in system scope (IRG4), her masked read of
   * the trigger (IRG5) and the classification against the incident's (IR1).
   */
  const body = (classification: string) => ({
    trigger: {
      kind: "dlp_incident",
      reference: TRIGGER,
      summary: `The subject copied a client list to a USB stick, per the DLP alert (${runId()}).`,
    },
    subjectEntityId: SUBJECT,
    assignmentGroupId: "insider-risk",
    classification,
  });
  const below = await page.request.post(`${API_URL}/api/v1/insider-cases`, {
    data: body("confidential"),
  });
  expect(below.status(), await below.text()).toBe(422);
  const refused = (await below.json()) as { details?: { reason?: string; floor?: string } };
  expect(refused.details?.reason).toBe("classification_below_trigger");
  expect(refused.details?.floor).toBe("IR1");

  /** P. Frei is cleared for `confidential` only: a `cid` case needs a `cid`-cleared opener. */
  const frei = await people.page(browser, "pfrei");
  const notCleared = await frei.request.post(`${API_URL}/api/v1/insider-cases`, {
    data: body("cid"),
  });
  expect(notCleared.status(), await notCleared.text()).toBe(403);

  const opened = await page.request.post(`${API_URL}/api/v1/insider-cases`, {
    data: body("cid"),
  });
  expect(opened.status(), await opened.text()).toBe(201);
  const created = (await opened.json()) as { ticketId?: string; classification?: string };
  caseId = created.ticketId ?? "";
  expect(caseId).toMatch(/^SEC-ITP-\d+$/);
  expect(created.classification).toBe("cid");

  await openCase(page);
  const view = page.getByTestId("insider-case");
  await expect(view.getByRole("heading", { level: 1 })).toHaveText("Insider risk case");
  await expect(view).toContainText(PSEUDONYM_RE);
  pseudonym = ((await view.innerText()).match(PSEUDONYM_RE) ?? [""])[0];
  expect(pseudonym).toMatch(PSEUDONYM_RE);
  await expect(view).toContainText("DLP incident");
  await expect(view).toContainText("Review date");
  expect(await aliasesOnPage(page)).toEqual([]);
});

test("E. Sutter starts the investigation and asks HR and Legal for a reveal", async ({
  browser,
}) => {
  const page = await people.page(browser, "esutter");
  await openCase(page);
  await page.getByRole("button", { name: "Start the investigation" }).click();
  await expect(page.getByTestId("insider-case")).toContainText("Investigating");
  const reveals = page.getByTestId("insider-reveals");
  await reveals.getByRole("button", { name: "Request a reveal" }).click();
  const form = reveals.getByRole("form", { name: "Request a reveal" });
  await form
    .getByLabel("Reason")
    .fill("HR needs to know whether the DLP alert matches an open HR referral.");
  await form.getByRole("button", { name: "Ask HR and Legal" }).click();
  await expect(reveals.locator('[data-stage="requested"]')).toBeVisible();
  await expect(reveals.getByRole("button", { name: "Approve" })).toHaveCount(0);
  expect(await aliasesOnPage(page)).toEqual([]);

  /** P. Frei, of the team at `confidential`: the `cid` case masked, no work offered. */
  const frei = await people.page(browser, "pfrei");
  await openCase(frei);
  await expect(frei.getByTestId("insider-case")).toContainText("Investigating");
  await expect(frei.getByRole("form", { name: "Refer the case" })).toHaveCount(0);
  await expect(frei.getByRole("button", { name: "Request a reveal" })).toHaveCount(0);
  expect(await aliasesOnPage(frei)).toEqual([]);
});

test("R. Keller sees the stub row and the stub, never the case", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto("/queues/soc-l2");
  const stubs = page.getByRole("list", { name: "Insider risk cases" });
  await expect(stubs).toBeVisible({ timeout: MINUTE });
  const row = stubs.locator(`[data-stub="${caseId}"]`);
  await expect(row).toContainText("Insider risk case");
  await expect(row).toContainText("Investigating");
  expect(await aliasesOnPage(page)).toEqual([]);
  await row.getByRole("link", { name: caseId }).click();
  const stub = page.getByTestId("insider-stub");
  await expect(stub).toBeVisible({ timeout: MINUTE });
  await expect(page.getByTestId("insider-case")).toHaveCount(0);
  await expect(page.getByText("DLP incident")).toHaveCount(0);
  await expect(page.getByText(pseudonym)).toHaveCount(0);
  expect(await aliasesOnPage(page)).toEqual([]);
  await test.step("the ticket page sends an insider case to its own page, never through getTicket", async () => {
    await page.goto(`/tickets/${caseId}`);
    await expect(page).toHaveURL(new RegExp(`/insider-cases/${caseId}$`));
    await expect(page.getByTestId("insider-stub")).toBeVisible({ timeout: MINUTE });
  });
});

test("H. Baer decides the HR step, then Y. Lang the Legal step, without the identity", async ({
  browser,
}) => {
  const hr = await people.page(browser, "hbaer");
  await openCase(hr);
  const hrReveals = hr.getByTestId("insider-reveals");
  const hrStep = hrReveals.getByRole("group", { name: "Decide the HR step" });
  await hrStep.getByLabel("Note (one line)").fill("Matches the open referral's scope.");
  await hrStep.getByRole("button", { name: "Approve" }).click();
  await expect(hrReveals.locator('[data-stage="hr_approved"]')).toBeVisible();
  expect(await aliasesOnPage(hr)).toEqual([]);

  const legal = await people.page(browser, "ylang");
  await openCase(legal);
  const legalReveals = legal.getByTestId("insider-reveals");
  await legalReveals
    .getByRole("group", { name: "Decide the Legal step" })
    .getByRole("button", { name: "Approve" })
    .click();
  await expect(legalReveals.locator('[data-stage="approved"]')).toBeVisible();
  await expect(legal.getByTestId("reveal-banner")).toHaveCount(0);
  expect(await aliasesOnPage(legal)).toEqual([]);
});

test("E. Sutter reads the reveal banner with the identity, and only there", async ({ browser }) => {
  const page = await people.page(browser, "esutter");
  await openCase(page);
  const banner = page.getByTestId("reveal-banner");
  await expect(banner).toBeVisible({ timeout: MINUTE });
  await expect(banner).toContainText(/Revealed to you until .+ by .+ and .+\./);
  await expect(banner).toContainText(subjectRef);
  const outside = await page.evaluate(() => {
    const clone = document.body.cloneNode(true) as HTMLElement;
    clone.querySelector('[data-testid="reveal-banner"]')?.remove();
    return clone.innerHTML.toLowerCase();
  });
  expect(outside).not.toContain(subjectRef.toLowerCase());
});

test("Y. Lang orders a legal hold, confirms its external hold, and a release needs four eyes", async ({
  browser,
}) => {
  const legal = await people.page(browser, "ylang");
  await legal.goto("/legal-holds");
  await legal.getByRole("button", { name: "Order a legal hold" }).click();
  const form = legal.getByRole("form", { name: "Order a legal hold" });
  await form.getByLabel("Legal's reference").fill("LH-2026-019");
  await form
    .getByLabel("Reason")
    .fill(`Legal's matter on the client list requires the evidence to be kept (${runId()}).`);
  await form.getByLabel(/Work items/).fill(`${caseId}, ${TRIGGER}`);
  await form.getByRole("button", { name: "Order the hold" }).click();
  const done = legal.getByRole("status").filter({ hasText: "Legal hold ordered" });
  await expect(done).toBeVisible();
  const holdId = ((await done.innerText()).match(/LH-\d+/) ?? [""])[0];
  expect(holdId).toMatch(/^LH-\d+$/);

  const card = legal.getByRole("article", { name: `Legal hold ${holdId}` });
  const add = card.getByRole("form", { name: "Add an external hold" });
  await add.getByLabel("Product (id)").fill("exchange");
  await add.getByLabel(/What to hold/).fill(`${pseudonym}'s mailbox`);
  await add.getByRole("button", { name: "Add an external hold" }).click();
  const confirm = card.getByRole("form", { name: "Confirm" });
  await confirm.getByLabel("The product's reference").fill(`EXO-LH-${runId()}`);
  await confirm.getByRole("button", { name: "Confirm" }).click();
  await expect(card).toContainText(`EXO-LH-${runId()}`);

  const team = await people.page(browser, "pfrei");
  await team.goto(`/tickets/${TRIGGER}`);
  await expect(team.getByTestId("legal-hold-panel")).toContainText(holdId, {
    timeout: MINUTE,
  });
  const investigator = await people.page(browser, "esutter");
  await openCase(investigator);
  await expect(investigator.getByTestId("legal-hold-panel")).toContainText(holdId);

  await card.getByRole("button", { name: "Request the release" }).click();
  const release = card.getByRole("form", { name: "Request the release" });
  await release
    .getByLabel("Reason")
    .fill("e2e: the release request of the demo, kept by the second counsel.");
  await release.getByRole("button", { name: "Request the release" }).click();
  await expect(card).toContainText("Release requested");
  await expect(card.getByRole("group", { name: "Decide the release" })).toHaveCount(0);

  const second = await people.page(browser, "mkessler");
  await second.goto("/legal-holds");
  const secondCard = second.getByRole("article", { name: `Legal hold ${holdId}` });
  await secondCard
    .getByRole("group", { name: "Decide the release" })
    .getByRole("button", { name: "Keep the hold" })
    .click();
  await expect(secondCard).toContainText("Active");
});

test("a UEBA-only incident is never a trigger (IRG1)", async ({ browser }) => {
  const page = await people.page(browser, "pfrei");
  const refused = await page.request.post(`${API_URL}/api/v1/insider-cases`, {
    data: {
      trigger: {
        kind: "security_incident",
        reference: UEBA_INCIDENT,
        summary: "e2e: a UEBA score is never the reason a case opens.",
      },
      subjectEntityId: subjectRef,
      assignmentGroupId: "insider-risk",
    },
  });
  expect(refused.status()).toBe(422);
  const body = (await refused.json()) as { details?: { reason?: string; floor?: string } };
  expect(body.details?.reason).toBe("trigger_ueba_not_allowed");
  expect(body.details?.floor).toBe("IRG1");
  await test.step("the page offers no subject either: an incident opened from a score has no signal", async () => {
    await page.goto(`/tickets/${UEBA_INCIDENT}`);
    const panel = page.getByTestId("open-insider-case");
    await panel.getByRole("button", { name: "Open insider case" }).click();
    const form = panel.getByRole("form", { name: "Open insider case" });
    await expect(form.getByRole("status")).toContainText(
      "No user is named in this incident's signals.",
      { timeout: MINUTE },
    );
    await expect(form.getByLabel(/Subject/)).toHaveCount(0);
  });
});

test("P. Frei asks Legal to start a whistleblowing case, Y. Lang approves, she starts it", async ({
  browser,
}) => {
  const page = await people.page(browser, "pfrei");
  /**
   * AN-044 (ADR 0029 IR2): a whistleblowing case leaves `open` only after Legal approved its
   * start. The seeded SEC-ITP-48201 waits for it after a reset; once a run started it, a rerun
   * opens a new whistleblowing case (its report declared `confidential`, AN-047), so a rerun
   * never meets the last run's state (FT-003).
   */
  let target = WHISTLEBLOWING_CASE;
  const seeded = await page.request.get(`${API_URL}/api/v1/insider-cases/${WHISTLEBLOWING_CASE}`);
  const found = seeded.ok()
    ? ((await seeded.json()) as { state?: string; startApprovals?: { status?: string }[] })
    : {};
  const asked = found.startApprovals ?? [];
  if (found.state !== "open" || asked.some((a) => a.status !== "rejected")) {
    const opened = await page.request.post(`${API_URL}/api/v1/insider-cases`, {
      data: {
        trigger: {
          kind: "whistleblowing_report",
          reference: `WB-E2E-${runId()}`,
          summary: `A whistleblowing report names a person; the report stays there (${runId()}).`,
        },
        subjectEntityId: SUBJECT,
        assignmentGroupId: "insider-risk",
        classification: "confidential",
        triggerClassification: "confidential",
      },
    });
    expect(opened.status(), await opened.text()).toBe(201);
    target = ((await opened.json()) as { ticketId?: string }).ticketId ?? "";
  }
  await page.goto(`/insider-cases/${target}`);
  await expect(page.getByTestId("insider-case")).toBeVisible({ timeout: MINUTE });
  const start = page.getByTestId("insider-start-approvals");
  await expect(start).toContainText("Legal has not been asked yet.");
  await expect(page.getByRole("button", { name: "Start the investigation" })).toHaveCount(0);
  await start.getByRole("button", { name: "Ask Legal to approve the start" }).click();
  await expect(start).toContainText("Legal is asked. The case stays open until Legal decides.");
  await expect(start.getByRole("group", { name: "Decide the start" })).toHaveCount(0);

  const legal = await people.page(browser, "ylang");
  await legal.goto(`/insider-cases/${target}`);
  const decision = legal
    .getByTestId("insider-start-approvals")
    .getByRole("group", { name: "Decide the start" });
  await expect(decision).toBeVisible({ timeout: MINUTE });
  await decision
    .getByLabel("Note (one line)")
    .fill("The report names a concrete act; the start is proportionate.");
  await decision.getByRole("button", { name: "Approve" }).click();
  await expect(legal.getByTestId("insider-start-approvals")).toContainText(
    "Legal approved the start.",
  );
  expect(await aliasesOnPage(legal)).toEqual([]);

  await page.reload();
  await expect(page.getByTestId("insider-start-approvals")).toContainText(
    "Legal approved the start.",
    { timeout: MINUTE },
  );
  await page.getByRole("button", { name: "Start the investigation" }).click();
  await expect(page.getByTestId("insider-case")).toContainText("Investigating");
});

test("E. Sutter refers the case to HR", async ({ browser }) => {
  const page = await people.page(browser, "esutter");
  await openCase(page);
  const refer = page.getByRole("form", { name: "Refer the case" });
  await refer.getByLabel("Refer to").selectOption("referred_hr");
  await refer.getByLabel("Reference of the receiving function").fill(`HR-ER-E2E-${runId()}`);
  await refer.getByRole("button", { name: "Refer the case" }).click();
  await expect(page.getByTestId("insider-case")).toContainText("Referred");
  await expect(page.getByTestId("insider-outcome")).toContainText("Referred to HR");
});
