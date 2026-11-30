import { expect, test, type Page } from "@playwright/test";

import { signIn } from "../operators/session";
import { ensureBreachRulesInProd, playBreachStories } from "../src/breachRules";
import { signedInWhenAsked } from "../src/config";
import { API_URL } from "../src/env";
import { cast, person, runId } from "../src/people";
import { roleState } from "../src/roles";
import { DEMO_USERS, type DemoUser } from "../src/users";
import { changesWorld } from "../src/world";

const INCIDENT = "SEC-INC-48213";
const MINUTE = 60_000;
const NEEDED = ["nmarti", "abrunold"] as const;

function isDemoUser(login: string): login is DemoUser {
  return (DEMO_USERS as readonly string[]).includes(login);
}

const DPO = NEEDED[0];
const DEPUTY = NEEDED[1];
const ready = isDemoUser(DPO) && isDemoUser(DEPUTY);

function login(name: string): DemoUser {
  if (!isDemoUser(name)) throw new Error(`${name} is not a demo user yet (AN-015)`);
  return name;
}

/**
 * AN-014 (ADR 0028): the breach pages, against the demo; completed in AN-015 against its
 * stories (PD9) and people.
 *
 *  0. Before the file: the breach rules run in PROD (`ensureBreachRulesInProd`,
 *     src/breachRules.ts): after C14, admin1 deploys rbac demo version 3, its shadow window
 *     passes, sbrunner approves as the owner team, admin2 promotes it. Then the live breach
 *     stories (`scripts/demo_config.py --breach-stories`). On a fresh reset this takes at
 *     least 2 h on the e2e stacks (two shadow windows of 1 h).
 *  1. R. Keller (SOC L2, works SEC-INC-48213) sees the incident's personal-data breaches
 *     with their state and next deadline, and opens "Possible personal-data breach" for
 *     Example Privatbank AG with the moment of awareness and its rationale. The breach is
 *     routed to the DPO team dpo-ch; nobody else sees an "Approve" or a form there.
 *  2. N. Marti (dpo-ch, approver) takes the breach, starts the assessment, fills the form
 *     (categories from the privacy version in force, about 350 persons as an estimate, the
 *     risk evaluation, the rationale), saves it and sees the suggested rating with its
 *     inputs. She asks for the sign-off and is offered no "Sign off" herself (four-eyes).
 *  3. A. Brunold (dpo-ch deputy) signs it off.
 *  4. The FADP regime is decided as applying; the clocks show "Bank target" for the FADP
 *     report, never "Legal deadline". N. Marti writes the authority draft; A. Brunold
 *     approves it with the hash the list gave; N. Marti records the submission with a
 *     fictional FDPIC reference. She writes the letter to the persons concerned (all four
 *     sections); A. Brunold approves it; N. Marti records it as sent (350 letters, a
 *     fictional mailing reference). Then she closes the breach.
 *  5. Internal audit (auditor1) reads the breach register: the new breach is there, the
 *     rating filter keeps it, and the export shows its SHA-256. A platform admin (admin1)
 *     gets the explanation only.
 *  6. The stories (AN-015): the register holds the six history breaches (every state, both
 *     DPO teams) and the two live ones; the SEC-INC-48213 story is closed and reported, and
 *     so is the SEC-INC-48226 story (AN-046: the dpo-eu people hold `cid` clearance and
 *     their team `cid.reveal` on its own breaches). L. Schmit reads the client-identifying
 *     breach of her team unmasked and sees P. Wagner's sign-off; N. Marti (dpo-ch) does
 *     not find it; internal audit reads it with its free text masked.
 *  7. The group-bound guard: N. Marti is offered no decision on an action run or an access
 *     session in her approvals inbox, and the API refuses her one if the demo has one.
 *
 * AN-045: the DPOs, sbrunner, auditor1 and the admins hold only roles that need step-up, so
 * they sign in with none; the sign-in helpers switch their work role on with the step-up
 * (src/roles.ts, WORK_ROLES). Every breach decision here is therefore made in an
 * `approver` activated with a fresh step-up (ADR 0028 Q5), never in a default role.
 *
 * Each run opens one new breach of SEC-INC-48213 (its title carries the run id), so a
 * rerun never meets the last run's state (FT-003).
 */
const people = cast();
const title = () => `e2e AN-014 mailbox reachable (${runId()})`;
let breachId = "";

const HISTORY = ["48207", "48208", "48209", "48210", "48211", "48212"].map((n) => `SEC-PDB-${n}`);
const STORY_48213 = "Mailbox of a Finance employee reachable with stolen session cookies";
const STORY_48226 = "Client correspondence in the print provider's exfiltrated spool files";

test.describe.configure({ mode: "serial" });
test.skip(!ready, "needs AN-015's DPO people (nmarti, abrunold) in the realm and DEMO_USERS");
changesWorld(
  "one new personal-data breach of SEC-INC-48213, assessed, reported, notified and closed",
);
test.afterAll(() => people.close());

test.beforeAll(async ({ browser }) => {
  test.setTimeout(170 * MINUTE);
  /** The people the impact report names sign in first (the directory knows their teams). */
  const first = cast();
  for (const login of ["nmarti", "abrunold", "lschmit", "pwagner", "auditor1"] as const) {
    if (isDemoUser(login)) await first.page(browser, login);
  }
  await first.close();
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
  playBreachStories();
});

interface RegisterEntry {
  ticketId: string;
  title: string;
  state: string;
  parentId?: string | null;
  controllerId: string;
}

async function register(page: Page): Promise<RegisterEntry[]> {
  const found: RegisterEntry[] = [];
  let cursor = "";
  for (let i = 0; i < 10; i += 1) {
    const response = await page.request.get(
      `${API_URL}/api/v1/breaches/register?limit=200${cursor === "" ? "" : `&cursor=${encodeURIComponent(cursor)}`}`,
    );
    expect(response.ok(), `register: ${String(response.status())}`).toBe(true);
    const body = (await response.json()) as { items: RegisterEntry[]; nextCursor?: string | null };
    found.push(...body.items);
    if (!body.nextCursor) break;
    cursor = body.nextCursor;
  }
  return found;
}

function breachSection(page: Page) {
  return page.getByTestId("breach-panel");
}

/**
 * Every part of the panel loaded (assessment, clocks, drafts, notices) before a click:
 * a control used while its part still loads changes nothing.
 */
async function openBreach(page: Page) {
  await page.goto(`/tickets/${breachId}`);
  await expect(breachSection(page)).toBeVisible({ timeout: MINUTE });
  await expect(breachSection(page)).not.toContainText("Loading…", { timeout: MINUTE });
  return breachSection(page);
}

/**
 * "Sent at" starts at the current minute (the form has minute precision), and a sending
 * is never before its approval (422 sent_before_approval): open the form in the next
 * minute, as a person recording the letters later would.
 */
async function untilTheNextMinute(page: Page): Promise<void> {
  await page.waitForTimeout(61_000 - (Date.now() % 60_000));
}

test("R. Keller opens a possible personal-data breach on SEC-INC-48213", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto(`/tickets/${INCIDENT}`);
  const section = page.getByTestId("incident-breaches");
  await expect(section).toBeVisible({ timeout: MINUTE });
  await section.getByRole("button", { name: "Possible personal-data breach" }).click();
  const form = section.getByRole("form", { name: "Open a possible personal-data breach" });
  await form.getByLabel("Controller").selectOption("example-privatbank-ag");
  await form.getByLabel("Title").fill(title());
  await form
    .getByLabel("Why this is the moment of awareness")
    .fill("The stealer's log shows the mail session was taken.");
  await form.getByRole("button", { name: "Open breach" }).click();
  const created = section
    .getByRole("status")
    .filter({ hasText: "routed to the controller's DPO team" });
  await expect(created).toBeVisible();
  breachId = (await created.getByRole("link").innerText()).trim();
  expect(breachId).toMatch(/^SEC-PDB-\d+$/);
  const row = section.locator(`[data-breach="${breachId}"]`);
  await expect(row).toContainText("New");
});

test("N. Marti assesses the breach and asks for the sign-off", async ({ browser }) => {
  const page = await people.page(browser, login(DPO));
  const panel = await openBreach(page);
  await expect(
    page.getByText("Decision support, not legal advice", { exact: false }),
  ).toBeVisible();
  await panel.getByRole("button", { name: "Assign to me" }).click();
  await test.step("the transition needs the assignee: wait until the panel shows the breach assigned", async () => {
    await expect(panel.getByRole("button", { name: "Assign to me" })).toHaveCount(0);
  });
  await panel.getByRole("button", { name: "Start the assessment" }).click();
  await expect(panel).toContainText("Assessing");
  const form = panel.getByRole("form", { name: "Breach assessment" });
  await form.getByRole("checkbox", { name: /Confidentiality/ }).check();
  for (const category of ["Contact data", "Account and financial data", "Credentials"]) {
    await form.getByRole("checkbox", { name: new RegExp(category) }).check();
  }
  await form.getByRole("checkbox", { name: /Counterparties/ }).check();
  const persons = form.getByRole("group", { name: "Persons concerned (approximate)" });
  await persons.getByLabel("Number", { exact: true }).fill("350");
  const records = form.getByRole("group", { name: "Records concerned (approximate)" });
  await records.getByRole("radio", { name: "A range" }).check();
  await records.getByLabel(/^From/).fill("1200");
  await records.getByLabel(/^To/).fill("1500");
  await form.getByRole("checkbox", { name: "CH", exact: true }).check();
  await form.getByLabel("Were the data protected?").selectOption("none");
  await form.getByLabel("Likely consequences").fill("Follow-up phishing and invoice fraud.");
  await form.getByLabel("Measures taken and planned").fill("Sessions revoked, password reset.");
  await form.getByLabel("Likelihood").selectOption("high");
  await form.getByLabel("Severity").selectOption("medium");
  await form.getByLabel("Risk rating").selectOption("high");
  await form.getByLabel("Inform the persons concerned?").selectOption("yes");
  await form
    .getByLabel("Rationale")
    .fill("Invoices with IBANs of suppliers' contacts were readable.");
  await form.getByRole("button", { name: "Save revision" }).click();
  await expect(panel.getByText("Revision 1 saved.")).toBeVisible();
  const suggestion = panel.getByTestId("suggestion");
  await expect(suggestion).toContainText("Suggested by the bank's risk method");
  await expect(suggestion).toContainText("Matrix: likelihood High, severity Medium");
  await panel.getByRole("button", { name: "Ask for the sign-off" }).click();
  await expect(panel.getByTestId("sign-off")).toContainText("Waiting for approval");
  await expect(panel.getByRole("button", { name: "Sign off" })).toHaveCount(0);
});

test("A. Brunold signs the assessment off", async ({ browser }) => {
  const page = await people.page(browser, login(DEPUTY));
  /** AN-045: approver came with the step-up after the sign-in, not as a default role. */
  const state = await roleState(page.request);
  expect({ active: state.active, defaultRole: state.defaultRole }).toEqual({
    active: ["approver"],
    defaultRole: null,
  });
  const panel = await openBreach(page);
  await panel.getByRole("button", { name: "Sign off" }).click();
  await expect(panel.getByTestId("sign-off")).toContainText("Approved");
  await expect(panel).toContainText("Signed off");
});

test("the FDPIC report: bank target, draft four-eyes, submission recorded", async ({ browser }) => {
  const dpo = await people.page(browser, login(DPO));
  /**
   * The regime decisions are the compliance card's (VS-037); recorded through its route here.
   * Every regime of the breach is decided, or it never closes (obligation_undecided).
   * A decision that a regime applies names the criteria met (422 otherwise).
   */
  const decisions: [string, boolean, string[], string][] = [
    [
      "fadp-art24",
      true,
      ["controller-ch", "high-risk", "subject-information-needed"],
      "High risk for the persons concerned (FADP Art. 24(1)).",
    ],
    ["gdpr-art33", false, [], "The controller is Swiss: GDPR does not apply to it."],
    ["gdpr-art34", false, [], "The controller is Swiss: GDPR does not apply to it."],
  ];
  for (const [regimeId, applies, criteriaMet, rationale] of decisions) {
    const decided = await dpo.request.put(
      `${API_URL}/api/v1/tickets/${breachId}/reporting/${regimeId}/assessment`,
      { data: { applies, criteriaMet, rationale } },
    );
    expect(decided.ok(), `${regimeId}: ${String(decided.status())}`).toBe(true);
  }
  let panel = await openBreach(dpo);
  await panel.getByRole("button", { name: "Start notifying" }).click();
  await expect(panel).toContainText("Notifying");
  const clocks = panel.getByTestId("breach-clocks");
  const fadp = clocks.locator('[data-regime="fadp-art24"]');
  await expect(fadp.locator('[data-rule="report"]')).toContainText("Bank target");
  await expect(fadp.locator('[data-rule="report"]')).not.toContainText("Legal deadline");

  const drafts = panel.getByTestId("breach-drafts");
  await drafts.getByRole("button", { name: "Write draft" }).click();
  const draftForm = drafts.getByRole("form", { name: "Write draft" });
  await draftForm.getByLabel(/^Regime/).selectOption("fadp-art24");
  await draftForm.getByLabel(/^Report/).selectOption("report");
  await draftForm
    .getByLabel(/^Text/)
    .fill(
      "Breach of confidentiality: contact and account data of about 350 persons. Sessions revoked.",
    );
  await draftForm.getByRole("button", { name: "Save draft" }).click();
  await expect(drafts).toContainText("Waiting for approval");
  await expect(drafts.getByRole("button", { name: "Approve" })).toHaveCount(0);

  const deputy = await people.page(browser, login(DEPUTY));
  const deputyPanel = await openBreach(deputy);
  await deputyPanel.getByTestId("breach-drafts").getByRole("button", { name: "Approve" }).click();
  await expect(deputyPanel.getByTestId("breach-drafts")).toContainText("Approved");

  panel = await openBreach(dpo);
  const regime = panel.getByTestId("breach-clocks").locator('[data-regime="fadp-art24"]');
  await regime.getByRole("button", { name: "Record submission" }).click();
  const dialog = regime.getByRole("dialog");
  await dialog.getByLabel(/^Report/).selectOption("report");
  await dialog.getByLabel("Authority reference").fill(`FDPIC-E2E-${runId()}`);
  await dialog.getByRole("button", { name: "Record submission" }).click();
  await expect(regime).toContainText(`FDPIC-E2E-${runId()}`);
});

test("the letter to the persons concerned: four-eyes, recorded as sent, then closed", async ({
  browser,
}) => {
  const dpo = await people.page(browser, login(DPO));
  let panel = await openBreach(dpo);
  const notices = panel.getByTestId("breach-notices");
  await notices.getByRole("button", { name: "Write notice" }).click();
  const form = notices.getByRole("form", { name: "Write notice" });
  await form.getByLabel("What happened").fill("Your contact data was readable in a mailbox.");
  await form.getByLabel("What this may mean for you").fill("You may receive phishing mails.");
  await form.getByLabel("What we have done and what you can do").fill("We revoked the sessions.");
  await form.getByLabel("Who to contact").fill("The data protection officer of the bank.");
  await form.getByRole("button", { name: "Save notice" }).click();
  await expect(notices).toContainText("Waiting for approval");

  const deputy = await people.page(browser, login(DEPUTY));
  const deputyPanel = await openBreach(deputy);
  await deputyPanel.getByTestId("breach-notices").getByRole("button", { name: "Approve" }).click();
  await expect(deputyPanel.getByTestId("breach-notices")).toContainText("Approved");

  await untilTheNextMinute(dpo);
  panel = await openBreach(dpo);
  const list = panel.getByTestId("breach-notices");
  await list.getByRole("button", { name: "Record as sent" }).click();
  const sent = list.getByRole("form", { name: "Record as sent" });
  await sent.getByLabel("Number of recipients").fill("350");
  await sent.getByLabel("Mailing reference").fill(`MAIL-E2E-${runId()}`);
  await sent.getByRole("button", { name: "Record sending" }).click();
  await expect(list.getByTestId("notice-sent")).toContainText("Sent to 350 persons by letter");

  await panel.getByRole("button", { name: "Close the breach" }).click();
  await expect(panel).toContainText("Closed");
});

test("internal audit reads the register and exports it with its hash", async ({ browser }) => {
  const page = await people.page(browser, "auditor1");
  await page.goto("/breaches/register");
  await expect(page.getByRole("heading", { level: 1, name: "Breach register" })).toBeVisible({
    timeout: MINUTE,
  });
  const row = page.locator(`tr[data-breach="${breachId}"]`);
  await expect(row).toBeVisible();
  await expect(row).toContainText("Reported");
  await page.getByLabel("Risk rating").selectOption("high");
  await expect(row).toBeVisible();
  await page.getByLabel("Risk rating").selectOption("unlikely");
  await expect(row).toHaveCount(0);
  await page.getByRole("button", { name: "Export", exact: true }).click();
  await expect(page.getByTestId("export-hash")).toContainText(/[0-9a-f]{64}/);
});

test("a platform admin gets no register", async ({ browser }) => {
  const page = await people.page(browser, "admin1");
  await page.goto("/breaches/register");
  await expect(
    page.getByText("Only the DPO teams and internal audit read the breach register."),
  ).toBeVisible({
    timeout: MINUTE,
  });
});

test("the register holds the history and the live stories", async ({ browser }) => {
  const page = await people.page(browser, "auditor1");
  const entries = await register(page);
  const ids = new Set(entries.map((e) => e.ticketId));
  for (const id of HISTORY) expect(ids, id).toContain(id);
  const states = new Set(entries.filter((e) => HISTORY.includes(e.ticketId)).map((e) => e.state));
  expect([...states].sort()).toEqual(["assessing", "closed", "new", "notifying", "signed_off"]);
  const mailbox = entries.find((e) => e.title === STORY_48213 && e.parentId === INCIDENT);
  expect(mailbox?.state, "the SEC-INC-48213 story").toBe("closed");
  /** AN-046: the breach is cid, so internal audit reads its title masked: found by its parent. */
  const spool = entries.find((e) => e.parentId === "SEC-INC-48226");
  expect(spool?.controllerId).toBe("eu-subsidiary");
  expect(spool?.state, "the SEC-INC-48226 story (AN-046)").toBe("closed");
  await page.goto("/breaches/register");
  await expect(page.locator(`tr[data-breach="${mailbox?.ticketId ?? ""}"]`)).toContainText(
    "Reported",
    { timeout: MINUTE },
  );
});

const CID_MASK = "[CID masked]";

interface AssessmentView {
  revision: number;
  content: { rationaleMd?: string | null; dataCategories: string[] };
  signOff?: { decidedBy?: string | null } | null;
}

async function assessmentOf(page: Page, id: string): Promise<AssessmentView> {
  const response = await page.request.get(`${API_URL}/api/v1/breaches/${id}/assessment`);
  expect(response.ok(), `assessment: ${String(response.status())}`).toBe(true);
  return (await response.json()) as AssessmentView;
}

test("L. Schmit reads the client-identifying breach of her team unmasked (AN-046)", async ({
  browser,
}) => {
  const page = await people.page(browser, login("lschmit"));
  const spool = (await register(page)).find((e) => e.title === STORY_48226);
  expect(spool, "L. Schmit reads the breach of her team").toBeDefined();
  const id = spool?.ticketId ?? "";
  const ticket = await page.request.get(`${API_URL}/api/v1/tickets/${id}`);
  expect(ticket.ok()).toBe(true);
  expect(((await ticket.json()) as { classification: string }).classification).toBe("cid");
  const found = await assessmentOf(page, id);
  expect(found.content.dataCategories).toContain("client_identifying");
  expect(found.content.rationaleMd ?? "").not.toBe(CID_MASK);
  expect(found.content.rationaleMd ?? "").toContain("140 clients");
  expect(found.signOff?.decidedBy).toBe("pwagner");
  await page.goto(`/tickets/${id}`);
  await expect(breachSection(page)).toBeVisible({ timeout: MINUTE });
  await expect(breachSection(page)).toContainText("Closed", { timeout: MINUTE });
  await expect(breachSection(page)).not.toContainText(CID_MASK);
});

test("Outside dpo-eu the breach of SEC-INC-48226 is hidden or masked", async ({ browser }) => {
  const auditor = await people.page(browser, "auditor1");
  const spool = (await register(auditor)).find((e) => e.parentId === "SEC-INC-48226");
  expect(spool, "internal audit reads every breach").toBeDefined();
  const id = spool?.ticketId ?? "";
  expect(spool?.title, "the title of a cid breach without cid.reveal").toBe(CID_MASK);
  expect((await assessmentOf(auditor, id)).content.rationaleMd).toBe(CID_MASK);
  const swiss = await people.page(browser, login(DPO));
  expect((await register(swiss)).map((e) => e.ticketId)).not.toContain(id);
  const hidden = await swiss.request.get(`${API_URL}/api/v1/breaches/${id}/assessment`);
  expect(hidden.status(), "N. Marti (dpo-ch) does not find it").toBe(404);
});

test("N. Marti is offered no decision on an action run or an access session", async ({
  browser,
}) => {
  const dpo = await people.page(browser, login(DPO));
  const inbox = await dpo.request.get(`${API_URL}/api/v1/approvals/inbox?limit=200`);
  expect(inbox.ok()).toBe(true);
  const items = ((await inbox.json()) as { items: { subjectType: string }[] }).items;
  for (const kind of ["action_run", "access_session", "ticket"]) {
    expect(
      items.filter((i) => i.subjectType === kind),
      `no ${kind} in her inbox`,
    ).toEqual([]);
  }
  /**
   * If the demo has an action run or an access session waiting (the SOC's inbox), she is
   * refused it: the group-bound guard (ADR 0028 PD7), whatever the step's scope.
   */
  const soc = await people.page(browser, "pfrei");
  const waiting = await soc.request.get(`${API_URL}/api/v1/approvals/inbox?limit=200`);
  expect(waiting.ok()).toBe(true);
  const pending = (
    (await waiting.json()) as { items: { subjectType: string; approvalId?: string | null }[] }
  ).items.find((i) => ["action_run", "access_session"].includes(i.subjectType) && i.approvalId);
  test.info().annotations.push({
    type: "guard",
    description: pending
      ? `checked against a waiting ${pending.subjectType}`
      : "the demo has no waiting action run or access session: checked through the inbox only",
  });
  if (pending?.approvalId) {
    const decided = await dpo.request.post(
      `${API_URL}/api/v1/approvals/${pending.approvalId}/decision`,
      { data: { decision: "approve", note: "" } },
    );
    expect([403, 404]).toContain(decided.status());
  }
  await dpo.goto("/approvals");
  await expect(dpo.getByRole("main")).toBeVisible({ timeout: MINUTE });
  await expect(dpo.getByRole("main").getByRole("button", { name: "Approve" })).toHaveCount(0);
});
