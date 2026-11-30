import { expect, test, type Page } from "@playwright/test";

import { API_URL } from "../src/env";
import { cast } from "../src/people";
import { zurichDay } from "../src/time";
import { approveInInbox, inboxCard, openInbox, settled } from "../src/workItems";
import { changesWorld } from "../src/world";

/**
 * Staff portal (KN-024, KN-015, KN-026): an employee reports a phishing mail, SOC L1
 * triages it into an incident, and the employee reads the outcome without the internal
 * notes; access requests with an SoD conflict and the routed approvals (line manager,
 * then the service owner). docs/demo-script.md, add-on A.
 *
 * The steps share one world (the new report and requests), so they run in file order and
 * each says which earlier step it needs.
 */
const people = cast();
changesWorld(
  "a new phishing report of jmeier, converted into an incident by avogel",
  "jmeier's access requests for payments-entry (one approved by droth and rhuber)",
);
test.afterAll(() => people.close());

const DESCRIPTION =
  "Invoice mail from billing@invoices-portal.example with a ZIP file. I opened the ZIP, nothing happened.";
const INTERNAL_COMMENT = "e2e internal comment: same sender as the SEC-INC-48213 campaign.";
const INTERNAL_NOTE = "e2e internal note: check the proxy logs of her laptop.";
const REPLY = "Thank you. It was phishing; we removed the mail and are checking your laptop.";

let reportId: string | undefined;
let incidentId: string | undefined;

function main(page: Page) {
  return page.getByRole("main");
}

async function next(page: Page): Promise<void> {
  await main(page).getByRole("button", { name: "Continue" }).click();
}

async function stepHeading(page: Page, name: string): Promise<void> {
  await expect(main(page).getByRole("heading", { level: 2, name })).toBeVisible();
}

/** The ID in the confirmation of a portal form (`SEC-RPT-…`, `ACC-REQ-…`). */
async function confirmedId(page: Page, prefix: string): Promise<string> {
  const link = main(page).getByRole("link", { name: new RegExp(`^${prefix}-\\d+$`) });
  await expect(link).toBeVisible();
  return (await link.textContent()) ?? "";
}

/** The state shown on the header of a work item (the definition after "State"). */
function headerState(page: Page) {
  return main(page)
    .getByRole("term")
    .filter({ hasText: /^State$/ })
    .first()
    .locator("xpath=following-sibling::dd[1]");
}

/** Names of the approvers: the requester's view shows roles only, never a person. */
const APPROVER_NAMES = [/droth/i, /Roth/, /rhuber/i, /Huber/, /Brunner/, /msteiner/i];

async function expectNoApproverNames(page: Page, where: string): Promise<void> {
  const text = (await main(page).textContent()) ?? "";
  for (const name of APPROVER_NAMES) expect(text, `${where}: ${String(name)}`).not.toMatch(name);
}

/** jmeier's request card in My requests. */
async function myRequestCard(page: Page, ticketId: string) {
  await page.goto("/portal/requests");
  await expect(main(page).getByRole("heading", { level: 1, name: "My requests" })).toBeVisible();
  const card = main(page).getByRole("listitem").filter({ hasText: ticketId });
  await expect(card).toHaveCount(1);
  return card;
}

test("portal: jmeier reports a phishing mail step by step", async ({ browser }) => {
  const page = await people.page(browser, "jmeier");
  await page.goto("/portal");
  await expect(
    page
      .getByRole("navigation", { name: "Main navigation" })
      .getByRole("link", { name: "Report a security issue" }),
  ).toBeVisible();
  await test.step("the first tile of the portal: category and date are preset, the form starts at step 2", async () => {
    await main(page).getByRole("link", { name: "Report a phishing mail" }).click();
    await expect(
      main(page).getByRole("heading", { level: 1, name: "Report a security issue" }),
    ).toBeVisible();
    await stepHeading(page, "Step 2 of 4: What was affected");
    await expect(main(page)).toContainText("Category: Suspicious mail (phishing).");
  });
  await test.step("back shows the preset; she corrects the date to yesterday morning", async () => {
    await main(page).getByRole("button", { name: "Back" }).click();
    await stepHeading(page, "Step 1 of 4: What happened");
    await expect(
      main(page).getByRole("radio", { name: /Suspicious mail \(phishing\)/ }),
    ).toBeChecked();
    await expect(main(page).getByLabel("Date", { exact: true })).toHaveValue(zurichDay(0));
    await main(page).getByLabel("Date", { exact: true }).fill(zurichDay(-1));
    await main(page).getByLabel("Time (optional)").fill("07:25");
  });
  await next(page);
  await stepHeading(page, "Step 2 of 4: What was affected");
  await main(page).getByRole("checkbox", { name: "My mailbox" }).check();
  await main(page).getByRole("checkbox", { name: "My laptop" }).check();
  await next(page);
  await stepHeading(page, "Step 3 of 4: Description");
  await test.step("the description is the only free text of the form", async () => {
    await expect(main(page).getByRole("textbox")).toHaveCount(1);
  });
  await main(page).getByLabel("Description").fill(DESCRIPTION);
  await next(page);
  await stepHeading(page, "Step 4 of 4: Review and send");
  await expect(main(page)).toContainText("Nothing has been sent yet.");
  await expect(main(page)).toContainText(DESCRIPTION);
  await main(page).getByRole("button", { name: "Send the security report" }).click();
  await expect(
    main(page).getByRole("heading", { level: 1, name: "Your security report has been sent" }),
  ).toBeVisible();
  reportId = await confirmedId(page, "SEC-RPT");

  const card = await myRequestCard(page, reportId);
  await expect(card).toContainText("Security report");
  await expect(card).toContainText("Received");
});

test("triage: avogel (SOC L1) converts the report into an incident", async ({ browser }) => {
  expect(reportId, "needs the report of the previous step").toBeDefined();
  const id = reportId ?? "";
  const page = await people.page(browser, "avogel");
  await test.step("the portal routes every security report to SOC L1", async () => {
    await page.goto("/queues/soc-l1");
    await settled(page);
    await main(page).getByRole("link", { name: id, exact: true }).click();
    await expect(page).toHaveURL(new RegExp(`/tickets/${id}`));
  });
  await expect(headerState(page)).toHaveText("New");
  const triage = page.getByRole("region", { name: "Triage" });
  await test.step("fewer clicks: no separate move to Triage; converting assigns the report and moves it", async () => {
    await expect(triage).toContainText(
      "New report: convert it into an incident or close it with a reason right here.",
    );
    await expect(triage).toContainText("moves it to Triage.");
  });

  await test.step("an internal comment: the team reads it, the requester never does", async () => {
    const composer = page.getByRole("form", { name: "Add a comment" });
    await composer.getByRole("textbox", { name: "Add a comment" }).fill(INTERNAL_COMMENT);
    await composer.getByRole("textbox", { name: "Add a comment" }).press("Control+Enter");
    await expect(
      page
        .getByRole("region", { name: "Activity" })
        .getByRole("article", { name: "Comment by @avogel" })
        .filter({ hasText: INTERNAL_COMMENT }),
    ).toBeVisible();
  });

  await triage.getByRole("button", { name: "Convert to incident" }).click();
  await expect(triage.getByRole("radio", { name: "Open a new incident" })).toBeChecked();
  await expect(triage.getByLabel("Incident title")).not.toHaveValue("");
  await triage.getByLabel("Priority").selectOption("high");
  await triage.getByLabel("Internal note").fill(INTERNAL_NOTE);
  await triage.getByLabel("Reply to the requester").fill(REPLY);
  await triage.getByRole("button", { name: "Convert to incident" }).last().click();
  const done = triage
    .getByRole("status")
    .filter({ hasText: "The report was converted into the new incident" });
  await expect(done).toBeVisible();
  const link = done.getByRole("link", { name: /^SEC-INC-\d+$/ });
  incidentId = (await link.textContent()) ?? undefined;
  await expect(headerState(page)).toHaveText("Converted");

  await link.click();
  await expect(page).toHaveURL(new RegExp(`/tickets/${incidentId ?? "SEC-INC"}`));
  await expect(headerState(page)).toHaveText("New");
  await expect(main(page)).toContainText("Incident");

  await page.goto(`/tickets/${id}`);
  await test.step("the history shows the step KNOTS took for her on the way (written asynchronously)", async () => {
    await expect
      .poll(
        async () => {
          await page.reload();
          const activity = page.getByRole("region", { name: "Activity" });
          await expect(activity.getByRole("list", { name: "Activity" })).toBeVisible();
          return (await activity.textContent()) ?? "";
        },
        { timeout: 30_000, intervals: [2000] },
      )
      .toMatch(/changed the state from new to triage/);
  });
});

test("portal: jmeier sees the outcome in My requests, never the internal notes", async ({
  browser,
}) => {
  expect(reportId, "needs the converted report").toBeDefined();
  const id = reportId ?? "";
  const { page, context } = await people.get(browser, "jmeier");
  const card = await myRequestCard(page, id);
  await expect(card).toContainText("Taken up as a security case");
  await expect(card).toContainText(
    "The Security team confirmed the issue and is handling it as a case.",
  );
  await expect(card).toContainText(`Reply: ${REPLY}`);

  await card.getByRole("link").first().click();
  await expect(page).toHaveURL(new RegExp(`/portal/requests/${id}$`));
  await expect(main(page)).toContainText(REPLY);
  await expect(main(page).getByRole("heading", { name: "Replies and updates" })).toBeVisible();
  for (const hidden of [INTERNAL_COMMENT, INTERNAL_NOTE, "SOC L1", "avogel"]) {
    await expect(main(page)).not.toContainText(hidden);
  }

  await test.step("the API gives the requester the same view: no internal entry, no access to the case", async () => {
    const activity = await context.request.get(`${API_URL}/api/v1/tickets/${id}/activity`);
    expect(activity.status()).toBe(200);
    const body = await activity.text();
    expect(body).not.toContain(INTERNAL_COMMENT);
    expect(body).not.toContain(INTERNAL_NOTE);
    if (incidentId !== undefined) {
      const incident = await context.request.get(`${API_URL}/api/v1/tickets/${incidentId}`);
      expect([403, 404]).toContain(incident.status());
    }
  });
});

interface AccessForm {
  search: string;
  entitlement: RegExp;
  /** Days from today; required for high-risk entitlements. */
  endInDays?: number;
  justification: string;
}

/**
 * jmeier fills "Request access" up to the review step and sends it. She manages nobody,
 * so the form skips "For whom" and asks for herself.
 */
async function requestAccess(page: Page, form: AccessForm): Promise<string> {
  await page.goto("/portal/access");
  await expect(main(page).getByRole("heading", { level: 1, name: "Request access" })).toBeVisible();
  await expect(main(page).getByRole("radio", { name: /^Myself/ })).toHaveCount(0);
  await main(page).getByLabel("Search the catalog").fill(form.search);
  await main(page).getByRole("radio", { name: form.entitlement }).check();
  await next(page);
  await expect(main(page).getByLabel("Start")).toHaveValue(zurichDay(0));
  if (form.endInDays !== undefined) {
    await main(page).getByLabel("End").fill(zurichDay(form.endInDays));
  }
  await next(page);
  await main(page).getByLabel("Justification").fill(form.justification);
  await next(page);
  await stepHeading(page, "Step 4 of 4: Review and send");
  await expect(main(page)).toContainText(
    "After you send it, the line manager and then the service owner decide.",
  );
  await main(page).getByRole("button", { name: "Send the access request" }).click();
  await expect(
    main(page).getByRole("heading", { level: 1, name: "Your access request has been sent" }),
  ).toBeVisible();
  return confirmedId(page, "ACC-REQ");
}

async function decide(page: Page, ticketId: string) {
  return page.request.post(`${API_URL}/api/v1/tickets/${ticketId}/decision`, {
    data: { decision: "approve", noteMd: "e2e: not my step" },
  });
}

let sodRequestId: string | undefined;

test("access request: jmeier asks for payments-entry and sees the SoD conflict", async ({
  browser,
}) => {
  const { page, context } = await people.get(browser, "jmeier");
  /**
   * The live world: the operators raised her request for Payments Hub: release payments
   * (the extra of seed ACC-REQ-48258, waiting for approval). Enter payments is its SoD
   * counterpart. (The seed had it the other way round: entry first, then release.)
   */
  const mine = await context.request.get(`${API_URL}/api/v1/portal/requests?limit=50`);
  expect(mine.ok(), await mine.text()).toBe(true);
  expect(await mine.text(), "her pending release request").toContain(
    "Payments Hub: release payments",
  );

  await page.goto("/portal/access");
  await main(page).getByLabel("Search the catalog").fill("payments");
  await main(page)
    .getByRole("radio", { name: /Payments Hub: enter payments/ })
    .check();
  /** Before sending: the catalog's SoD rule for the chosen entitlement. */
  const preview = main(page).getByRole("region", { name: "Segregation of duties" });
  await expect(preview).toContainText(
    "Payments Hub: enter payments must not be held together with:",
  );
  await expect(preview).toContainText("Payments Hub: release payments");
  await next(page);
  await test.step("high risk: an end date is required", async () => {
    await next(page);
    await expect(page.getByRole("alert")).toContainText("End: This entitlement needs an end date.");
    await main(page).getByLabel("End").fill(zurichDay(60));
  });
  await next(page);
  await main(page)
    .getByLabel("Justification")
    .fill("Payment capture for Finance while a colleague is on parental leave.");
  await next(page);
  await stepHeading(page, "Step 4 of 4: Review and send");
  await expect(main(page).getByRole("region", { name: "Segregation of duties" })).toBeVisible();
  await main(page).getByRole("button", { name: "Send the access request" }).click();
  await expect(
    main(page).getByRole("heading", { level: 1, name: "Your access request has been sent" }),
  ).toBeVisible();
  sodRequestId = await confirmedId(page, "ACC-REQ");
  /**
   * After sending: the conflict KNOTS Simple Identity Governance found (assessed in the
   * worker within seconds; the page asks again), with the pending entry request.
   */
  const found = main(page).getByRole("region", { name: "Segregation of duties" });
  await expect(found).toContainText("The request creates an SoD conflict:", { timeout: 30_000 });
  await expect(found).toContainText(
    "Payments Hub: enter payments together with Payments Hub: release payments (also requested)",
  );
  await expect(found).toContainText("The approvers see this conflict and decide on it.");

  /** My requests: where it stands, by role only. */
  const card = await myRequestCard(page, sodRequestId);
  await expect(card).toContainText("No step done yet. Waiting for the line manager (step 1 of 2).");
  await expectNoApproverNames(page, "My requests");
});

test("access request: the line manager droth approves step 1, step 2 is the service owner's", async ({
  browser,
}) => {
  expect(sodRequestId, "needs the SoD request of the previous step").toBeDefined();
  const id = sodRequestId ?? "";
  const manager = await people.page(browser, "droth");
  /**
   * The inbox card carries what the line manager needs: for whom, the steps, the rule and
   * the SoD conflict the server found.
   */
  const item = inboxCard(await openInbox(manager), id);
  await expect(item).toHaveCount(1);
  await expect(item).toContainText("Access request");
  await expect(item).toContainText("Step 1 of 2");
  await expect(item).toContainText("Jana Meier");
  await expect(item).toContainText(
    "The line manager, then the service or group owner. Never the requester or the person the access is for, and one person never fills both steps.",
  );
  const steps = item.getByRole("list", { name: "Approval steps" }).getByRole("listitem");
  await expect(steps).toHaveText([
    "Step 1 of 2: Line manager Your decision",
    "Step 2 of 2: Service or group owner Waiting",
  ]);
  const sod = item.getByRole("region", { name: "Segregation of duties conflict" });
  await expect(sod).toContainText(/payments-release|Payments Hub: release payments/);
  await expect(sod).toContainText(/payments-entry|Payments Hub: enter payments/);
  await expect(sod).toContainText("Approve only with a documented reason for the exception.");
  await approveInInbox(manager, id, "Agreed for the parental leave, with the release limit.");
  await test.step("step 2 belongs to the Payments Hub service owner (S. Brunner): one person never fills both steps, and an approver who is not the owner cannot decide it either", async () => {
    await expect(inboxCard(await openInbox(manager), id)).toHaveCount(0);
    expect((await decide(manager, id)).status()).toBe(403);
    const other = await people.page(browser, "rhuber");
    await expect(inboxCard(await openInbox(other), id)).toHaveCount(0);
    expect((await decide(other, id)).status()).toBe(403);
  });

  const requester = await people.page(browser, "jmeier");
  const card = await myRequestCard(requester, id);
  await expect(card).toContainText("Waiting for approval");
  await expect(card).toContainText("Step 1 of 2 done, waiting for the service owner.");
  await expectNoApproverNames(requester, "My requests");
  await card.getByRole("link").first().click();
  await expect(requester).toHaveURL(new RegExp(`/portal/requests/${id}$`));
  await expect(main(requester).getByRole("heading", { name: "Approval" })).toBeVisible();
  await expect(main(requester)).toContainText("Step 1 of 2 done, waiting for the service owner.");
  await expectNoApproverNames(requester, "the request");
  await test.step("the requester herself is never offered a decision on her own request", async () => {
    expect((await decide(requester, id)).status()).toBe(403);
  });
});

test("access request: approved by the line manager droth, then the service owner R. Huber", async ({
  browser,
}) => {
  const requester = await people.page(browser, "jmeier");
  const id = await requestAccess(requester, {
    search: "archive",
    entitlement: /Finance file service: archive read/,
    justification: "Year-end audit support: read the closed accounting periods.",
  });
  /** The steps go in order: the service owner sees nothing before the line manager decided. */
  const owner = await people.page(browser, "rhuber");
  await expect(inboxCard(await openInbox(owner), id)).toHaveCount(0);

  await approveInInbox(await people.page(browser, "droth"), id, "Fine for the audit support.");
  const decided = await approveInInbox(owner, id, "Read access to the archive, as requested.");
  await expect(decided).toHaveCount(0);

  const card = await myRequestCard(requester, id);
  await expect(card).toContainText("Approved, being implemented");
  await expect(card).toContainText("Approved: all 2 steps done.");
  await expectNoApproverNames(requester, "My requests");
});
