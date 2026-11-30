import { expect, test, type Browser, type Page } from "@playwright/test";

import { answerKeycloak, login } from "../src/auth";
import { API_URL, CONTEXT_OPTIONS, KEYCLOAK_URL, loginUrl } from "../src/env";
import { person, saveSession, withTimeouts, type Person } from "../src/people";
import { changesWorld } from "../src/world";

const INCIDENT = "SEC-INC-48213";
const MAIL_JMEIER = "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13";
const MAIL_MSTEINER = "mail:c2e95b17-8d3a-4f60-b1e4-7a9d2c5f8e30";
const RULE_88 = "firewall_rule:fw-zh-01-88";

changesWorld(
  "SEC-INC-48213: mail purge and C2 block run (approved by msteiner), a comment, a JIT session",
  "SEC-INC-48213: FINMA decision recorded, initial report submitted",
  "SEC-INC-48213 resolved (its JIT session ended by the resolve)",
);

/**
 * docs/demo-script.md, step by step, against the real stack. Window A is rkeller (works
 * the incident), window B msteiner (second pair of eyes), window C auditor1.
 *
 * The steps share one world (the incident, its runs and its access session), so they run
 * in file order. They are independent tests on purpose: a failing step is reported and
 * the next step still runs.
 */
let windowA: Person | undefined;
let windowB: Person | undefined;

async function rkeller(browser: Browser): Promise<Page> {
  windowA ??= await person(browser, "rkeller");
  return windowA.page;
}

async function msteiner(browser: Browser): Promise<Page> {
  windowB ??= await person(browser, "msteiner");
  return windowB.page;
}

test.afterAll(async () => {
  await windowA?.context.close();
  await windowB?.context.close();
});

async function openIncident(page: Page, query = ""): Promise<void> {
  await page.goto(`/tickets/${INCIDENT}${query}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "Malware contained on LAPTOP-ZH-0412",
  );
}

function actionsRegion(page: Page) {
  return page.getByRole("region", { name: "Actions", exact: true });
}

function recentRuns(page: Page) {
  return page
    .getByRole("complementary", { name: "Work item details" })
    .getByRole("region", { name: "Recent runs" });
}

/**
 * Rule #88 as the seed has it (Office-Clients-Net) or as `19-firewall-propose` leaves it
 * (narrowed to Finance-Clients-Net, FT-094). The #88 steps run the same checks on either:
 * the flow in the network section is history, and the provenance stays FW-REQ-31402's,
 * the request that created the rule. The state is shown on the test in the report.
 */
async function rule88State(page: Page): Promise<"seeded" | "narrowed"> {
  const response = await page.request.get(`${API_URL}/api/v1/firewall/rules/${RULE_88}`);
  expect(response.ok(), await response.text()).toBe(true);
  const body = (await response.json()) as { rule: { sourceAddresses: { name: string }[] } };
  const sources = body.rule.sourceAddresses.map((source) => source.name).join(", ");
  const state =
    sources === "Office-Clients-Net"
      ? "seeded"
      : sources === "Finance-Clients-Net"
        ? "narrowed"
        : undefined;
  expect(state, `rule #88 sources: ${sources}`).toBeDefined();
  const known = state ?? "narrowed";
  test.info().annotations.push({ type: "rule #88", description: known });
  return known;
}

/** A definition of the work item header, by its term ("State", "Team", ...). */
function header(page: Page, term: string) {
  return page
    .getByRole("main")
    .getByRole("term")
    .filter({ hasText: new RegExp(`^${term}$`) })
    .first()
    .locator("xpath=following-sibling::dd[1]");
}

interface RunView {
  id: string;
  actionId: string;
  dryRun: boolean;
  status: string;
  approvedBy: string | null;
  result: { error?: string } | null;
}

/** The newest run of `actionId` on the incident that matches `which`, from the API. */
async function newestRun(page: Page, actionId: string, which: (r: RunView) => boolean) {
  const response = await page.request.get(`/api/v1/tickets/${INCIDENT}/action-runs`);
  expect(response.ok()).toBe(true);
  return ((await response.json()) as RunView[]).find((r) => r.actionId === actionId && which(r));
}

/** Waits until the run finished at the connector; returns it (status and error). */
async function finishedRun(page: Page, actionId: string, which: (r: RunView) => boolean) {
  let last: RunView | undefined;
  await expect
    .poll(
      async () => {
        last = await newestRun(page, actionId, which);
        return last?.status;
      },
      { timeout: 90_000, intervals: [1000, 2000] },
    )
    .toMatch(/^(succeeded|failed|rejected|cancelled)$/);
  return last;
}

/** The newest request for `actionName` on the incident in the Approvals inbox. */
async function inboxItem(page: Page, actionName: string) {
  await page.goto("/approvals");
  const waiting = page.getByRole("region", { name: "Waiting for a decision" });
  const item = waiting
    .getByRole("article")
    .filter({ hasText: actionName })
    .filter({ hasText: INCIDENT })
    .first();
  await expect(item).toBeVisible();
  return item;
}

/** msteiner approves the newest waiting request for `actionName` inline, with a note. */
async function approveInInbox(page: Page, actionName: string, note: string): Promise<void> {
  const item = await inboxItem(page, actionName);
  await item.getByRole("textbox", { name: /^Note/ }).fill(note);
  await item.getByRole("button", { name: /^Approve/ }).click();
  await expect(page.getByRole("status").filter({ hasText: "You approved" })).toBeVisible();
}

test("0:00 login with password and TOTP lands on the queue", async ({ browser }) => {
  const context = withTimeouts(await browser.newContext(CONTEXT_OPTIONS));
  const page = await context.newPage();
  await login(page, "rkeller", "/queues/mine");
  await expect(page).toHaveURL(/\/queues\/mine$/);
  const me = await context.request.get("/api/v1/me");
  expect(me.status()).toBe(200);
  expect(((await me.json()) as { user: { id: string } }).user.id).toBe("rkeller");
  await saveSession(context, "rkeller");
  windowA = { user: "rkeller", context, page };
});

test("0:00 a login without the one-time code is not possible", async ({ browser }) => {
  const context = withTimeouts(await browser.newContext(CONTEXT_OPTIONS));
  const page = await context.newPage();
  await page.goto(loginUrl("/queues/mine"));
  await page.getByRole("textbox", { name: "Username" }).fill("avogel");
  await page.getByLabel("Password", { exact: true }).fill("local-dev-only-avogel");
  await page.getByRole("button", { name: "Sign In" }).click();
  /** The browser flow always asks for the code; there is no way past the OTP form. */
  const otpFormInTheWay = page.getByRole("textbox", { name: "One-time code" });
  await expect(otpFormInTheWay).toBeVisible();
  expect(new URL(page.url()).origin).toBe(new URL(KEYCLOAK_URL).origin);
  expect((await context.request.get(`${API_URL}/api/v1/me`)).status()).toBe(401);
  await context.close();
});

test("1:00 queue: the incident is assigned to me, Enter opens it", async ({ browser }) => {
  const page = await rkeller(browser);
  await page.goto("/queues/mine");
  const nav = page.getByRole("navigation", { name: "Main navigation" });
  await expect(nav.getByRole("link", { name: /^Assigned to me/ })).toBeVisible();
  await expect(nav.getByRole("link", { name: /^SOC L2/ })).toBeVisible();
  const link = page.getByRole("main").getByRole("link", { name: INCIDENT, exact: true });
  await expect(link).toBeVisible();
  await link.focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(new RegExp(`/tickets/${INCIDENT}`));
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "Malware contained on LAPTOP-ZH-0412",
  );
});

test("2:00 ticket header and context tabs show the integrated products", async ({ browser }) => {
  const page = await rkeller(browser);
  await openIncident(page);
  const main = page.getByRole("main");
  await expect(main.getByText(INCIDENT, { exact: true }).first()).toBeVisible();
  const tabs = page.getByRole("region", { name: "Context" }).getByRole("tablist");
  await test.step("the enrichment global-setup.ts waited for has loaded", async () => {
    await expect(tabs).not.toContainText("Loading");
  });

  await test.step("soft checks, so every gap is reported: source and affected user come from the context sections, which the header renders once their query has answered", async () => {
    await expect.soft(header(page, "State")).toHaveText("Contained");
    await expect.soft(header(page, "Severity")).toHaveText("High");
    await expect.soft(header(page, "Team")).toHaveText("SOC L2");
    await expect
      .soft(header(page, "Source"), "header: Source")
      .toHaveText(/Microsoft Defender for Endpoint/);
    await expect
      .soft(header(page, "Affected user"), "header: Affected user")
      .toHaveText(/Jana Meier/);
  });

  const names = [
    "Overview",
    "Endpoint",
    "Network",
    "Email",
    "Sandbox",
    "Identity and risk",
    "Vulnerabilities",
    "Access",
  ];
  for (const name of names) {
    await expect(tabs.getByRole("tab", { name: new RegExp(`^${name}`) })).toBeVisible();
  }
  /** Every section answered by its product (no "Degraded" or "No data" badge). */
  const badges = (await tabs.getByRole("tab").allTextContents()).filter((t) =>
    /Degraded|No data/.test(t),
  );
  expect.soft(badges, "context sections without a full answer").toEqual([]);

  const panel = page.getByRole("region", { name: "Context" }).getByRole("tabpanel");
  const expected: [string, RegExp][] = [
    ["Endpoint", /isolated/i],
    ["Email", /Offene Rechnung 2026-10/],
    ["Sandbox", /malicious/i],
    ["Identity and risk", /203\.0\.113\.88/],
    ["Vulnerabilities", /CVE-2025-0411/],
    ["Access", /ACC-REQ-30551/],
  ];
  for (const [tab, content] of expected) {
    await tabs.getByRole("tab", { name: new RegExp(`^${tab}`) }).click();
    await expect(tabs.getByRole("tab", { name: new RegExp(`^${tab}`) })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect.soft((await panel.first().textContent()) ?? "", `${tab} tab`).toMatch(content);
  }
});

test("2:00 network tab: the SMB flow to FS-ZH01 and the rule that allowed it", async ({
  browser,
}) => {
  const page = await rkeller(browser);
  await rule88State(page);
  await openIncident(page, "?tab=network");
  const panel = page.getByRole("region", { name: "Context" }).getByRole("tabpanel");
  await expect(panel).toContainText("203.0.113.47");
  await expect(panel).toContainText("FS-ZH01");
  await expect(panel.getByRole("link", { name: /#88/ }).first()).toBeVisible();
});

test("2:00 summary strip: device, owner, C2, rule, mail and sandbox above the fold", async ({
  browser,
}) => {
  const page = await rkeller(browser);
  await openIncident(page);
  const summary = page.getByRole("main").getByRole("region", { name: "Summary" });
  await test.step("without a scroll or a click: the strip is fully on screen when the work item opens", async () => {
    await expect(summary).toBeInViewport({ ratio: 1 });
  });
  const fact = (term: string) =>
    summary
      .getByRole("term")
      .filter({ has: page.getByRole("button", { name: new RegExp(`^${term} \\(open the`) }) })
      .locator("xpath=following-sibling::dd[1]");
  const device = fact("Device");
  await expect(device.getByRole("link", { name: "LAPTOP-ZH-0412" })).toBeVisible();
  await expect(device).toContainText("Isolated");
  await expect(device.getByRole("img", { name: "Environment PROD" })).toBeVisible();
  await expect(device).toContainText("Owner Nadia Ammann");
  const c2 = fact("C2");
  await expect(c2.getByRole("link", { name: "203.0.113.47" })).toBeVisible();
  await expect(c2).toContainText("allowed by");
  await expect(c2.getByRole("link", { name: /^Rule #\d+$/ })).toBeVisible();
  await expect(fact("Mail")).toContainText("2 mails in the campaign");
  await expect(fact("Sandbox")).toContainText("Malicious");
  await expect(fact("User").getByRole("link", { name: "Jana Meier" })).toBeVisible();
  await test.step("every fact opens its tab", async () => {
    await summary.getByRole("button", { name: /^Sandbox \(open the/ }).click();
    await expect(
      page.getByRole("region", { name: "Context" }).getByRole("tab", { name: /^Sandbox/ }),
    ).toHaveAttribute("aria-selected", "true");
  });
});

test("2:00 severity: the control starts on the current severity, a downgrade asks for a reason", async ({
  browser,
}) => {
  const page = await rkeller(browser);
  await openIncident(page);
  const severity = page.getByRole("combobox", { name: "Severity" });
  const change = page.getByRole("button", { name: "Change severity" });
  await test.step("nothing is preselected that would lower the severity with one click", async () => {
    await expect(severity).toHaveValue("high");
    await expect(change).toBeDisabled();
  });
  await severity.selectOption("low");
  await expect(change).toBeEnabled();
  await change.click();
  const dialog = page.getByRole("dialog", { name: "Lower the severity from High to Low?" });
  await expect(dialog).toBeVisible();
  const lower = dialog.getByRole("button", { name: "Lower to Low" });
  await expect(lower).toBeDisabled();
  await dialog.getByRole("textbox", { name: "Reason" }).fill("e2e: only checking the dialog");
  await expect(lower).toBeEnabled();
  await test.step("cancel: the incident keeps its severity (the rest of the demo needs High)", async () => {
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await expect(dialog).toHaveCount(0);
    await expect(header(page, "Severity")).toHaveText("High");
    const ticket = await page.request.get(`/api/v1/tickets/${INCIDENT}`);
    expect(((await ticket.json()) as { priority: string }).priority).toBe("high");
  });
});

test("2:00 keyboard: ? shows the shortcuts, digits open the tabs, g a goes to my queue", async ({
  browser,
}) => {
  const page = await rkeller(browser);
  await openIncident(page);
  await page.getByRole("heading", { level: 1 }).click();
  await page.keyboard.press("?");
  const help = page.getByRole("dialog", { name: "Keyboard shortcuts" });
  await expect(help).toBeVisible();
  const shortcuts: [string, string][] = [
    ["?", "Show this help"],
    ["g then p", "Go to Approvals"],
    ["1–8", "Open the context tabs in order"],
    ["c", "Write a comment"],
  ];
  /** The keys are <kbd> elements spaced by CSS: compare them without white space. */
  const bare = (text: string) => text.replace(/\s+/g, "");
  const terms = (await help.getByRole("term").allInnerTexts()).map(bare);
  for (const [key, meaning] of shortcuts) {
    expect(terms, `shortcut ${key}`).toContain(bare(key));
    await expect(help).toContainText(meaning);
  }
  await test.step("no single key approves, runs an action or changes a state", async () => {
    await expect(help).toContainText(
      "Approving, running actions and changing a state always need a button.",
    );
  });
  await page.keyboard.press("Escape");
  await expect(help).toHaveCount(0);

  const tabs = page.getByRole("region", { name: "Context" }).getByRole("tablist");
  await page.keyboard.press("3");
  await expect(tabs.getByRole("tab", { name: /^Network/ })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await page.keyboard.press("g");
  await page.keyboard.press("a");
  await expect(page).toHaveURL(/\/queues\/mine$/);
});

test("3:30 rule #88 drawer: provenance, FW-REQ-31402 and back", async ({ browser }) => {
  const page = await rkeller(browser);
  await rule88State(page);
  /**
   * The URL the Network tab's rule link opens (entity drawer over the ticket). Opened
   * directly so this step does not depend on the network section above.
   */
  const ruleLinkOfTheNetworkTab = `?tab=network&entity=${encodeURIComponent(RULE_88)}`;
  await openIncident(page, ruleLinkOfTheNetworkTab);
  const drawer = page.getByRole("complementary", { name: /^Rule #88/ });
  await expect(drawer.getByRole("heading", { name: /Rule #88/ })).toBeVisible();
  const provenance = drawer.getByRole("region", { name: "Provenance" });
  await expect(provenance.getByRole("link", { name: "FW-REQ-31402" })).toBeVisible();
  await expect(provenance).toContainText("R. Huber");
  await expect(provenance).toContainText("Network Security");
  await test.step('the approval of the request: M. Steiner, "Finance staff only, until FSSO is live."', async () => {
    await expect.soft(provenance).toContainText("Finance staff only, until FSSO is live.");
    await expect.soft(provenance).toContainText(/M\. Steiner|msteiner/);
  });

  await provenance.getByRole("link", { name: "FW-REQ-31402" }).click();
  /** RD-011: the request opens in the side peek next to the case, named by its title. */
  const peek = page.getByRole("complementary", { name: "Finance clients to Srv-Finance SMB" });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("FW-REQ-31402");
  await expect.soft(peek.getByRole("heading", { name: "Work item not found" })).toHaveCount(0);
  await test.step('"Open the page": the request ticket, with its approvals (M. Steiner)', async () => {
    await peek.getByRole("link", { name: "Open the page" }).click();
    await expect(page).toHaveURL(/\/tickets\/FW-REQ-31402/);
    await expect.soft(page.getByRole("heading", { name: "Work item not found" })).toHaveCount(0);
    await expect
      .soft(page.getByRole("main"))
      .toContainText("Finance staff only, until FSSO is live.");
  });
  const back = page
    .getByRole("link", { name: /^Back to Rule #88/ })
    .or(page.getByRole("button", { name: /^Back to Rule #88/ }));
  await back.first().click();
  await expect(
    page
      .getByRole("complementary", { name: /^Rule #88/ })
      .getByRole("heading", { name: /Rule #88/ }),
  ).toBeVisible();
});

test("3:30 rule #88 from the activity feed: provenance and FW-REQ-31402", async ({ browser }) => {
  const page = await rkeller(browser);
  await rule88State(page);
  await openIncident(page);
  await page
    .getByRole("region", { name: "Activity" })
    .getByRole("link", { name: "#88" })
    .first()
    .click();
  await expect(page.getByRole("heading", { level: 1, name: /Rule #88/ })).toBeVisible();
  const provenance = page.getByRole("region", { name: "Provenance" });
  await expect(provenance).toContainText("Finance staff need SMB access to FS-ZH01");
  await expect(provenance.getByRole("link", { name: "R. Huber" })).toBeVisible();
  await expect.soft(provenance).toContainText("Finance staff only, until FSSO is live.");
  await provenance.getByRole("link", { name: "FW-REQ-31402" }).click();
  await expect(page).toHaveURL(/\/tickets\/FW-REQ-31402/);
  await expect(page.getByRole("heading", { name: "Work item not found" })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "Finance clients to Srv-Finance SMB",
  );
});

test("4:30 purge mail: dry run, confirmation, four-eyes approval, run succeeds", async ({
  browser,
}) => {
  const page = await rkeller(browser);
  await openIncident(page);
  await test.step("open the suggested action; the campaign's mails are filled in from the context", async () => {
    await actionsRegion(page)
      .getByRole("list", { name: "Suggested actions" })
      .getByRole("button", { name: /^Purge mail from mailboxes/ })
      .click();
  });
  const run = page.getByRole("region", { name: "Run: Purge mail from mailboxes" });
  await expect(run).toContainText("High risk");
  await expect(run.getByRole("textbox", { name: "Mails" })).toHaveValue(
    `${MAIL_JMEIER}\n${MAIL_MSTEINER}`,
  );
  await expect(run.getByRole("combobox", { name: "Purge type" })).toHaveValue("softDelete");
  await test.step("high risk: no request before a dry run of exactly these parameters", async () => {
    await expect(run.getByRole("button", { name: "Request approval" })).toBeDisabled();
    await expect(run).toContainText("Run a dry-run preview first.");
  });
  await run.getByRole("button", { name: "Preview targets (dry run)" }).click();
  const preview = run.getByRole("region", { name: "Dry-run preview" });
  await expect(preview).toContainText("The run would affect 2 targets");
  await expect(preview.getByText(MAIL_JMEIER)).toBeVisible();
  await expect(preview.getByText(MAIL_MSTEINER)).toBeVisible();
  await expect(preview).toContainText("Mailbox of Jana Meier");
  await expect(preview).toContainText("Mailbox of M. Steiner");
  /** The dry run itself must have worked at the connector, not only listed the parameters. */
  const dry = await finishedRun(page, "mail.purge", (r) => r.dryRun);
  expect.soft(dry?.status, `dry run: ${JSON.stringify(dry?.result)}`).toBe("succeeded");
  await test.step("and no request before the analyst confirmed the targets", async () => {
    await expect(run.getByRole("button", { name: "Request approval" })).toBeDisabled();
  });
  await run.getByRole("checkbox", { name: /I reviewed the 2 targets/ }).check();
  await run.getByRole("button", { name: "Request approval" }).click();
  await expect(
    recentRuns(page).getByRole("listitem").filter({ hasText: "Waiting for approval" }).first(),
  ).toBeVisible();

  await test.step('the inbox of the requester lists it under "Your requests", without a decision button', async () => {
    await page.goto("/approvals");
    const own = page
      .getByRole("region", { name: "Your requests" })
      .getByRole("listitem")
      .filter({ hasText: "Purge mail from mailboxes" })
      .filter({ hasText: INCIDENT })
      .first();
    await expect(own).toContainText("You requested this.");
    await expect(own.getByRole("button")).toHaveCount(0);
    await expect(
      page
        .getByRole("region", { name: "Waiting for a decision" })
        .getByRole("button", { name: `Approve Purge mail from mailboxes (${INCIDENT})` }),
    ).toHaveCount(0);
  });

  await test.step("msteiner decides in the inbox, with the context on the card", async () => {
    const approver = await msteiner(browser);
    const item = await inboxItem(approver, "Purge mail from mailboxes");
    await expect(item).toContainText("High risk");
    await expect(item).toContainText("Requested by");
    await expect(item).toContainText("R. Keller");
    await expect(item).toContainText("Purge mail from mailboxes, 2 targets");
    await expect(item).toContainText("One approval by another person before the action runs.");
    await test.step("high risk: an approval needs a note", async () => {
      await item.getByRole("button", { name: /^Approve/ }).click();
      await expect(item).toContainText("High risk: give a note for your approval.");
      await expect(approver.getByRole("status").filter({ hasText: "You approved" })).toHaveCount(0);
    });
    await approveInInbox(approver, "Purge mail from mailboxes", "Both mailboxes.");
  });

  await openIncident(page);
  const newest = recentRuns(page)
    .getByRole("listitem")
    .filter({ hasText: "approved by msteiner" })
    .first();
  await expect(newest).toContainText("Purge mail from mailboxes");
  const done = await finishedRun(page, "mail.purge", (r) => r.approvedBy === "msteiner");
  expect(done?.status, `run: ${JSON.stringify(done?.result)}`).toBe("succeeded");
  await expect(newest).toContainText("Succeeded");
});

test("4:30 variant: block indicator 203.0.113.47 with one approval", async ({ browser }) => {
  const page = await rkeller(browser);
  await openIncident(page);
  await test.step("not the suggested file indicator: the C2 address, from the catalog of every action", async () => {
    await actionsRegion(page).getByRole("button", { name: "All actions…" }).click();
    await page
      .getByRole("dialog", { name: "All actions" })
      .getByRole("button", { name: /^Block indicator/ })
      .click();
  });
  const run = page.getByRole("region", { name: "Run: Block indicator" });
  await expect(run).toContainText("Medium risk");
  await run.getByRole("combobox", { name: "Indicator type" }).selectOption({ label: "IP address" });
  await run.getByRole("textbox", { name: "Indicator value" }).fill("203.0.113.47");
  await run.getByRole("textbox", { name: "Indicator title" }).fill("C2 of SEC-INC-48213");
  await expect(run.getByRole("textbox", { name: "Expires after (days)" })).toHaveValue("30");
  await run.getByRole("button", { name: "Request approval" }).click();
  await expect(
    recentRuns(page)
      .getByRole("listitem")
      .filter({ hasText: "Block indicator" })
      .filter({ hasText: "Waiting for approval" })
      .first(),
  ).toBeVisible();

  await approveInInbox(await msteiner(browser), "Block indicator", "C2 address, block it.");

  await openIncident(page);
  const approved = recentRuns(page)
    .getByRole("listitem")
    .filter({ hasText: "Block indicator" })
    .filter({ hasText: "approved by msteiner" })
    .first();
  const done = await finishedRun(page, "endpoint.block_ioc", (r) => r.approvedBy === "msteiner");
  expect(done?.status, `run: ${JSON.stringify(done?.result)}`).toBe("succeeded");
  await openIncident(page);
  await expect(approved).toContainText("Succeeded");
});

test("6:00 markdown comment: preview by the server, send with Ctrl+Enter", async ({ browser }) => {
  const page = await rkeller(browser);
  await openIncident(page);
  const composer = page.getByRole("form", { name: "Add a comment" });
  const text = [
    "Containment done. Next steps:",
    "",
    "- [x] Mail purged (approved by @msteiner)",
    "- [ ] Narrow #88 to Finance, see FW-REQ-31402",
    "- [ ] Patch 7-Zip fleet-wide",
  ].join("\n");
  await composer.getByRole("textbox", { name: "Add a comment" }).fill(text);
  await composer.getByRole("tab", { name: "Preview" }).click();
  const preview = composer.getByRole("tabpanel", { name: "Preview" });
  await expect(preview.getByRole("link", { name: "@msteiner" })).toBeVisible();
  await expect(preview.getByRole("link", { name: "#88" })).toHaveAttribute("href", "/rules/88");
  await expect(preview.getByRole("link", { name: "FW-REQ-31402" })).toHaveAttribute(
    "href",
    "/tickets/FW-REQ-31402",
  );
  const tasks = preview.getByRole("checkbox");
  await expect(tasks).toHaveCount(3);
  await test.step('"- [x]" is a done task: the checkbox must be checked and named "Task done"', async () => {
    await expect.soft(tasks.nth(0)).toBeChecked();
    await expect.soft(tasks.nth(0)).toHaveAccessibleName("Task done");
  });
  await expect(tasks.nth(1)).not.toBeChecked();

  await composer.getByRole("tab", { name: "Write" }).click();
  await composer.getByRole("textbox", { name: "Add a comment" }).press("Control+Enter");
  const posted = page
    .getByRole("region", { name: "Activity" })
    .getByRole("article", { name: "Comment by @rkeller" })
    .filter({ hasText: "Containment done. Next steps:" })
    .last();
  await expect(posted).toBeVisible();
  await expect(posted.getByRole("link", { name: "FW-REQ-31402" })).toBeVisible();
  await expect(posted.getByRole("link", { name: "#88" })).toBeVisible();
  await expect(composer.getByRole("textbox", { name: "Add a comment" })).toHaveValue("");
});

test("6:30 JIT connect to LAPTOP-ZH-0412 with step-up MFA", async ({ browser }) => {
  const page = await rkeller(browser);
  await openIncident(page);
  const access = page.getByRole("region", { name: "Privileged access" });
  await access.getByRole("button", { name: "Connect to LAPTOP-ZH-0412" }).click();
  /** The prompt comes before anything happens at the PAM. */
  const prompt = access.getByRole("group", { name: "Confirm with MFA" });
  await expect(prompt).toBeVisible();
  await expect(access).toContainText("Justified by work item SEC-INC-48213 (done)");
  await expect(access).toContainText("Step-up MFA (action needed)");
  await expect(access).toContainText("Activate role in PAM (not started)");
  await prompt.getByRole("link", { name: "Verify with MFA" }).click();
  await answerKeycloak(page, "rkeller");
  await page.waitForURL(new RegExp(`/tickets/${INCIDENT}`));
  await test.step("the step-up rotates the session cookie: save the new one", async () => {
    if (windowA !== undefined) await saveSession(windowA.context, "rkeller");
  });
  await access.getByRole("button", { name: "Connect to LAPTOP-ZH-0412" }).click();
  const session = access.getByRole("article", { name: "Access session to LAPTOP-ZH-0412" }).first();
  await expect(session).toContainText("Active", { timeout: 30_000 });
  await expect(session.getByRole("timer", { name: "Time remaining" })).toBeVisible();
  await expect(session).toContainText("Recording");
  await expect(session.getByRole("button", { name: "Extend" })).toBeVisible();
  await expect(session.getByRole("button", { name: /^End session/ })).toBeVisible();
});

/**
 * The reporting duty is the rail's last card, collapsed to one line unless a deadline is
 * urgent: open it if it is closed and return the card.
 */
async function openReporting(page: Page) {
  const rail = page.locator("#ticket-rail-reporting");
  await expect(
    rail.getByText(/Assessment open|Not reportable|submitted|left|Overdue/).first(),
  ).toBeVisible();
  const toggle = rail.getByRole("button", { name: /^(Show|Hide)$/ });
  if ((await toggle.getAttribute("aria-expanded")) !== "true") await toggle.click();
  return rail.getByRole("region", { name: "Reporting duty" });
}

test("8:00 reporting: record the FINMA decision and draft the initial report", async ({
  browser,
}) => {
  const page = await rkeller(browser);
  await openIncident(page);
  const card = await openReporting(page);
  await expect(card).toContainText("Decision support, not legal advice");
  for (const regime of ["FINMA", "BACS", "DORA"]) {
    await expect(card.getByRole("article", { name: new RegExp(regime) })).toBeVisible();
  }
  const finma = card.getByRole("article", { name: /FINMA/ });
  await finma.getByRole("button", { name: "Show details" }).click();
  await expect(finma).toContainText("KNOTS suggests the duty applies.");
  const record = finma.getByRole("button", { name: /Record decision|Change decision/ });
  await record.click();
  await finma.getByRole("radio", { name: "Yes, reportable" }).check();
  await finma.getByRole("checkbox", { name: /Successful or partly successful/ }).check();
  await finma.getByRole("checkbox", { name: /Critical functions/ }).check();
  await finma
    .getByLabel("Rationale")
    .fill("Malware executed, C2 reached through the proxy, browser credentials stolen.");
  await finma.getByRole("button", { name: "Save decision" }).click();
  await expect(finma.getByRole("status").filter({ hasText: "Decision saved." })).toBeVisible();
  await expect(finma).toContainText("Decided by R. Keller");

  await finma
    .getByRole("combobox", { name: "Report" })
    .first()
    .selectOption({ label: "Initial report" });
  await finma.getByRole("button", { name: "Generate draft" }).click();
  const draft = finma.getByRole("textbox", { name: "Draft text" });
  await expect(draft).not.toHaveValue("");
  await expect.soft(draft).toHaveValue(/LAPTOP-ZH-0412/);
  await expect.soft(draft).toHaveValue(/client identifying data/i);
  await draft.press("End");
  await draft.pressSequentially(" Reviewed by R. Keller.");
  await expect(finma.getByRole("button", { name: "Copy draft" })).toBeEnabled();
});

test("9:00 mark the initial report as submitted", async ({ browser }) => {
  const page = await rkeller(browser);
  await openIncident(page);
  const finma = (await openReporting(page)).getByRole("article", { name: /FINMA/ });
  await finma.getByRole("button", { name: "Show details" }).click();
  const form = finma.getByRole("form", { name: "Mark as submitted" });
  await expect(form).toBeVisible();
  await form.getByRole("combobox", { name: "Report" }).selectOption({ label: "Initial report" });
  await form.getByLabel("Authority reference").fill("FINMA-DEMO-0001");
  /**
   * AN-051: a late statutory report states the reasons for the delay. The live world
   * ingests SEC-INC-48213 on the day of the reset, so whether FINMA's 24 h have passed
   * depends on when the suite runs after it: the form asks for the reasons exactly when the
   * API's initial deadline lies before the submission time (now).
   */
  const reporting = await page.request.get(`${API_URL}/api/v1/tickets/${INCIDENT}/reporting`);
  expect(reporting.ok()).toBe(true);
  const regimes = (await reporting.json()) as {
    regimeId: string;
    deadlines: { ruleId: string; dueAt: string | null }[];
  }[];
  const initial = regimes
    .find((r) => r.regimeId === "finma")
    ?.deadlines.find((d) => d.ruleId === "initial");
  expect(initial?.dueAt, "FINMA's initial report has a legal deadline").toBeTruthy();
  const late = Date.parse(String(initial?.dueAt)) < Date.now();
  const reason = form.getByLabel("Reasons for the delay");
  if (late) {
    await expect(reason).toBeVisible();
    await reason.fill(
      "Recorded in the demo after the 24 hours: the criticality assessment came first.",
    );
  } else {
    await expect(reason).toHaveCount(0);
  }
  await form.getByRole("button", { name: "Mark as submitted" }).click();
  const submissions = finma.getByRole("heading", { name: "Submissions" }).locator("xpath=..");
  await expect(submissions).toContainText("FINMA-DEMO-0001");
  await expect(submissions).toContainText("Initial report");
});

test("9:15 resolve: sessions are revoked automatically within a minute", async ({ browser }) => {
  const page = await rkeller(browser);
  await openIncident(page);
  const access = page.getByRole("region", { name: "Privileged access" });
  const session = access.getByRole("article", { name: "Access session to LAPTOP-ZH-0412" }).first();
  await expect(session, "needs the session from the JIT step").toContainText("Active");

  const stateValue = header(page, "State");
  const states = page.getByRole("group", { name: "Change the state" });
  await test.step("one button per allowed next state; a step inside the workflow is one click", async () => {
    await states.getByRole("button", { name: "Move to Eradication" }).click();
    await expect(stateValue).toHaveText("Eradication");
  });
  await test.step('"Resolve…" walks the remaining steps after one confirmation', async () => {
    await states.getByRole("button", { name: "Resolve…" }).click();
    const dialog = page.getByRole("dialog", { name: `Resolve ${INCIDENT}?` });
    await expect(dialog.getByRole("listitem")).toHaveText(["Recovery", "Resolved"]);
    await dialog
      .getByRole("textbox", { name: /^Resolution note/ })
      .fill("Contained, eradicated and recovered; see the comments above.");
    await dialog.getByRole("button", { name: "Move to Resolved" }).click();
    await expect(dialog).toHaveCount(0);
    await expect(stateValue).toHaveText("Resolved");
  });
  await test.step("no reload: the access card polls", async () => {
    await expect(session).toContainText("Ended", { timeout: 75_000 });
    await expect(session).toContainText("Work item resolved");
  });
  await expect(access.getByRole("button", { name: /^Connect to/ })).toHaveCount(0);
});

test("9:30 auditor: the incident read only, no comment box", async ({ browser }) => {
  const auditor = await person(browser, "auditor1");
  const page = auditor.page;
  await openIncident(page);
  await expect(page.getByRole("form", { name: "Add a comment" })).toHaveCount(0);
  await expect(page.getByRole("group", { name: "Change the state" })).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: "Severity" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Move to/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Connect to/ })).toHaveCount(0);
  await auditor.context.close();
});
