import { expect, test, type Browser, type Page } from "@playwright/test";

import { answerKeycloak, saveSession as saveOperatorSession, signIn } from "../operators/session";
import { API_URL } from "../src/env";
import { cast } from "../src/people";
import { changesWorld } from "../src/world";

const INCIDENT = "SEC-INC-48213";
const RULE_88 = "firewall_rule:fw-zh-01-88";
const REQUEST = "FW-REQ-31402";
const FINANCE = "Finance-Clients-Net 192.0.2.128/28";

changesWorld("rule #88 narrowed");

const people = cast();
/**
 * FT-010: propose a firewall change from the UI. R. Keller works SEC-INC-48213 and narrows
 * rule #88 (Office-Clients to Srv-Finance SMB, created by FW-REQ-31402 for Finance only)
 * to Finance clients. Before submit the preview shows what the change would do: an office
 * client loses the path, a Finance client keeps it, and #88's provenance (FW-REQ-31402,
 * R. Huber, Network Security). After submit the FW-CHG follows the request workflow:
 * B. Frei (Network Security) submits it, R. Keller may not approve his own proposal, the
 * rule owner R. Huber approves, then M. Steiner for Network Security; B. Frei previews the
 * push (dry run), confirms it with a fresh MFA and verifies it on the firewall.
 *
 * The steps share this one FW-CHG, so they run in order. This narrows #88 in the mock world
 * for good (FT-003, FT-094: declared below); 01-demo's #88 checks hold on the narrowed rule
 * as on the seeded one, so the files run in any order.
 */
let change = "";
let bfreiPage: Page | undefined;

test.describe.configure({ mode: "serial" });
test.afterAll(async () => {
  await bfreiPage?.context().close();
  await people.close();
});

async function bfrei(browser: Browser): Promise<Page> {
  if (bfreiPage === undefined) {
    const context = await signIn(browser, "bfrei");
    bfreiPage = await context.newPage();
  }
  return bfreiPage;
}

test("R. Keller previews narrowing #88 to Finance and proposes it", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto(`/tickets/${INCIDENT}`);
  const card = page.getByRole("region", { name: "Propose a firewall change" });
  await card.getByRole("button", { name: "Change a rule" }).click();
  await card.getByRole("combobox", { name: "Rule" }).selectOption(RULE_88);
  await expect(card.getByRole("textbox", { name: "From work item" })).toHaveValue(INCIDENT);
  const sources = card.getByRole("textbox", { name: /^Sources/ });
  await sources.fill(FINANCE);
  await card
    .getByRole("textbox", { name: /^Reason/ })
    .fill("e2e FT-010: rule #88 let the infected laptop reach FS-ZH01. Finance clients only.");
  const submit = card.getByRole("button", { name: "Submit the proposal" });
  await expect(submit).toBeDisabled();

  await card.getByRole("button", { name: "Preview" }).click();
  const preview = card.getByRole("region", { name: "What the change would do" });
  await expect(preview).toBeVisible();
  /** An office client loses #88, a Finance client keeps it. */
  const lost = preview.locator('tr[data-kept="false"]');
  const kept = preview.locator('tr[data-kept="true"]');
  await expect(lost.locator("td").nth(2)).toHaveText("Allowed by rule #88");
  await expect(lost.locator("td").nth(3)).not.toHaveText("Allowed by rule #88");
  await expect(kept.locator("td").nth(3)).toHaveText("Allowed by rule #88");
  await test.step("the rule it touches, with the request that created it", async () => {
    await expect(preview.getByRole("link", { name: REQUEST })).toBeVisible();
    await expect(preview).toContainText("rhuber");
    await expect(preview).toContainText("network-security");
  });
  /** The preview created nothing: #88 has no new open change yet. */
  const before = await page.request.get(`${API_URL}/api/v1/firewall/rules/${RULE_88}`);
  const open = ((await before.json()) as { openTicketIds: string[] }).openTicketIds;

  await submit.click();
  const created = card.getByTestId("firewall-change-created");
  await expect(created).toContainText(/FW-CHG-\d+ created\./);
  const link = created.getByRole("link", { name: /^Open FW-CHG-/ });
  change = ((await link.textContent()) ?? "").replace("Open ", "").trim();
  expect(change).toMatch(/^FW-CHG-\d+$/);
  expect(open).not.toContain(change);

  const body = await page.request.get(`${API_URL}/api/v1/firewall/changes/${change}`);
  expect(body.ok(), await body.text()).toBe(true);
  const json = (await body.json()) as Record<string, unknown>;
  expect(json["requestTicketId"]).toBe(REQUEST);
  expect(json["sourceTicketId"]).toBe(INCIDENT);
  expect(json["kind"]).toBe("narrow");
});

test("four eyes: never the requester, the rule owner first, then Network Security", async ({
  browser,
}) => {
  test.skip(change === "", "no change was proposed");
  const engineer = await bfrei(browser);
  const submitted = await engineer.request.post(`${API_URL}/api/v1/tickets/${change}/transitions`, {
    data: { toState: "waiting_for_approval" },
  });
  expect(submitted.ok(), await submitted.text()).toBe(true);

  const requester = await people.page(browser, "rkeller");
  await requester.goto(`/tickets/${change}`);
  const workflow = requester.getByRole("region", { name: "Approval, push and verification" });
  await expect(workflow).toContainText("The requester (rkeller) can never approve.");
  const own = await requester.request.post(`${API_URL}/api/v1/tickets/${change}/decision`, {
    data: { decision: "approve" },
  });
  expect(own.status(), await own.text()).toBe(403);

  for (const approver of ["rhuber", "msteiner"] as const) {
    const page = await people.page(browser, approver);
    const decided = await page.request.post(`${API_URL}/api/v1/tickets/${change}/decision`, {
      data: { decision: "approve", noteMd: "e2e FT-010: Finance only, as FW-REQ-31402 intended." },
    });
    expect(decided.ok(), `${approver}: ${await decided.text()}`).toBe(true);
  }
  const after = await requester.request.get(`${API_URL}/api/v1/tickets/${change}`);
  expect(((await after.json()) as { state: string }).state).toBe("approved");
});

test("B. Frei previews the push, confirms it with MFA and verifies it", async ({ browser }) => {
  test.skip(change === "", "no change was proposed");
  const page = await bfrei(browser);
  const open = async () => {
    await page.goto(`/tickets/${change}`);
    return page.getByRole("region", { name: "Approval, push and verification" });
  };
  let workflow = await open();
  const push = async () => {
    await workflow.getByRole("button", { name: "Preview the push (dry run)" }).click();
    await expect(workflow.getByTestId("firewall-dry-run")).toContainText("firewall.update_policy");
    await workflow.getByRole("checkbox", { name: /confirm the push/ }).check();
    await workflow.getByRole("button", { name: "Push to the firewall" }).click();
  };
  await push();
  const mfa = workflow.getByRole("link", { name: "Verify with MFA" });
  const pushed = workflow.getByText(/^Pushed by /);
  await expect(mfa.or(pushed).first()).toBeVisible();
  if (await mfa.isVisible()) {
    await mfa.click();
    await answerKeycloak(page, "bfrei");
    await page.waitForURL(new RegExp(`/tickets/${change}`));
    await saveOperatorSession(page.context(), "bfrei");
    workflow = await open();
    await push();
  }
  await expect(workflow.getByText(/^Pushed by /)).toBeVisible();
  await expect(workflow).toHaveAttribute("data-state", "implemented");

  await workflow.getByRole("button", { name: "Verify on the firewall" }).click();
  await expect(
    workflow.getByText(/^Verified by .*: the firewall matches the proposal\./),
  ).toBeVisible();
  await expect(workflow).toHaveAttribute("data-state", "closed");

  /** Rule #88 now allows Finance clients only. */
  const rule = await page.request.get(`${API_URL}/api/v1/firewall/rules/${RULE_88}`);
  const sources = ((await rule.json()) as { rule: { sourceAddresses: { name: string }[] } }).rule
    .sourceAddresses;
  expect(sources.map((s) => s.name)).toEqual(["Finance-Clients-Net"]);
});
