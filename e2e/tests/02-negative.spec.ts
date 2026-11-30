import { randomUUID } from "node:crypto";

import { expect, test, type Locator, type Page, type Request } from "@playwright/test";

import {
  HOSTILE_HTML,
  MARKDOWN_PAYLOADS,
  XSS_MARK,
} from "../../apps/web/src/activity/test/payloads";
import { API_URL, WEB_URL } from "../src/env";
import { person } from "../src/people";
import { changesWorld } from "../src/world";

changesWorld("SEC-HUN-48230: one rejected block request and the XSS comments");

/**
 * Negative tests: segregation of duties, client data masking and XSS in a real browser.
 * They run on a ticket rkeller works on (SOC L2, in progress), so the demo incident stays clean.
 */
const HUNT = "SEC-HUN-48230";
const CID_TICKET = "SEC-INC-47702";
/**
 * The real title of the cid ticket. The masked view opens (the ticket is readable), but without
 * need-to-know the title of a cid ticket is masked too: NFR-07 fails closed on a cid ticket's
 * free text (vibesoar_policy.masking.DEFAULT_CID_TICKET_FIELDS), whatever cidFields lists.
 */
const CID_TICKET_TITLE = "Mail with client statement sent to wrong recipient";
/** The client name in the CID field of the seed (fictional). */
const CID_VALUE = "Demo Client A";

interface ActionRun {
  id: string;
  status: string;
}
interface Approval {
  id: string;
  subjectId: string;
  decision: string | null;
}

test("self-approval: the requester cannot approve, in the UI or the API", async ({ browser }) => {
  const requester = await person(browser, "rkeller");
  const api = requester.context.request;
  const created = await api.post(`${API_URL}/api/v1/tickets/${HUNT}/action-runs`, {
    data: {
      actionId: "endpoint.block_ioc",
      params: {
        indicatorType: "IpAddress",
        value: "203.0.113.47",
        title: "e2e self-approval check",
        expirationDays: 1,
      },
      idempotencyKey: `e2e-${randomUUID()}`,
    },
  });
  expect(created.status(), await created.text()).toBe(202);
  const run = (await created.json()) as ActionRun;
  expect(run.status).toBe("waiting_for_approval");

  const listed = await api.get(`${API_URL}/api/v1/approvals?pending=true`);
  expect(listed.ok()).toBe(true);
  const approval = ((await listed.json()) as { items: Approval[] }).items.find(
    (a) => a.subjectId === run.id,
  );
  expect(approval, "the run's approval step is listed for its requester").toBeDefined();
  if (approval === undefined) return;

  const page = requester.page;
  await test.step('UI: the request shows under "Your requests" without any decision button', async () => {
    await page.goto("/approvals");
    const mine = page.getByRole("region", { name: "Your requests" });
    const item = mine
      .getByRole("listitem")
      .filter({ hasText: "Block indicator" })
      .filter({ hasText: HUNT })
      .first();
    await expect(item).toBeVisible();
    await expect(item).toContainText("You requested this.");
    await expect(item.getByRole("button")).toHaveCount(0);
  });
  await test.step("the one inbox offers no decision on it either", async () => {
    await expect(
      page.getByRole("region", { name: "Waiting for a decision" }).getByRole("button", {
        name: `Approve Block indicator (${HUNT})`,
      }),
    ).toHaveCount(0);
  });

  await test.step("API: the decision is refused, and the run still waits", async () => {
    const decided = await api.post(`${API_URL}/api/v1/approvals/${approval.id}/decision`, {
      data: { decision: "approve", note: "my own request" },
    });
    expect(decided.status(), await decided.text()).toBe(403);
    const after = await api.get(`${API_URL}/api/v1/action-runs/${run.id}`);
    expect(((await after.json()) as ActionRun).status).toBe("waiting_for_approval");
  });

  await test.step("clean up: the second person rejects it", async () => {
    const approver = await person(browser, "msteiner");
    const rejected = await approver.context.request.post(
      `${API_URL}/api/v1/approvals/${approval.id}/decision`,
      { data: { decision: "reject", note: "e2e clean-up" } },
    );
    expect(rejected.status(), await rejected.text()).toBe(200);
    await approver.context.close();
  });
  await requester.context.close();
});

for (const user of ["avogel", "auditor1"] as const) {
  test(`CID masked for ${user} on ${CID_TICKET}`, async ({ browser }) => {
    const reader = await person(browser, user);
    const page = reader.page;
    await page.goto(`/tickets/${CID_TICKET}`);
    await expect(
      page.getByRole("main").getByText(CID_TICKET, { exact: true }).first(),
    ).toBeVisible();
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Client data masked");
    await expect(page.getByRole("heading", { level: 1 })).not.toContainText(CID_TICKET_TITLE);
    await expect(page.getByText("Client data masked").first()).toBeVisible();
    await expect(page.getByRole("main")).not.toContainText(CID_VALUE);

    const response = await reader.context.request.get(`${API_URL}/api/v1/tickets/${CID_TICKET}`);
    expect(response.status()).toBe(200);
    expect(await response.text()).not.toContain(CID_VALUE);
    const activity = await reader.context.request.get(
      `${API_URL}/api/v1/tickets/${CID_TICKET}/activity`,
    );
    expect(await activity.text()).not.toContain(CID_VALUE);
    await reader.context.close();
  });
}

interface XssWatch {
  dialogs: string[];
  foreign: string[];
}

/** Records alert/confirm dialogs and every request that leaves the stack. */
function watch(page: Page): XssWatch {
  const seen: XssWatch = { dialogs: [], foreign: [] };
  const allowed = [new URL(WEB_URL).origin, new URL(API_URL).origin];
  page.on("dialog", (dialog) => {
    seen.dialogs.push(dialog.message());
    void dialog.dismiss();
  });
  page.on("request", (request: Request) => {
    const url = request.url();
    if (url.startsWith("data:") || url.startsWith("blob:")) return;
    if (!allowed.some((origin) => url.startsWith(origin))) seen.foreign.push(url);
  });
  return seen;
}

/** Hovers everything in `scope`, so event-handler payloads get their chance. */
async function poke(scope: Locator): Promise<void> {
  const nodes = scope.locator("a, input, p, svg, img, details");
  const count = await nodes.count();
  for (let i = 0; i < count; i += 1) {
    const node = nodes.nth(i);
    if (await node.isVisible()) await node.hover({ force: true, timeout: 2000 }).catch(() => {});
  }
}

const DANGEROUS_TAGS = ["script", "iframe", "object", "embed", "style", "link", "meta", "base"];

async function expectInert(page: Page, seen: XssWatch, scope: Locator): Promise<void> {
  await expect(scope).toBeVisible();
  await poke(scope);
  await page.waitForTimeout(500);
  const marked = await page.evaluate(
    (mark) => document.documentElement.dataset[mark] !== undefined,
    XSS_MARK,
  );
  expect(marked, "a payload ran script in the page").toBe(false);
  expect(seen.dialogs, "a payload opened a dialog").toEqual([]);
  expect(seen.foreign, "a payload made the browser call another host").toEqual([]);
  const dangerous = await scope.evaluate((root, tags) => {
    const found: string[] = [];
    for (const el of root.querySelectorAll("*")) {
      const tag = el.tagName.toLowerCase();
      if (tags.includes(tag) || tag === "form") found.push(`<${tag}>`);
      for (const attr of el.getAttributeNames()) {
        const value = el.getAttribute(attr) ?? "";
        if (attr.startsWith("on")) found.push(`${tag}[${attr}]`);
        if (attr === "style" || attr === "srcdoc") found.push(`${tag}[${attr}]`);
        if (/^\s*(javascript|vbscript|data):/i.test(value)) found.push(`${tag}[${attr}=${value}]`);
      }
    }
    return found;
  }, DANGEROUS_TAGS);
  expect(dangerous, "dangerous markup reached the DOM").toEqual([]);
}

function feedList(page: Page): Locator {
  return page.getByRole("region", { name: "Activity" }).getByRole("list", { name: "Activity" });
}

test("XSS: markdown payloads stored as comments render inert", async ({ browser }) => {
  const writer = await person(browser, "rkeller");
  const page = writer.page;
  const seen = watch(page);
  await page.goto(`/tickets/${HUNT}`);
  const composer = page.getByRole("form", { name: "Add a comment" });
  const box = composer.getByRole("textbox", { name: "Add a comment" });
  const marker = `xss-e2e-${randomUUID().slice(0, 8)}`;
  for (const [index, payload] of MARKDOWN_PAYLOADS.entries()) {
    await box.fill(`${marker} ${index}\n\n${payload}`);
    await box.press("Control+Enter");
    await expect(box).toHaveValue("");
  }
  await page.reload();
  const feed = page.getByRole("region", { name: "Activity" });
  await expect(
    feed.getByRole("article").filter({ hasText: `${marker} ${MARKDOWN_PAYLOADS.length - 1}` }),
  ).toBeVisible();
  await expectInert(page, seen, feedList(page));
  await writer.context.close();
});

test("XSS: hostile server HTML stays inert in the browser (client sanitizer)", async ({
  browser,
}) => {
  const reader = await person(browser, "rkeller");
  const page = reader.page;
  const seen = watch(page);
  await test.step("as if the API had been tampered with: every payload as a comment's html", async () => {
    await page.route(`**/api/v1/tickets/${HUNT}/activity**`, async (route) => {
      const response = await route.fetch();
      const body = (await response.json()) as { items: Record<string, unknown>[] };
      const template = body.items.find((entry) => entry["kind"] === "comment") ?? body.items[0];
      if (template === undefined) throw new Error("the hunt has no activity to copy");
      const hostile = HOSTILE_HTML.map((html, index) => ({
        ...template,
        id: randomUUID(),
        kind: "comment",
        textMd: `hostile ${index}`,
        html,
      }));
      await route.fulfill({ response, json: { ...body, items: [...body.items, ...hostile] } });
    });
  });
  await page.route("**/api/v1/markdown/preview", (route) =>
    route.fulfill({ json: { html: HOSTILE_HTML.join("\n") } }),
  );
  await page.goto(`/tickets/${HUNT}`);
  const feed = page.getByRole("region", { name: "Activity" });
  await expect(feed.getByRole("article").nth(HOSTILE_HTML.length - 1)).toBeVisible();
  await expectInert(page, seen, feedList(page));

  const composer = page.getByRole("form", { name: "Add a comment" });
  await composer.getByRole("textbox", { name: "Add a comment" }).fill("preview me");
  await composer.getByRole("tab", { name: "Preview" }).click();
  await expect(composer.getByRole("tabpanel", { name: "Preview" })).not.toBeEmpty();
  await expectInert(page, seen, composer.getByRole("tabpanel", { name: "Preview" }));
  await reader.context.close();
});
