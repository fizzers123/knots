import { expect, test } from "@playwright/test";

import { API_URL } from "../src/env";
import { cast } from "../src/people";

/**
 * GAPS GP-009 (decision of the user): the SOC reads every firewall ticket, read only.
 * R. Keller (SOC L2) searches "FW-REQ" in the command palette and opens a firewall request that has
 * nothing to do with his work: FW-REQ-47950 (rejected, so it created no rule and no
 * incident of his can lead to it through the provenance trail). He reads it, but cannot
 * work it: no state change, no assignment, and the API refuses a comment and a decision.
 * An identity request outside his trail stays hidden.
 */
const people = cast();
test.afterAll(() => people.close());

/** A seeded firewall request of Network Security: R. Huber asked, M. Steiner rejected. */
const UNRELATED_REQUEST = "FW-REQ-47950";
const UNRELATED_TITLE = "Vendor VPN pool to Srv-Finance, all services";
/** A seeded access request of IAM (rejected, so no group behind it), outside his trail. */
const IDENTITY_REQUEST = "ACC-REQ-48010";
/**
 * 409 for the decision: the request is closed, and his portal role (`employee`) may decide
 * routed steps only; either way nothing is decided.
 */
const NOTHING_DECIDED = [403, 409];

test("SOC L2 searches FW-REQ and opens an unrelated firewall request read only", async ({
  browser,
}) => {
  const { context, page } = await people.get(browser, "rkeller");
  const api = context.request;
  await page.goto("/");

  await test.step("RD-010: search FW-REQ in the command palette, opened from the top bar", async () => {
    await page.getByRole("banner").getByRole("button", { name: "Search or jump to" }).click();
    const search = page.getByRole("search", { name: "Search work items, devices, users and more" });
    await search.getByRole("combobox").fill("FW-REQ");
    const results = page.getByRole("listbox", { name: "Search results" });
    const hit = results.getByRole("option").filter({ hasText: UNRELATED_REQUEST });
    await expect(hit).toBeVisible();
    await expect(hit).toContainText(UNRELATED_TITLE);
    await hit.click();
  });

  await expect(page).toHaveURL(new RegExp(`/tickets/${UNRELATED_REQUEST}$`));
  const main = page.getByRole("main");
  await expect(main.getByRole("heading", { level: 1 })).toContainText(UNRELATED_TITLE);

  await test.step("read only in the UI: the state and the team are Network Security's to change", async () => {
    await expect(main.getByRole("group", { name: "Change the state" })).toHaveCount(0);
    await expect(main.getByRole("button", { name: /^Move to / })).toHaveCount(0);
    await expect(main.getByRole("button", { name: /assign to me/i })).toHaveCount(0);
  });

  await test.step("read only in the API, whatever the browser shows", async () => {
    const comment = await api.post(`${API_URL}/api/v1/tickets/${UNRELATED_REQUEST}/comments`, {
      data: { textMd: "e2e GP-009: why was this rejected?" },
    });
    expect(comment.status(), await comment.text()).toBe(403);
    const decision = await api.post(`${API_URL}/api/v1/tickets/${UNRELATED_REQUEST}/decision`, {
      data: { decision: "approve" },
    });
    expect(NOTHING_DECIDED, await decision.text()).toContain(decision.status());
    const transition = await api.post(
      `${API_URL}/api/v1/tickets/${UNRELATED_REQUEST}/transitions`,
      {
        data: { toState: "open" },
      },
    );
    expect(transition.status(), await transition.text()).toBe(403);
    const after = await api.get(`${API_URL}/api/v1/tickets/${UNRELATED_REQUEST}`);
    expect(((await after.json()) as { state: string }).state).toBe("closed");
  });

  await test.step("lists agree with the single read; identity requests keep the need-to-know trail", async () => {
    const listed = await api.get(
      `${API_URL}/api/v1/tickets?q=FW-REQ&status=all&type=firewall_request&limit=50`,
    );
    expect(listed.ok(), await listed.text()).toBe(true);
    const ids = ((await listed.json()) as { items: { id: string }[] }).items.map((t) => t.id);
    expect(ids).toContain(UNRELATED_REQUEST);
    const identity = await api.get(`${API_URL}/api/v1/tickets/${IDENTITY_REQUEST}`);
    expect(identity.status()).toBe(404);
  });
});
