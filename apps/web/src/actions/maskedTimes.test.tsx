import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import type { ApprovalInboxItem } from "./queries";
import { inboxItem, me } from "./test/fixtures";

const APPROVER = me({ id: "nammann", displayName: "N. Ammann", roles: ["approver"] });
const CLEARED = inboxItem();
const WITHHELD = inboxItem({
  subjectId: "ACC-REQ-48259",
  ticketId: "ACC-REQ-48259",
  steps: CLEARED.steps.map((step) => ({ ...step, decidedAt: null })),
  maskedFields: ["steps.decidedAt"],
});

function serve(items: ApprovalInboxItem[]) {
  server.use(
    http.get(apiUrl("/approvals/inbox"), () => HttpResponse.json({ items, nextCursor: null })),
    http.get(apiUrl("/approvals"), () => HttpResponse.json({ items: [], nextCursor: null })),
    http.get(apiUrl("/me"), () => HttpResponse.json(APPROVER)),
  );
}

async function steps(ticketId: string): Promise<HTMLElement> {
  const region = await screen.findByRole("region", { name: "Waiting for a decision" });
  const card = within(region)
    .getAllByRole("article")
    .find((article) => article.textContent?.includes(ticketId) === true);
  if (card === undefined) throw new Error(`no card for ${ticketId}`);
  return within(card).getByRole("list", { name: "Approval steps" });
}

/**
 * AN-105: where the item's `maskedFields` names `steps.decidedAt`, a decided step shows who
 * decided and the CID placeholder for when; a cleared item shows the time.
 */
const SUITE = "withheld decision times in the approvals inbox (AN-105)";

describe(SUITE, () => {
  it("shows the approver and the placeholder, never a time", async () => {
    serve([WITHHELD, CLEARED]);
    await renderApp("/approvals");
    const withheld = await steps(WITHHELD.ticketId);
    const [first] = within(withheld).getAllByRole("listitem");
    expect(first?.textContent).toContain("Approved by D. Roth");
    expect(first?.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(first?.textContent).not.toMatch(/2026|08:15|\bon\b/);

    const cleared = await steps(CLEARED.ticketId);
    const [shown] = within(cleared).getAllByRole("listitem");
    expect(shown?.querySelector("[data-cid-masked]")).toBeNull();
    expect(shown?.textContent).toContain("Approved by D. Roth on");
  });
});
