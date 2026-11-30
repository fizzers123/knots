import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import type { ApprovalInboxItem } from "./queries";
import { inboxItem, me } from "./test/fixtures";

const APPROVER = me({ id: "nammann", displayName: "N. Ammann", roles: ["approver"] });

const MASKED = inboxItem({
  title: "[CID masked]",
  requestedForId: null,
  requestedForName: null,
  riskClass: null,
  entitlement: null,
  sodConflicts: [],
  maskedFields: ["title", "requestedForId", "entitlement", "sodConflicts"],
});
const LOOKALIKE = inboxItem({
  subjectId: "ACC-REQ-48259",
  ticketId: "ACC-REQ-48259",
  title: "[CID masked]",
  maskedFields: [],
});

function serve(items: ApprovalInboxItem[]) {
  server.use(
    http.get(apiUrl("/approvals/inbox"), () => HttpResponse.json({ items, nextCursor: null })),
    http.get(apiUrl("/approvals"), () => HttpResponse.json({ items: [], nextCursor: null })),
    http.get(apiUrl("/me"), () => HttpResponse.json(APPROVER)),
  );
}

async function card(ticketId: string): Promise<HTMLElement> {
  const region = await screen.findByRole("region", { name: "Waiting for a decision" });
  const found = within(region)
    .getAllByRole("article")
    .find((article) => article.textContent?.includes(ticketId) === true);
  if (found === undefined) throw new Error(`no card for ${ticketId}`);
  return found;
}

/**
 * AN-083: an inbox card shows the placeholder where the item's `maskedFields` names a field
 * (the title, the person it is for, the summary, the SoD conflicts), and a real title that
 * reads like the marker as text. The UI decides from the list only.
 */
const TITLE_FOR_WHOM_SUMMARY_AND_SOD_CONFLICTS = 4;

describe("masked fields in the approvals inbox (AN-083)", () => {
  it("shows the placeholder for each named field, never the value sent", async () => {
    serve([MASKED]);
    await renderApp("/approvals");
    const masked = await card(MASKED.ticketId);
    const heading = within(masked).getByRole("heading");
    expect(heading.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(masked.textContent).not.toContain("[CID masked]");
    expect(masked.querySelectorAll("[data-cid-masked]")).toHaveLength(
      TITLE_FOR_WHOM_SUMMARY_AND_SOD_CONFLICTS,
    );
    expect(within(masked).getByText("For")).toBeTruthy();
  });

  it("shows a real title that reads like the marker as text", async () => {
    serve([LOOKALIKE]);
    await renderApp("/approvals");
    const lookalike = await card(LOOKALIKE.ticketId);
    expect(lookalike.querySelector("[data-cid-masked]")).toBeNull();
    expect(within(lookalike).getByRole("heading").textContent).toContain("[CID masked]");
  });
});
