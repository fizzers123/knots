import { operations } from "@vibesoar/contracts-ts";
import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";

const session = operations.getMe?.response as {
  user: { id: string; displayName: string; roles: string[]; groupIds?: string[] };
};
const incident = (operations.listQueueTickets?.response as { items: Record<string, unknown>[] })
  .items[0];
const inboxItem = (operations.listApprovalInbox?.response as { items: Record<string, unknown>[] })
  .items[0];

/**
 * AN-083: the home windows show the placeholder where a row's `maskedFields` names a field
 * (My queue, My requests) and never quote a masked title (the decision tile names the id);
 * a real title that reads like the marker is text. The UI decides from the list only.
 */
const MASKED_TICKET = {
  ...incident,
  id: "SEC-INC-48390",
  classification: "cid",
  title: "[CID masked]",
  sla: [],
  maskedFields: ["title"],
};
const LOOKALIKE_TICKET = {
  ...incident,
  id: "SEC-INC-48391",
  title: "[CID masked]",
  sla: [],
  maskedFields: [],
};

async function card(name: string) {
  const heading = await screen.findByRole("heading", { level: 2, name });
  const section = heading.closest("section");
  if (section === null) throw new Error(`no card ${name}`);
  return section;
}

function rowOf(container: HTMLElement, id: string): HTMLElement {
  const row = within(container).getByRole("link", { name: id }).closest("tr");
  if (row === null) throw new Error(`no row ${id}`);
  return row;
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-10-27T10:00:00"));
});

afterEach(() => {
  vi.useRealTimers();
});

describe("masked fields on the home page (AN-083)", () => {
  it("shows the placeholder in My queue for a masked title, a lookalike as text", async () => {
    server.use(
      http.get(apiUrl("/queues/mine/tickets"), () =>
        HttpResponse.json({ items: [MASKED_TICKET, LOOKALIKE_TICKET], nextCursor: null }),
      ),
    );
    await renderApp("/");
    const work = await card("My queue");
    await within(work).findByRole("link", { name: MASKED_TICKET.id });
    const masked = rowOf(work, MASKED_TICKET.id);
    expect(masked.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(masked.textContent).not.toContain("[CID masked]");
    const lookalike = rowOf(work, LOOKALIKE_TICKET.id);
    expect(lookalike.querySelector("[data-cid-masked]")).toBeNull();
    expect(lookalike.textContent).toContain("[CID masked]");
  });

  it("never quotes a masked title in the decision tile", async () => {
    server.use(
      http.get(apiUrl("/approvals/inbox"), () =>
        HttpResponse.json({
          items: [{ ...inboxItem, title: "[CID masked]", maskedFields: ["title"] }],
          nextCursor: null,
        }),
      ),
    );
    await renderApp("/");
    const needs = await card("Needs you now");
    const tile = (await within(needs).findByText("Your decision")).closest("li");
    if (tile === null) throw new Error("no decision tile");
    await within(tile).findByText(/requested by/);
    expect(tile.textContent).toContain(String(inboxItem?.ticketId));
    expect(tile.textContent).not.toContain("[CID masked]");
  });

  it("shows the placeholder in My requests for a masked title", async () => {
    server.use(
      http.get(apiUrl("/me"), () =>
        HttpResponse.json({
          ...session,
          user: { id: "jmeier", displayName: "jmeier", roles: ["employee"], groupIds: [] },
        }),
      ),
      http.get(apiUrl("/portal/requests"), () =>
        HttpResponse.json({
          items: [
            {
              ticketId: "SEC-RPT-50121",
              type: "security_report",
              title: "[CID masked]",
              state: "triage",
              createdAt: "2026-10-27T07:31:00Z",
              maskedFields: ["title"],
            },
            {
              ticketId: "SEC-RPT-50122",
              type: "security_report",
              title: "[CID masked]",
              state: "triage",
              createdAt: "2026-10-27T07:31:00Z",
              maskedFields: [],
            },
          ],
          nextCursor: null,
        }),
      ),
    );
    await renderApp("/");
    const requests = await card("My requests");
    const masked = (await within(requests).findByText(/SEC-RPT-50121/)).closest("li");
    const lookalike = within(requests)
      .getByText(/SEC-RPT-50122/)
      .closest("li");
    expect(masked?.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(masked?.textContent).not.toContain("[CID masked]");
    expect(lookalike?.querySelector("[data-cid-masked]")).toBeNull();
    expect(lookalike?.textContent).toContain("[CID masked]");
  });
});
