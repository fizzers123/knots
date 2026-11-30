import { screen, within } from "@testing-library/react";
import { schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { myRequest, serveMe } from "./test/helpers";

const MASKED = myRequest({
  ticketId: "SEC-RPT-50121",
  title: "[CID masked]",
  state: "closed",
  outcome: "[CID masked]",
  maskedFields: ["title", "outcome"],
});
const LOOKALIKE = myRequest({ title: "[CID masked]", maskedFields: [] });
const MASKED_ACCESS = myRequest({
  ticketId: "ACC-REQ-50131",
  type: "access_request",
  title: "[CID masked]",
  state: "rejected",
  updatedAt: null,
  closedAt: null,
  outcome: "[CID masked]",
  sodConflicts: [],
  approvalSteps: [],
  maskedFields: ["title", "outcome", "updatedAt", "closedAt", "sodConflicts"],
});
const CLEARED_ACCESS = myRequest({
  ticketId: "ACC-REQ-50131",
  type: "access_request",
  title: "Payments Hub: release payments for jmeier",
  state: "rejected",
  updatedAt: "2026-10-31T13:47:00Z",
  closedAt: "2026-11-01T16:23:00Z",
  sodConflicts: [
    {
      entitlementId: "payments-release",
      conflictsWith: "gg-zh-client-advisory",
      heldSince: "2025-02-01T08:00:00Z",
    },
  ],
  maskedFields: [],
});

function serveDetail(item: Record<string, unknown>) {
  server.use(
    http.get(apiUrl(`/portal/requests/${String(item.ticketId)}`), () => HttpResponse.json(item)),
  );
}

function factOf(term: string): HTMLElement {
  const label = screen.getByText(term, { selector: "dt" });
  const value = label.nextElementSibling;
  if (!(value instanceof HTMLElement)) throw new Error(`no value for ${term}`);
  return value;
}

function serveList(items: Record<string, unknown>[]) {
  server.use(
    http.get(apiUrl("/portal/requests"), () => HttpResponse.json({ items, nextCursor: null })),
  );
}

async function cardOf(ticketId: string): Promise<HTMLElement> {
  const id = await screen.findByText(ticketId);
  const card = id.closest("li");
  if (card === null) throw new Error(`no card for ${ticketId}`);
  return card;
}

describe("masked fields in My requests (AN-083)", () => {
  it("shows the placeholder for a masked title and outcome", async () => {
    serveMe();
    serveList([MASKED]);
    await renderApp("/portal/requests");
    const card = await cardOf("SEC-RPT-50121");
    expect(card.querySelectorAll("[data-cid-masked]")).toHaveLength(2);
    expect(card.textContent).not.toContain("[CID masked]");
  });

  it("shows a real title that reads like the marker as text", async () => {
    serveMe();
    serveList([LOOKALIKE]);
    await renderApp("/portal/requests");
    const card = await cardOf("SEC-RPT-50120");
    expect(card.querySelector("[data-cid-masked]")).toBeNull();
    expect(within(card).getByRole("link").textContent).toBe("[CID masked]");
  });

  it("shows the placeholder as the page title of a masked request", async () => {
    serveMe();
    server.use(http.get(apiUrl("/portal/requests/SEC-RPT-50121"), () => HttpResponse.json(MASKED)));
    await renderApp("/portal/requests/SEC-RPT-50121");
    const loadedRequestHeading = await screen.findByRole("heading", {
      level: 1,
      name: /Client data masked/,
    });
    expect(loadedRequestHeading.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(screen.getByRole("main").textContent).not.toContain("[CID masked]");
  });
});

describe("masked dates and conflicts of a request (AN-093)", () => {
  it("accepts the masked answer with the generated zod schema", () => {
    expect(schemas.GetMyRequestResponse.safeParse(MASKED_ACCESS).error).toBeUndefined();
    expect(
      schemas.GetMyRequestResponse.safeParse({
        ...MASKED_ACCESS,
        updatedAt: "2026-10-31T13:47:00Z",
      }).error,
    ).toBeUndefined();
  });

  it("shows the placeholder for each date and the conflicts the API withholds", async () => {
    serveMe();
    serveDetail(MASKED_ACCESS);
    await renderApp("/portal/requests/ACC-REQ-50131");
    await screen.findByRole("heading", { level: 1, name: /Client data masked/ });
    for (const term of ["Last update", "Closed"]) {
      expect(factOf(term).querySelector("[data-cid-masked]")).not.toBeNull();
    }
    const sod = screen.getByRole("region", { name: /segregation of duties/i });
    expect(sod.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(screen.getByRole("main").textContent).not.toContain("[CID masked]");
  });

  it("shows the dates and the conflicts to a cleared reader", async () => {
    serveMe();
    serveDetail(CLEARED_ACCESS);
    await renderApp("/portal/requests/ACC-REQ-50131");
    await screen.findByRole("heading", { level: 1, name: /release payments/ });
    for (const term of ["Last update", "Closed"]) {
      expect(factOf(term).querySelector("[data-cid-masked]")).toBeNull();
      expect(factOf(term).textContent).not.toBe("");
    }
    expect(screen.getByRole("main").querySelector("[data-cid-masked]")).toBeNull();
  });
});
