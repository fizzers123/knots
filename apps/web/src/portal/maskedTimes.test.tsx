import { screen, within } from "@testing-library/react";
import { schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { myRequest, serveMe } from "./test/helpers";

const REPORT = "SEC-RPT-50120";

function reply(fields: Record<string, unknown>): Record<string, unknown> {
  return {
    ticketId: REPORT,
    kind: "comment",
    actorId: null,
    textMd: "",
    classification: "cid",
    containsCid: false,
    visibility: "requester",
    createdAt: null,
    maskedFields: ["createdAt"],
    ...fields,
  };
}

const WITHHELD_REPLIES = [
  reply({
    id: "1b5a8f9e-1c2d-4e3f-8a9b-0c1d2e3f4a5b",
    textMd: "We are looking into it.",
    html: "<p>We are looking into it.</p>",
  }),
  reply({
    id: "0b5a8f9e-1c2d-4e3f-8a9b-0c1d2e3f4a5b",
    actorId: "jmeier",
    textMd: "Thank you. I did not enter my password.",
    html: "<p>Thank you. I did not enter my password.</p>",
  }),
];

const STEPS = [
  { step: 1, label: "line_manager", status: "approved", decidedAt: "2026-10-30T10:47:00Z" },
  { step: 2, label: "service_owner", status: "pending", decidedAt: null },
] as const;
const CLEARED = myRequest({
  ticketId: "ACC-REQ-50131",
  type: "access_request",
  title: "Payments Hub: release payments for jmeier",
  state: "waiting_for_approval",
  approvalSteps: [...STEPS],
  maskedFields: [],
});
const WITHHELD = myRequest({
  ...CLEARED,
  approvalSteps: STEPS.map((step) => ({ ...step, decidedAt: null })),
  maskedFields: ["approvalSteps.decidedAt"],
});

function serveDetail(item: Record<string, unknown>) {
  server.use(
    http.get(apiUrl(`/portal/requests/${String(item.ticketId)}`), () => HttpResponse.json(item)),
  );
}

async function approval(): Promise<HTMLElement> {
  await screen.findByRole("heading", { level: 1, name: /release payments/ });
  return screen.getByRole("region", { name: "Approval" });
}

/**
 * AN-105: where the item's `maskedFields` names `approvalSteps.decidedAt`, a decided step
 * shows its status and the CID placeholder for when; a cleared item shows the time.
 */
const SUITE = "withheld decision times of a request (AN-105)";

describe(SUITE, () => {
  it("accepts the withheld answer with the generated zod schema", () => {
    expect(schemas.GetMyRequestResponse.safeParse(WITHHELD).error).toBeUndefined();
  });

  it("shows the placeholder for when a step was decided, never a time", async () => {
    serveMe();
    serveDetail(WITHHELD);
    await renderApp("/portal/requests/ACC-REQ-50131");
    const region = await approval();
    expect(region.querySelector("time")).toBeNull();
    expect(region.querySelectorAll("[data-cid-masked]")).toHaveLength(1);
  });

  it("shows the time to a cleared reader", async () => {
    serveMe();
    serveDetail(CLEARED);
    await renderApp("/portal/requests/ACC-REQ-50131");
    const region = await approval();
    expect(region.querySelector("time")?.getAttribute("dateTime")).toBe("2026-10-30T10:47:00Z");
    expect(region.querySelector("[data-cid-masked]")).toBeNull();
  });
});

describe("withheld reply times of a request (AN-105)", () => {
  it("keeps the API's order and shows the placeholder for when", async () => {
    serveMe();
    server.use(
      http.get(apiUrl(`/portal/requests/${REPORT}`), () =>
        HttpResponse.json(myRequest({ state: "triage" })),
      ),
      http.get(apiUrl(`/tickets/${REPORT}/activity`), () =>
        HttpResponse.json({ items: WITHHELD_REPLIES, nextCursor: null }),
      ),
    );
    await renderApp(`/portal/requests/${REPORT}`);
    const main = within(screen.getByRole("main"));
    const first = await main.findByText("We are looking into it.");
    const second = main.getByText("Thank you. I did not enter my password.");
    expect(first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const metas = [first, second].map((text) => text.closest("li"));
    for (const item of metas) {
      expect(item?.querySelector("[data-cid-masked]")).not.toBeNull();
      expect(item?.textContent).not.toMatch(/2026/);
    }
  });
});
