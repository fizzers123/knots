import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import type { Entity, Provenance } from "./queries";
import { serveGraph } from "./test/graph";

/**
 * AN-118: a membership carries what the API masked for the reader in `maskedFields`, as
 * the identity answer does. The drawer's fields and the provenance show the CID
 * placeholder exactly there, decided from the list only: a withheld time or approver is
 * `null` and must not read as empty, and a real text that equals the marker is text.
 */
const MEMBERSHIP = "group:finance-staff:member:jmeier";
const MARKER = "[CID masked]";

const MASKED: Entity = {
  id: MEMBERSHIP,
  kind: "group",
  displayName: "jmeier in Finance staff",
  attributes: {
    objectType: "membership",
    state: "active",
    updatedAt: null,
    temporaryRemoval: {
      incidentTicketId: "SEC-INC-48301",
      requestedAt: "2026-10-30T09:00:00Z",
      reason: MARKER,
      restoredAt: null,
      approvedBy: null,
    },
    pending: { operation: "remove", ticketId: "ACC-REQ-30102", approvedBy: null },
    review: { ticketId: "ACC-REV-30103", decidedAt: "2026-10-30T10:00:00Z" },
  },
  sources: ["active-directory"],
  maskedFields: [
    "attributes.updatedAt",
    "attributes.temporaryRemoval.reason",
    "attributes.temporaryRemoval.restoredAt",
    "attributes.temporaryRemoval.approvedBy",
    "attributes.pending.approvedBy",
  ],
};

const CLEARED: Entity = {
  ...MASKED,
  attributes: {
    objectType: "membership",
    state: "active",
    updatedAt: "2026-10-30T12:00:00Z",
    temporaryRemoval: {
      incidentTicketId: "SEC-INC-48301",
      requestedAt: "2026-10-30T09:00:00Z",
      reason: MARKER,
      restoredAt: "2026-10-30T11:00:00Z",
      approvedBy: "skaufmann",
    },
    pending: { operation: "remove", ticketId: "ACC-REQ-30102", approvedBy: "pfrei" },
    review: { ticketId: "ACC-REV-30103", decidedAt: "2026-10-30T10:00:00Z" },
  },
  maskedFields: [],
};

const MASKED_PROVENANCE: Provenance = {
  objectId: MEMBERSHIP,
  requestTicketId: "ACC-REQ-30101",
  businessOwnerId: "rhuber",
  technicalOwnerGroupId: "network-security",
  reason: MARKER,
  approvals: [],
  nextReviewAt: null,
  maskedFields: ["reason", "nextReviewAt"],
};

function serve(entity: Entity, provenance: Provenance) {
  serveGraph();
  server.use(
    http.get(apiUrl("/entities/:entityId"), ({ params }) =>
      decodeURIComponent(String(params.entityId)) === MEMBERSHIP
        ? HttpResponse.json(entity)
        : undefined,
    ),
    http.get(apiUrl("/entities/:entityId/provenance"), ({ params }) =>
      decodeURIComponent(String(params.entityId)) === MEMBERSHIP
        ? HttpResponse.json(provenance)
        : undefined,
    ),
  );
}

function row(section: HTMLElement, label: string): HTMLElement {
  const term = within(section)
    .getAllByText(label)
    .find((element) => element.tagName === "DT");
  const value = term?.nextElementSibling;
  if (!(value instanceof HTMLElement)) throw new Error(`no field ${label}`);
  return value;
}

function masked(element: HTMLElement): boolean {
  return element.querySelector("[data-cid-masked='true']") !== null;
}

async function fields(): Promise<HTMLElement> {
  await renderApp(`/entities/${encodeURIComponent(MEMBERSHIP)}`);
  return within(screen.getByRole("main")).findByRole("region", { name: "Fields" });
}

describe("a masked membership in the drawer", () => {
  it("shows the placeholder for each masked attribute, nested ones too", async () => {
    serve(MASKED, MASKED_PROVENANCE);
    const shown = await fields();
    const removal = row(shown, "Temporary removal");

    expect(masked(row(shown, "Updated"))).toBe(true);
    expect(masked(row(removal, "Reason"))).toBe(true);
    expect(row(removal, "Reason").textContent).not.toContain(MARKER);
    expect(masked(row(removal, "Restored at"))).toBe(true);
    expect(masked(row(removal, "Approved by"))).toBe(true);
    expect(masked(row(row(shown, "Pending"), "Approved by"))).toBe(true);
  });

  it("keeps what the identity answer keeps: the review and the removal request", async () => {
    serve(MASKED, MASKED_PROVENANCE);
    const shown = await fields();

    expect(masked(row(row(shown, "Review"), "Decided at"))).toBe(false);
    expect(masked(row(row(shown, "Temporary removal"), "Requested at"))).toBe(false);
    expect(row(row(shown, "Review"), "Decided at").querySelector("time")).not.toBeNull();
  });

  it("shows a cleared reader's values, a text equal to the marker as text", async () => {
    serve(CLEARED, {
      ...MASKED_PROVENANCE,
      nextReviewAt: "2027-04-28T09:00:00Z",
      maskedFields: [],
    });
    const shown = await fields();
    const removal = row(shown, "Temporary removal");

    expect(masked(shown)).toBe(false);
    expect(row(removal, "Reason").textContent).toBe(MARKER);
    expect(row(removal, "Approved by").textContent).toBe("skaufmann");
    expect(row(shown, "Updated").querySelector("time")).not.toBeNull();
  });

  it("shows the placeholder for a masked reason and next review in the provenance", async () => {
    serve(MASKED, MASKED_PROVENANCE);
    await renderApp(`/entities/${encodeURIComponent(MEMBERSHIP)}`);
    const main = screen.getByRole("main");
    const provenance = await within(main).findByRole("region", { name: "Provenance" });
    await within(provenance).findByText("Reason");

    expect(masked(row(provenance, "Reason"))).toBe(true);
    expect(masked(row(provenance, "Next review"))).toBe(true);
  });
});
