import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import type { Entity, Provenance } from "./queries";
import { serveGraph } from "./test/graph";

/**
 * AN-109: a firewall change record and its provenance carry what the API masked for the
 * reader in `maskedFields`. The drawer's fields and the provenance show the CID
 * placeholder exactly there, decided from the list only: a withheld time is `null` and must
 * not read as empty, and a real text that equals the marker is shown as text.
 */
const RECORD = "firewall_rule:fw-zh-01-88~fw-chg-48231";
const MARKER = "[CID masked]";

const MASKED: Entity = {
  id: RECORD,
  kind: "firewall_rule",
  displayName: "Rule #88 change FW-CHG-48231",
  attributes: {
    record: "firewall_change",
    reasonMd: MARKER,
    push: { status: "succeeded", pushedBy: "msteiner", pushedAt: null },
    verification: { status: "passed", verifiedBy: "msteiner", verifiedAt: null },
  },
  sources: [],
  maskedFields: [
    "attributes.reasonMd",
    "attributes.push.pushedAt",
    "attributes.verification.verifiedAt",
  ],
};

const CLEARED: Entity = {
  ...MASKED,
  attributes: {
    record: "firewall_change",
    reasonMd: MARKER,
    push: { status: "succeeded", pushedBy: "msteiner", pushedAt: "2026-10-30T10:47:13Z" },
    verification: { status: "passed", verifiedBy: "msteiner", verifiedAt: null },
  },
  maskedFields: [],
};

const MASKED_PROVENANCE: Provenance = {
  objectId: RECORD,
  requestTicketId: "FW-CHG-48231",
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
      decodeURIComponent(String(params.entityId)) === RECORD
        ? HttpResponse.json(entity)
        : undefined,
    ),
    http.get(apiUrl("/entities/:entityId/provenance"), ({ params }) =>
      decodeURIComponent(String(params.entityId)) === RECORD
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

describe("a masked change record in the drawer", () => {
  it("shows the placeholder for each masked attribute, nested ones too", async () => {
    serve(MASKED, MASKED_PROVENANCE);
    await renderApp(`/entities/${encodeURIComponent(RECORD)}`);
    const main = screen.getByRole("main");
    const fields = await within(main).findByRole("region", { name: "Fields" });

    expect(masked(row(fields, "Reason md"))).toBe(true);
    expect(row(fields, "Reason md").textContent).not.toContain(MARKER);
    expect(masked(row(row(fields, "Push"), "Pushed at"))).toBe(true);
    expect(masked(row(row(fields, "Verification"), "Verified at"))).toBe(true);
    expect(masked(row(row(fields, "Push"), "Status"))).toBe(false);
  });

  it("shows a cleared reader's values, a text equal to the marker as text", async () => {
    serve(CLEARED, { ...MASKED_PROVENANCE, reason: MARKER, maskedFields: [] });
    await renderApp(`/entities/${encodeURIComponent(RECORD)}`);
    const main = screen.getByRole("main");
    const fields = await within(main).findByRole("region", { name: "Fields" });

    expect(masked(fields)).toBe(false);
    expect(row(fields, "Reason md").textContent).toBe(MARKER);
    expect(row(row(fields, "Push"), "Pushed at").querySelector("time")).not.toBeNull();
  });

  it("shows the placeholder for a masked reason and next review in the provenance", async () => {
    serve(MASKED, MASKED_PROVENANCE);
    await renderApp(`/entities/${encodeURIComponent(RECORD)}`);
    const main = screen.getByRole("main");
    const provenance = await within(main).findByRole("region", { name: "Provenance" });
    await within(provenance).findByText("Reason");

    expect(masked(row(provenance, "Reason"))).toBe(true);
    expect(row(provenance, "Reason").textContent).not.toContain(MARKER);
    expect(masked(row(provenance, "Next review"))).toBe(true);
  });
});
