import { screen, waitFor, within } from "@testing-library/react";
import { schemas, TicketMaskedField } from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { CID_MASK, serveTicketStory, ticket, TICKET_ID } from "./test/fixtures";
import type { Ticket } from "./types";

const FIELDS = Object.values(TicketMaskedField);
const TEXT_FIELDS: readonly TicketMaskedField[] = ["title", "descriptionMd"];
const LIST_FIELDS: readonly TicketMaskedField[] = ["serviceIds", "sla", "tags", "legalHolds"];

/** The fixture ticket as a `cid` ticket with a value in every maskable field. */
const FILLED = schemas.GetTicketResponse.parse({
  ...ticket,
  state: "resolved",
  classification: "cid",
  closedAt: "2026-10-28T10:00:00Z",
  requesterId: "jmeier",
  createdBy: "aweber",
  parentId: "SEC-INC-48200",
  dueAt: "2026-11-30T17:00:00Z",
  source: "mail-gateway",
  serviceIds: ["AA-1042"],
  tags: ["client-data"],
  legalHolds: [{ id: "LH-7", since: "2026-10-27T08:00:00Z" }],
});

/**
 * The API's answer to an uncleared reader with `field` in `cidFields` (AN-085, the rule of
 * `TicketMaskedField`): the free text holds the marker, every other field is withheld.
 */
function maskedFor(field: TicketMaskedField): Ticket {
  const withheld = TEXT_FIELDS.includes(field) ? CID_MASK : LIST_FIELDS.includes(field) ? [] : null;
  return {
    ...FILLED,
    title: CID_MASK,
    descriptionMd: CID_MASK,
    descriptionHtml: `<p>${CID_MASK}</p>`,
    [field]: withheld,
    cidFields: [field],
    maskedFields: [...new Set([...TEXT_FIELDS, field])],
  };
}

/** The plain fixture ticket with only `field` masked (and withheld). */
function shownExcept(field: TicketMaskedField): Ticket {
  return {
    ...ticket,
    classification: "cid",
    [field]: null,
    cidFields: [field],
    maskedFields: [field],
  };
}

describe("a masked field that is not text (AN-085)", () => {
  it.each(FIELDS)("%s: the masked ticket passes the generated zod schema", (field) => {
    expect(FILLED[field] ?? null).not.toBeNull();
    const parsed = schemas.GetTicketResponse.safeParse(maskedFor(field));
    expect(parsed.error).toBeUndefined();
  });

  it("refuses the marker in a field that is not text, as before AN-085", () => {
    const broken = { ...maskedFor("priority"), priority: CID_MASK };
    expect(schemas.GetTicketResponse.safeParse(broken).success).toBe(false);
  });

  it("shows the placeholder for every masked fact, never unassigned or none", async () => {
    const masked = schemas.GetTicketResponse.parse({
      ...maskedFor("priority"),
      priority: null,
      assignmentGroupId: null,
      assigneeId: null,
      requesterId: null,
      createdBy: null,
      parentId: null,
      updatedAt: null,
      closedAt: null,
      dueAt: null,
      sla: [],
      tags: [],
      legalHolds: [],
      cidFields: FIELDS,
      maskedFields: FIELDS,
    });
    serveTicketStory({ ticket: masked });
    await renderApp(`/tickets/${TICKET_ID}`);
    const title = await screen.findByRole("heading", { level: 1 });
    const header = title.closest("[data-page-header]") as HTMLElement;
    const fact = (term: string) =>
      within(header).getByText(term, { selector: "dt" }).nextElementSibling as HTMLElement;
    for (const term of ["Severity", "SLA", "Team", "Assignee"]) {
      expect(fact(term).textContent, term).toContain("Client data masked");
    }
    expect(fact("Assignee").textContent).not.toContain("Unassigned");
    const overview = document.getElementById("ticket-panel-overview") as HTMLElement;
    await waitFor(() =>
      expect(overview.querySelectorAll('[data-cid-masked="true"]').length).toBeGreaterThan(5),
    );
    expect(document.body.textContent).toContain("Legal holds:");
    expect(document.body.textContent).not.toContain(CID_MASK);
  });

  it("offers no severity change for a masked priority, the state buttons stay", async () => {
    serveTicketStory({ ticket: shownExcept("priority") });
    await renderApp(`/tickets/${TICKET_ID}`);
    await screen.findByRole("group", { name: "Change the state" });
    expect(screen.queryByLabelText("Severity", { selector: "select" })).toBeNull();
  });

  it.each<TicketMaskedField>(["assigneeId", "assignmentGroupId"])(
    "offers no Assign to me while %s is masked",
    async (field) => {
      serveTicketStory({ ticket: { ...shownExcept(field), assigneeId: null } });
      await renderApp(`/tickets/${TICKET_ID}`);
      await screen.findByRole("heading", { level: 1 });
      await screen.findAllByText("Client data masked");
      expect(screen.queryByRole("button", { name: "Assign to me" })).toBeNull();
    },
  );

  it("offers Assign to me on the same unassigned ticket when nothing is masked", async () => {
    serveTicketStory({ ticket: { ...ticket, assigneeId: null } });
    await renderApp(`/tickets/${TICKET_ID}`);
    expect(await screen.findByRole("button", { name: "Assign to me" })).toBeTruthy();
  });
});
