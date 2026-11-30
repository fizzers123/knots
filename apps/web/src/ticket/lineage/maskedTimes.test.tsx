import { operations } from "@vibesoar/contracts-ts";
import { screen, within } from "@testing-library/react";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe } from "../../findings/test/helpers";
import { renderApp } from "../../shell/test/render";
import { apiUrl, server } from "../../shell/test/server";
import { serveTicketStory, ticket, TICKET_ID } from "../test/fixtures";
import type { Lineage } from "./api";

const CLEARED = operations["getTicketLineage"]?.response as Lineage;

/** The same lineage as an uncleared reader of a work item with masked dates gets it. */
const WITHHELD: Lineage = {
  ...CLEARED,
  signals: (CLEARED.signals ?? []).map((signal) => ({
    ...signal,
    receivedAt: null,
    observedAt: null,
    rawViewable: false,
    bronze: {
      ...signal.bronze,
      retainedUntil: null,
      item:
        signal.bronze.item == null
          ? signal.bronze.item
          : { ...signal.bronze.item, receivedAt: null, occurredAt: null },
    },
  })),
  alerts: (CLEARED.alerts ?? []).map((alert) => ({ ...alert, attachedAt: null })),
  decisions: (CLEARED.decisions ?? []).map((decision) => ({ ...decision, decidedAt: null })),
  context: (CLEARED.context ?? []).map((section) => ({ ...section, fetchedAt: null })),
  maskedFields: [
    "signals.receivedAt",
    "signals.observedAt",
    "signals.bronze.item.receivedAt",
    "signals.bronze.item.occurredAt",
    "signals.bronze.retainedUntil",
    "alerts.attachedAt",
    "decisions.decidedAt",
    "context.fetchedAt",
  ],
};

function serveLineage(lineage: Lineage): void {
  server.use(
    http.get(apiUrl(`/tickets/${TICKET_ID}/lineage`), () =>
      HttpResponse.json(lineage as JsonBodyType),
    ),
  );
}

async function openLineage(): Promise<HTMLElement> {
  serveMe(["incident_responder"], ["soc-l2"], "rkeller");
  serveTicketStory();
  const { user } = await renderApp(`/tickets/${TICKET_ID}`, { entityDrawer: false });
  await screen.findByRole("heading", { level: 1, name: ticket.title });
  const panel = await screen.findByRole("region", { name: "Lineage" });
  await user.click(within(panel).getByRole("button", { name: "Show lineage" }));
  await within(panel).findByRole("table", { name: /Signals and the Bronze items/ });
  return panel;
}

function tables(panel: HTMLElement): HTMLElement[] {
  return within(panel).getAllByRole("table");
}

/**
 * AN-107: where the lineage's `maskedFields` names a time, the panel shows the CID
 * placeholder for it and no raw button; a cleared lineage shows every time.
 */
const SUITE = "withheld lineage times (AN-107)";

describe(SUITE, { timeout: 20_000 }, () => {
  it("shows the placeholder for every withheld time, never a time of the work item", async () => {
    serveLineage(WITHHELD);
    const panel = await openLineage();
    const shown = tables(panel);

    for (const table of shown) {
      expect(table.textContent).not.toMatch(/2026|07:4|08:05/);
    }
    expect(panel.querySelectorAll("[data-cid-masked]").length).toBeGreaterThanOrEqual(5);
    expect(within(panel).queryByRole("button", { name: /Raw item/ })).toBeNull();
  });

  it("shows every time of a cleared lineage", async () => {
    serveLineage(CLEARED);
    const panel = await openLineage();

    expect(panel.querySelector("[data-cid-masked]")).toBeNull();
    const [signals] = tables(panel);
    expect(signals?.textContent).toMatch(/2026|27/);
  });
});
