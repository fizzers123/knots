import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { Obligation } from "../compliance/queries";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { serveTicketStory, ticket, TICKET_ID } from "./test/fixtures";

/**
 * The reporting duty in the ticket's rail (GP-005): the card opens by itself while a
 * deadline is urgent, and recording the submission that meets that deadline must not close
 * it under the user's hands. The submission then shows under Submissions without a reload.
 */
const NOW = "2026-11-01T10:00:00Z";

/** FINMA decided as reportable, nothing submitted: the initial report is due in 4 hours. */
function notSubmitted(): Obligation {
  const o = structuredClone(
    operations.listReportingObligations?.response as Obligation[],
  )[0] as Obligation;
  return {
    ...o,
    deadlines: [
      { ruleId: "initial", dueAt: "2026-11-01T14:00:00Z", metAt: null, kind: "statutory" },
      { ruleId: "full", dueAt: "2026-11-03T14:00:00Z", metAt: null, kind: "statutory" },
    ],
    submissions: [],
  };
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(NOW));
});

afterEach(() => {
  vi.useRealTimers();
});

describe("right rail: reporting duty", () => {
  it("opens by itself while the initial report is due within a day and stays open after the submission that meets it, though no deadline is urgent any more", async () => {
    let stored = notSubmitted();
    serveTicketStory();
    server.use(
      http.get(apiUrl(`/tickets/${TICKET_ID}/reporting`), () =>
        HttpResponse.json([stored] as JsonBodyType),
      ),
      http.post(apiUrl(`/tickets/${TICKET_ID}/reporting/finma/submissions`), () => {
        stored = {
          ...stored,
          deadlines: [
            {
              ruleId: "initial",
              dueAt: "2026-11-01T14:00:00Z",
              metAt: "2026-11-01T10:00:00Z",
              kind: "statutory",
            },
            { ruleId: "full", dueAt: "2026-11-03T14:00:00Z", metAt: null, kind: "statutory" },
          ],
          submissions: [
            {
              id: "7d2c9a4e-3b1f-4c6d-8e5a-9f0b1c2d3e4f",
              ruleId: "initial",
              submittedAt: "2026-11-01T10:00:00Z",
              submittedBy: "rkeller",
              authorityReference: "FINMA-DEMO-0001",
            },
          ],
        };
        return HttpResponse.json(stored as JsonBodyType, { status: 201 });
      }),
    );
    const { user } = await renderApp(`/tickets/${TICKET_ID}`);
    await screen.findByRole("heading", { level: 1, name: ticket.title });

    const rail = document.getElementById("ticket-rail-reporting") as HTMLElement;
    await waitFor(() => expect(within(rail).getByText(/^FINMA Initial report: /)).toBeTruthy());
    const toggle = within(rail).getByRole("button", { name: "Hide" });
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    const finma = await within(rail).findByRole("article", { name: /FINMA/ });
    await user.click(within(finma).getByRole("button", { name: "Show details" }));

    const form = within(finma).getByRole("form", { name: "Mark as submitted" });
    fireEvent.change(within(form).getByRole("combobox", { name: "Report" }), {
      target: { value: "initial" },
    });
    await user.type(
      within(form).getByRole("textbox", { name: "Authority reference" }),
      "FINMA-DEMO-0001",
    );
    await user.click(within(form).getByRole("button", { name: "Mark as submitted" }));

    await waitFor(() => expect(within(rail).getByText(/^FINMA Full report: /)).toBeTruthy());
    expect(within(rail).getByRole("button", { name: "Hide" }).getAttribute("aria-expanded")).toBe(
      "true",
    );
    const submissions = within(rail).getByRole("heading", { name: "Submissions" })
      .parentElement as HTMLElement;
    expect(submissions.textContent).toMatch(/Initial report: FINMA-DEMO-0001, .* by R\. Keller/);
    expect(within(form).getByRole("status").textContent).toBe("Submission recorded.");
  });
});
