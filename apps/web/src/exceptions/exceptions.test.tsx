import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  apiError,
  capture,
  FORM_TYPING_TIMEOUT_MS,
  serveMe,
  serveTicket,
  useFixedClock,
} from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";

/**
 * The exception panel on the ticket page (SEC-EXC): details, expiry clock and reminder,
 * recording the accepted risk, the fields fixed once approved (409
 * approved_exception_locked) and final states, against MSW with a fixed clock.
 */
const EXCEPTION = {
  id: "SEC-EXC-50210",
  type: "security_exception",
  title: "Legacy Windows server on Payments Hub TEST",
  state: "active",
};
/** 20 days after the fixed clock (2026-10-30T05:00Z): the reminder is due. */
const EXPIRES_20_DAYS_AFTER_THE_FIXED_CLOCK = "2026-11-19T05:00:00Z";
const DETAILS = {
  ticketId: EXCEPTION.id,
  riskOwnerId: "rhuber",
  riskStatement: "Legacy Windows server on Payments Hub TEST cannot be patched.",
  compensatingControls: [
    { description: "Host isolated in its own zone, SMB blocked from clients." },
    { description: "Daily EDR scan and alert on any logon.", controlId: "edr-coverage" },
  ],
  requestedAt: "2026-03-20T09:00:00Z",
  approvedAt: "2026-03-31T10:00:00Z",
  expiresAt: EXPIRES_20_DAYS_AFTER_THE_FIXED_CLOCK,
  reminderAt: "2026-10-20T05:00:00Z",
  coveredTicketIds: ["SEC-VUL-50170"],
};

function serveDetails(details: Record<string, unknown> = DETAILS, status = 200) {
  server.use(
    http.get(apiUrl(`/exceptions/${EXCEPTION.id}`), () => HttpResponse.json(details, { status })),
  );
}

async function openException(state = "active", roles = ["analyst_l2"]) {
  serveMe(roles);
  serveTicket({ ...EXCEPTION, state });
  const rendered = await renderApp(`/tickets/${EXCEPTION.id}`);
  const panel = await screen.findByRole("region", { name: "Exception" });
  return { ...rendered, panel };
}

beforeEach(useFixedClock);
afterEach(() => {
  vi.useRealTimers();
});

describe("exception panel", { timeout: FORM_TYPING_TIMEOUT_MS }, () => {
  it("shows the accepted risk, the expiry clock and the due reminder", async () => {
    serveDetails();
    const { panel } = await openException();
    await within(panel).findByText(DETAILS.riskStatement);
    expect(within(panel).getByRole("link", { name: "rhuber" })).toBeTruthy();
    const controls = within(panel).getByRole("list", { name: "Compensating controls" });
    expect(within(controls).getAllByRole("listitem")).toHaveLength(2);
    expect(within(controls).getByText("edr-coverage")).toBeTruthy();
    expect(within(panel).getByTestId("due-clock").textContent).toBe("20 d 0 h left");
    expect(within(panel).getByText("Expires within 30 days")).toBeTruthy();
    const covered = within(panel).getByRole("list", { name: "Covered work items" });
    expect(within(covered).getByRole("link", { name: "SEC-VUL-50170" })).toBeTruthy();
  });

  it("keeps the accepted risk fixed once active, only lets the expiry move earlier and still removes a covered work item", async () => {
    serveDetails();
    const update = capture("patch", `/exceptions/${EXCEPTION.id}`, 200, DETAILS);
    const { user, panel } = await openException();
    await user.click(await within(panel).findByRole("button", { name: "Edit exception" }));
    expect(
      within(panel).getByText(/The accepted risk is fixed once the exception is approved/),
    ).toBeTruthy();
    expect((within(panel).getByLabelText("Risk statement") as HTMLTextAreaElement).disabled).toBe(
      true,
    );
    expect(within(panel).queryByLabelText("Work item to cover")).toBeNull();
    const expiry = within(panel).getByLabelText("Expires") as HTMLInputElement;
    await user.clear(expiry);
    await user.type(expiry, "2026-12-01T10:00");
    await user.click(within(panel).getByRole("button", { name: "Save exception" }));
    expect(
      within(panel).getByText("Once approved, the expiry may only move earlier."),
    ).toBeTruthy();
    expect(update.count()).toBe(0);

    await user.clear(expiry);
    await user.type(expiry, "2026-11-10T10:00");
    await user.click(within(panel).getByRole("button", { name: "Remove SEC-VUL-50170" }));
    await user.click(within(panel).getByRole("button", { name: "Save exception" }));
    expect((await within(panel).findByRole("status")).textContent).toBe("Saved.");
    expect(update.bodies).toHaveLength(1);
    expect(update.bodies[0]).toMatchObject({ coveredTicketIds: [] });
    expect(Object.keys(update.bodies[0] as object).sort()).toEqual([
      "coveredTicketIds",
      "expiresAt",
    ]);
  });

  it("names the locked fields of a 409 approved_exception_locked", async () => {
    serveDetails();
    capture(
      "patch",
      `/exceptions/${EXCEPTION.id}`,
      409,
      apiError("approved_exception_locked", "Locked", {
        fields: ["expiresAt", "coveredTicketIds"],
      }),
    );
    const { user, panel } = await openException("approved");
    await user.click(await within(panel).findByRole("button", { name: "Edit exception" }));
    const owner = within(panel).getByLabelText("Risk owner");
    await user.clear(owner);
    await user.type(owner, "msteiner");
    await user.click(within(panel).getByRole("button", { name: "Save exception" }));
    expect((await within(panel).findByRole("alert")).textContent).toBe(
      "The exception is approved, so these fields are fixed: Expires, Covered work items. A longer or wider acceptance needs a new exception.",
    );
  });

  it("records the accepted risk of a new exception in one update", async () => {
    serveDetails(apiError("not_found", "x"), 404);
    const update = capture("patch", `/exceptions/${EXCEPTION.id}`, 200, {
      ...DETAILS,
      approvedAt: null,
    });
    const { user, panel } = await openException("requested");
    await user.click(
      await within(panel).findByRole("button", { name: "Record the accepted risk" }),
    );
    await user.type(within(panel).getByLabelText("Risk owner"), "rhuber");
    await user.type(within(panel).getByLabelText("Risk statement"), "Cannot be patched.");
    await user.type(within(panel).getByLabelText("Description"), "Isolated zone.");
    const expiry = within(panel).getByLabelText("Expires");
    const moreThan12MonthsAfterTheRequest = "2027-11-01T10:00";
    await user.type(expiry, moreThan12MonthsAfterTheRequest);
    await user.click(within(panel).getByRole("button", { name: "Save exception" }));
    expect(within(panel).getByText(/at most 12 months after the request/)).toBeTruthy();
    await user.clear(expiry);
    await user.type(expiry, "2027-01-31T10:00");
    await user.type(within(panel).getByLabelText("Work item to cover"), "sec-vul-50170");
    await user.click(within(panel).getByRole("button", { name: "Add work item" }));
    await user.click(within(panel).getByRole("button", { name: "Save exception" }));
    expect((await within(panel).findByRole("status")).textContent).toBe("Saved.");
    expect(update.bodies).toEqual([
      {
        riskOwnerId: "rhuber",
        riskStatement: "Cannot be patched.",
        compensatingControls: [{ description: "Isolated zone.", controlId: null }],
        expiresAt: new Date("2027-01-31T10:00").toISOString(),
        coveredTicketIds: ["SEC-VUL-50170"],
      },
    ]);
  });

  it("stops the clock and offers no edit once expired", async () => {
    serveDetails({ ...DETAILS, expiresAt: "2026-10-29T05:00:00Z" });
    const { panel } = await openException("expired");
    await within(panel).findByText(DETAILS.riskStatement);
    expect(within(panel).getByTestId("due-clock").textContent).toBe("Expired");
    expect(within(panel).queryByText("Expires within 30 days")).toBeNull();
    expect(within(panel).queryByRole("button", { name: "Edit exception" })).toBeNull();
    expect(
      await within(panel).findByText(
        "A rejected, expired or revoked exception can no longer change.",
      ),
    ).toBeTruthy();
  });

  it("explains 409 exception_closed", async () => {
    serveDetails();
    capture("patch", `/exceptions/${EXCEPTION.id}`, 409, apiError("exception_closed", "x"));
    const { user, panel } = await openException("assessing");
    await user.click(await within(panel).findByRole("button", { name: "Edit exception" }));
    await user.type(within(panel).getByLabelText("Risk statement"), " Reviewed.");
    await user.click(within(panel).getByRole("button", { name: "Save exception" }));
    expect((await within(panel).findByRole("alert")).textContent).toBe(
      "The exception is rejected, expired or revoked and can no longer change.",
    );
  });
});
