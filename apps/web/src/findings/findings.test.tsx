import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import {
  apiError,
  capture,
  FORM_TYPING_TIMEOUT_MS,
  serveMe,
  serveTicket,
  useFixedClock,
} from "./test/helpers";

/**
 * The finding panel on the ticket page (SEC-FND): details, due clock, evidence links,
 * the edit form and its error states, against MSW with a fixed clock.
 */
const FINDING = {
  id: "SEC-FND-50140",
  type: "finding",
  title: "PAM sessions not reviewed within 30 days",
  state: "remediation",
};
/** Two days and three hours before the fixed clock (2026-10-30T05:00Z): overdue. */
const OVERDUE_BY_2_DAYS_3_HOURS_AT_THE_FIXED_CLOCK = "2026-10-28T02:00:00Z";
const DETAILS = {
  ticketId: FINDING.id,
  source: "regulator",
  authority: "FINMA",
  reference: "FINMA-2026-AUD-07",
  remediationOwnerId: "avogel",
  dueAt: OVERDUE_BY_2_DAYS_3_HOURS_AT_THE_FIXED_CLOCK,
  evidenceRefs: [
    { label: "CMDB coverage report", ref: "SEC-VUL-50160" },
    { label: "PAM vault", ref: "application:cyberark-vault" },
    { label: "Review export", ref: "evt-2026-10-01" },
  ],
};

function serveDetails(details: Record<string, unknown> = DETAILS, status = 200) {
  server.use(
    http.get(apiUrl(`/findings/${FINDING.id}`), () => HttpResponse.json(details, { status })),
  );
}

async function openFinding(state = "remediation", roles = ["analyst_l2"]) {
  serveMe(roles);
  serveTicket({ ...FINDING, state });
  const rendered = await renderApp(`/tickets/${FINDING.id}`);
  const panel = await screen.findByRole("region", { name: "Finding" });
  await within(panel).findByText("FINMA-2026-AUD-07");
  return { ...rendered, panel };
}

beforeEach(useFixedClock);
afterEach(() => {
  vi.useRealTimers();
});

describe("finding panel", { timeout: FORM_TYPING_TIMEOUT_MS }, () => {
  it("shows source, authority, reference, owner, due clock and evidence, linking only work items and entities", async () => {
    serveDetails();
    const { panel } = await openFinding();
    expect(within(panel).getByText("Regulator")).toBeTruthy();
    expect(within(panel).getByText("FINMA")).toBeTruthy();
    expect(within(panel).getByRole("link", { name: "avogel" })).toBeTruthy();
    const due = within(panel).getByTestId("due-clock");
    expect(due.textContent).toBe("Overdue by 2 d 3 h");
    expect(within(panel).getByText(/2026/, { selector: "time" }).getAttribute("dateTime")).toBe(
      DETAILS.dueAt,
    );
    const evidence = within(panel).getByRole("list", { name: "Evidence" });
    expect(within(evidence).getByRole("link", { name: "CMDB coverage report" })).toBeTruthy();
    expect(within(evidence).getByRole("link", { name: "PAM vault" })).toBeTruthy();
    expect(within(evidence).queryByRole("link", { name: "Review export" })).toBeNull();
  });

  it("counts down to a future due date and stops once verified", async () => {
    serveDetails({ ...DETAILS, dueAt: "2026-11-02T07:30:00Z" });
    const { panel, unmount } = await openFinding();
    expect(within(panel).getByTestId("due-clock").textContent).toBe("3 d 2 h left");
    unmount();
    const verified = await openFinding("verified");
    expect(within(verified.panel).getByTestId("due-clock").textContent).toBe(
      "Remediation verified",
    );
    expect(within(verified.panel).queryByRole("button", { name: "Edit finding" })).toBeNull();
  });

  it("saves only the changed fields", async () => {
    serveDetails();
    const update = capture("patch", `/findings/${FINDING.id}`, 200, {
      ...DETAILS,
      remediationOwnerId: "msteiner",
    });
    const { user, panel } = await openFinding();
    await user.click(await within(panel).findByRole("button", { name: "Edit finding" }));
    const owner = within(panel).getByLabelText("Remediation owner");
    await user.clear(owner);
    await user.type(owner, "msteiner");
    await user.click(within(panel).getByRole("button", { name: "Remove Evidence 3" }));
    await user.click(within(panel).getByRole("button", { name: "Save finding" }));
    expect((await within(panel).findByRole("status")).textContent).toBe("Saved.");
    expect(update.bodies).toEqual([
      { remediationOwnerId: "msteiner", evidenceRefs: DETAILS.evidenceRefs.slice(0, 2) },
    ]);
  });

  it("validates the form before sending", async () => {
    serveDetails();
    const update = capture("patch", `/findings/${FINDING.id}`, 200, DETAILS);
    const { user, panel } = await openFinding();
    await user.click(await within(panel).findByRole("button", { name: "Edit finding" }));
    const owner = within(panel).getByLabelText("Remediation owner");
    await user.clear(owner);
    await user.type(owner, "Not A User");
    await user.click(within(panel).getByRole("button", { name: "Add evidence" }));
    await user.click(within(panel).getByRole("button", { name: "Save finding" }));
    expect(within(panel).getByText("Enter a valid user ID.")).toBeTruthy();
    expect(within(panel).getByText("Every evidence link needs a label and an ID.")).toBeTruthy();
    expect(owner.getAttribute("aria-invalid")).toBe("true");
    expect(update.count()).toBe(0);
  });

  it.each([
    [
      "finding_closed",
      409,
      "The finding is verified or closed, so its details can no longer change.",
    ],
    ["details_missing", 409, "The finding details have not been recorded yet."],
    [
      "validation_failed",
      422,
      "KNOTS rejected the change. Check that the remediation owner is an active user.",
    ],
  ])("explains a failed update (%s)", async (code, status, text) => {
    serveDetails();
    capture("patch", `/findings/${FINDING.id}`, status, apiError(code, "x"));
    const { user, panel } = await openFinding();
    await user.click(await within(panel).findByRole("button", { name: "Edit finding" }));
    await user.type(within(panel).getByLabelText("Reference"), "-rev");
    await user.click(within(panel).getByRole("button", { name: "Save finding" }));
    expect((await within(panel).findByRole("alert")).textContent).toBe(text);
  });

  it("says when no details are recorded", async () => {
    serveDetails(apiError("not_found", "x"), 404);
    serveMe(["analyst_l2"]);
    serveTicket(FINDING);
    await renderApp(`/tickets/${FINDING.id}`);
    const panel = await screen.findByRole("region", { name: "Finding" });
    expect(
      await within(panel).findByText(
        "No finding details have been recorded for this work item yet.",
      ),
    ).toBeTruthy();
  });

  it("is read only for an auditor", async () => {
    serveDetails();
    const { panel } = await openFinding("remediation", ["auditor"]);
    expect(within(panel).queryByRole("button")).toBeNull();
  });
});
