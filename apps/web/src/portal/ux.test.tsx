import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { appCatalogs, createTranslator } from "../i18n";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { approvalSummary, type ApprovalStep } from "./ApprovalProgress";
import { localDate, localDateTimeIso } from "./form";
import { validateReportSearch } from "./report";
import { capture, myRequest, serveMe } from "./test/helpers";

const t = createTranslator(appCatalogs(), "en", { strict: true });

const ACCESS_ID = "ACC-REQ-50131";

function accessRequest(steps: ApprovalStep[], fields: Record<string, unknown> = {}) {
  return myRequest({
    ticketId: ACCESS_ID,
    type: "access_request",
    title: "Payments Hub: release payments for jmeier",
    state: "waiting_for_approval",
    approvalSteps: steps,
    ...fields,
  });
}

const STEP1_DONE: ApprovalStep[] = [
  { step: 1, label: "line_manager", status: "approved", decidedAt: "2026-10-27T09:30:00Z" },
  { step: 2, label: "service_owner", status: "pending" },
];

describe("report a phishing mail (preset)", { timeout: 30_000 }, () => {
  it("starts at step 2 with the category chosen and today's date", async () => {
    serveMe();
    const bodies = capture(
      "/portal/security-reports",
      201,
      myRequest({ ticketId: "SEC-RPT-50132", state: "new" }),
    );
    const { user } = await renderApp("/portal");
    const tile = screen.getByRole("link", { name: "Report a phishing mail" });
    expect(tile.getAttribute("href")).toBe("/portal/report?category=phishing_mail");
    await user.click(tile);

    const main = within(screen.getByRole("main"));
    await main.findByRole("heading", { level: 2, name: "Step 2 of 4: What was affected" });
    const progress = main.getByRole("navigation", { name: "Progress" });
    expect(within(progress).getAllByRole("listitem")[0]?.textContent).toMatch(/\(completed\)/);
    expect(main.getByText(/^Category: Suspicious mail \(phishing\)\. Date: /)).toBeTruthy();

    await user.click(main.getByRole("checkbox", { name: "My mailbox" }));
    await user.click(main.getByRole("button", { name: "Continue" }));
    await user.type(await main.findByLabelText("Description"), "Invoice mail with a ZIP file.");
    await user.click(main.getByRole("button", { name: "Continue" }));
    await main.findByRole("heading", { level: 2, name: "Step 4 of 4: Review and send" });
    const changePresetValuesOnStep1 = main.getByRole("button", { name: /^Change What happened/ });
    expect(changePresetValuesOnStep1).toBeTruthy();
    await user.click(main.getByRole("button", { name: "Send the security report" }));
    await screen.findByRole("heading", { level: 1, name: "Your security report has been sent" });
    expect(bodies).toEqual([
      {
        category: "phishing_mail",
        occurredAt: localDateTimeIso(localDate(new Date()), "00:00"),
        affected: ["my_mail"],
        description: "Invoice mail with a ZIP file.",
      },
    ]);
  });

  it("goes back to step 1 with the preset chosen", async () => {
    serveMe();
    const { user } = await renderApp("/portal/report?category=phishing_mail");
    const main = within(screen.getByRole("main"));
    await main.findByRole("heading", { level: 2, name: "Step 2 of 4: What was affected" });
    await user.click(main.getByRole("button", { name: "Back" }));
    await main.findByRole("heading", { level: 2, name: "Step 1 of 4: What happened" });
    expect(
      (main.getByRole("radio", { name: /Suspicious mail \(phishing\)/ }) as HTMLInputElement)
        .checked,
    ).toBe(true);
  });

  it("ignores an unknown preset and starts at step 1", async () => {
    expect(validateReportSearch({ category: "ransom", entity: "x" })).toEqual({ entity: "x" });
    serveMe();
    await renderApp("/portal/report?category=ransom");
    await within(screen.getByRole("main")).findByRole("heading", {
      level: 2,
      name: "Step 1 of 4: What happened",
    });
  });
});

describe("approval progress in role terms", { timeout: 20_000 }, () => {
  it("summarises every state", () => {
    expect(approvalSummary(t, [])).toBeUndefined();
    expect(approvalSummary(t, null)).toBeUndefined();
    expect(approvalSummary(t, STEP1_DONE)).toBe("Step 1 of 2 done, waiting for the service owner.");
    expect(
      approvalSummary(t, [
        { step: 1, label: "line_manager", status: "pending" },
        { step: 2, label: "service_owner", status: "pending" },
      ]),
    ).toBe("No step done yet. Waiting for the line manager (step 1 of 2).");
    expect(
      approvalSummary(t, [
        { step: 1, label: "line_manager", status: "rejected", decidedAt: "2026-10-27T09:30:00Z" },
        { step: 2, label: "service_owner", status: "skipped" },
      ]),
    ).toBe("Rejected at step 1 of 2 by the line manager.");
    expect(
      approvalSummary(t, [
        { step: 1, label: "team_approver", status: "approved", decidedAt: "2026-10-27T09:30:00Z" },
      ]),
    ).toBe("Approved: the approval step is done.");
  });

  it("shows the progress on the request, with roles only", async () => {
    serveMe();
    server.use(
      http.get(apiUrl(`/portal/requests/${ACCESS_ID}`), () =>
        HttpResponse.json(accessRequest(STEP1_DONE)),
      ),
      http.get(apiUrl(`/tickets/${ACCESS_ID}/activity`), () =>
        HttpResponse.json({ items: [], nextCursor: null }),
      ),
    );
    await renderApp(`/portal/requests/${ACCESS_ID}`);
    const main = within(screen.getByRole("main"));
    const section = await main.findByRole("region", { name: "Approval" });
    expect(
      within(section).getByText("Step 1 of 2 done, waiting for the service owner."),
    ).toBeTruthy();
    const steps = within(section).getAllByRole("listitem");
    expect(steps.map((step) => step.querySelector("span")?.textContent)).toEqual([
      "Step 1: Line manager",
      "Step 2: Service owner",
    ]);
    expect(steps[0]?.textContent).toMatch(/Approved/);
    expect(steps[0]?.querySelector("time")?.getAttribute("dateTime")).toBe("2026-10-27T09:30:00Z");
    expect(steps[1]?.textContent).toMatch(/Waiting/);
    const text = screen.getByRole("main").textContent ?? "";
    const approverIdsAndNames = ["droth", "Daniel Roth", "sbrunner", "S. Brunner"];
    for (const person of approverIdsAndNames) {
      expect(text).not.toContain(person);
    }
  });

  it("shows the summary in My requests, so the list answers 'where is it?'", async () => {
    serveMe();
    server.use(
      http.get(apiUrl("/portal/requests"), () =>
        HttpResponse.json({ items: [accessRequest(STEP1_DONE)], nextCursor: null }),
      ),
    );
    await renderApp("/portal/requests");
    const card = (
      await screen.findByRole("link", { name: "Payments Hub: release payments for jmeier" })
    ).closest("li");
    expect(
      within(card as HTMLElement).getByText("Step 1 of 2 done, waiting for the service owner."),
    ).toBeTruthy();
  });

  it("shows nothing for an item without approval steps", async () => {
    serveMe();
    server.use(
      http.get(apiUrl("/portal/requests/SEC-RPT-50120"), () => HttpResponse.json(myRequest())),
    );
    await renderApp("/portal/requests/SEC-RPT-50120");
    await screen.findByRole("heading", { level: 1, name: "Phishing mail reported by J. Meier" });
    expect(screen.queryByRole("region", { name: "Approval" })).toBeNull();
  });
});
