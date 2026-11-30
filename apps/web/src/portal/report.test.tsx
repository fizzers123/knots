import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import {
  apiError,
  capture,
  dayFromToday,
  myRequest,
  serveMe,
  SERVER_TEXT,
  setValue,
} from "./test/helpers";

const DESCRIPTION = "Invoice mail with a ZIP file. I opened the attachment, nothing happened.";

async function fillReport(user: Awaited<ReturnType<typeof renderApp>>["user"], date: string) {
  await user.click(screen.getByRole("radio", { name: /Suspicious mail \(phishing\)/ }));
  setValue("Date", date);
  setValue("Time (optional)", "07:25");
  await user.click(screen.getByRole("button", { name: "Continue" }));
  await user.click(await screen.findByRole("checkbox", { name: "My mailbox" }));
  await user.click(screen.getByRole("checkbox", { name: "My laptop" }));
  await user.click(screen.getByRole("button", { name: "Continue" }));
  await user.type(await screen.findByLabelText("Description"), DESCRIPTION);
  await user.click(screen.getByRole("button", { name: "Continue" }));
  await screen.findByRole("heading", { level: 2, name: "Step 4 of 4: Review and send" });
}

describe("report a security issue (KN-024 acceptance)", { timeout: 30_000 }, () => {
  it("lets jmeier report a phishing mail and see its triage outcome", async () => {
    serveMe();
    const bodies = capture(
      "/portal/security-reports",
      201,
      myRequest({ ticketId: "SEC-RPT-50131", state: "new" }),
    );
    const { user } = await renderApp("/portal/report");
    const main = screen.getByRole("main");
    expect(
      within(main).getByRole("heading", { level: 1, name: "Report a security issue" }),
    ).toBeTruthy();
    expect(within(main).getByRole("heading", { level: 2 }).textContent).toBe(
      "Step 1 of 4: What happened",
    );
    const progress = within(main).getByRole("navigation", { name: "Progress" });
    expect(within(progress).getAllByRole("listitem")).toHaveLength(4);

    await user.click(screen.getByRole("button", { name: "Continue" }));
    const summary = await screen.findByRole("alert");
    expect(summary.textContent).toContain("Please correct 1 entry");
    expect(summary.textContent).toContain("What happened: Please choose what happened.");
    expect(document.activeElement).toBe(summary);
    await user.click(within(summary).getByRole("button", { name: /What happened/ }));
    expect(document.activeElement).toBe(screen.getByRole("radio", { name: /Suspicious mail/ }));

    const yesterday = dayFromToday(-1);
    await user.click(screen.getByRole("radio", { name: /Suspicious mail \(phishing\)/ }));
    setValue("Date", yesterday);
    setValue("Time (optional)", "07:25");
    await user.click(screen.getByRole("button", { name: "Continue" }));
    const step2 = await screen.findByRole("heading", {
      level: 2,
      name: "Step 2 of 4: What was affected",
    });
    expect(document.activeElement).toBe(step2);
    await user.click(screen.getByRole("checkbox", { name: "My mailbox" }));
    await user.click(screen.getByRole("checkbox", { name: "My laptop" }));
    await user.click(screen.getByRole("button", { name: "Continue" }));

    const description = await screen.findByLabelText("Description");
    await user.type(description, DESCRIPTION);
    expect(screen.getByText(`${DESCRIPTION.length} of 2,000 characters`)).toBeTruthy();
    expect(screen.getAllByRole("textbox")).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Continue" }));

    await screen.findByRole("heading", { level: 2, name: "Step 4 of 4: Review and send" });
    expect(bodies).toHaveLength(0);
    const review = within(main);
    expect(review.getByText("Suspicious mail (phishing)")).toBeTruthy();
    expect(review.getByText("My mailbox")).toBeTruthy();
    expect(review.getByText(DESCRIPTION)).toBeTruthy();
    expect(review.getByRole("button", { name: "Change Description" })).toBeTruthy();

    await user.click(review.getByRole("button", { name: "Send the security report" }));
    const confirmation = await screen.findByRole("heading", {
      level: 1,
      name: "Your security report has been sent",
    });
    expect(document.activeElement).toBe(confirmation);
    expect(screen.getByRole("link", { name: "SEC-RPT-50131" }).getAttribute("href")).toBe(
      "/portal/requests/SEC-RPT-50131",
    );
    expect(bodies).toEqual([
      {
        category: "phishing_mail",
        occurredAt: new Date(`${yesterday}T07:25:00`).toISOString(),
        affected: ["my_mail", "my_laptop"],
        description: DESCRIPTION,
      },
    ]);

    server.use(
      http.get(apiUrl("/portal/requests"), () =>
        HttpResponse.json({
          items: [
            myRequest({
              ticketId: "SEC-RPT-50131",
              state: "converted",
              closedAt: "2026-10-27T07:42:00Z",
              outcome: "Confirmed as phishing. The mail has been removed from all mailboxes.",
              reportOutcome: "converted_to_case",
            }),
          ],
          nextCursor: null,
        }),
      ),
    );
    await user.click(screen.getByRole("link", { name: "Go to My requests" }));
    await screen.findByRole("heading", { level: 1, name: "My requests" });
    const card = (
      await screen.findByRole("link", { name: "Phishing mail reported by J. Meier" })
    ).closest("li");
    expect(card).not.toBeNull();
    const item = within(card as HTMLElement);
    expect(item.getByText("SEC-RPT-50131")).toBeTruthy();
    expect(item.getByText("Security report")).toBeTruthy();
    expect(item.getByText("Taken up as a security case")).toBeTruthy();
    expect(
      item.getByText("The Security team confirmed the issue and is handling it as a case."),
    ).toBeTruthy();
    expect(
      item.getByText("Reply: Confirmed as phishing. The mail has been removed from all mailboxes."),
    ).toBeTruthy();
  });

  it("rejects a time in the future and too many affected choices in the browser", async () => {
    serveMe();
    const { user } = await renderApp("/portal/report");
    await user.click(screen.getByRole("radio", { name: /Lost or stolen badge/ }));
    setValue("Date", dayFromToday(1));
    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "The time cannot lie in the future.",
    );
    setValue("Date", dayFromToday(-2));
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await user.click(await screen.findByRole("checkbox", { name: "Nothing that I know of" }));
    await user.click(screen.getByRole("checkbox", { name: "My phone" }));
    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "“Nothing that I know of” cannot be combined with other entries.",
    );
  });

  it("maps a client-data refusal to the description step, never the server text", async () => {
    serveMe();
    capture(
      "/portal/security-reports",
      422,
      apiError("validation_failed", { field: "description", reason: "possible_client_data" }),
    );
    const { user } = await renderApp("/portal/report");
    await fillReport(user, dayFromToday(-1));
    await user.click(screen.getByRole("button", { name: "Send the security report" }));
    await screen.findByRole("heading", { level: 2, name: "Step 3 of 4: Description" });
    const summary = await screen.findByRole("alert");
    await waitFor(() => expect(document.activeElement).toBe(summary));
    expect(summary.textContent).toContain(
      "The text seems to contain an account, card or AHV number.",
    );
    expect(screen.getByLabelText("Description").getAttribute("aria-invalid")).toBe("true");
    expect(document.body.textContent).not.toContain(SERVER_TEXT);
  });

  it.each([
    [413, apiError("bad_request", { maxBytes: 16384 }), "The request is too large."],
    [429, apiError("rate_limited", { retryAfterSeconds: 42 }), "Please try again in 42 seconds."],
    [403, apiError("forbidden"), "You are not permitted to do this."],
    [500, apiError("internal"), "The request could not be completed."],
    [422, apiError("validation_failed"), "The request was not accepted."],
  ])("maps a %i answer to a catalog message", async (status, body, text) => {
    serveMe();
    capture("/portal/security-reports", status, body);
    const { user } = await renderApp("/portal/report");
    await fillReport(user, dayFromToday(-1));
    await user.click(screen.getByRole("button", { name: "Send the security report" }));
    const summary = await screen.findByRole("alert");
    expect(summary.textContent).toContain("Your request has not been sent");
    expect(summary.textContent).toContain(text);
    expect(document.body.textContent).not.toContain(SERVER_TEXT);
    expect(within(screen.getByRole("main")).getByRole("heading", { level: 2 }).textContent).toBe(
      "Step 4 of 4: Review and send",
    );
    expect(screen.getByText(DESCRIPTION)).toBeTruthy();
  });
});
